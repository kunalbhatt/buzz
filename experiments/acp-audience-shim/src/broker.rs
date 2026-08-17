use std::collections::{BTreeSet, HashMap};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::audience::{
    domain_state_dir, parse_buzz_context, AudienceResolver, BuzzContext, DomainId, ResolvedAudience,
};
use crate::memory;
use crate::policy::{
    ConfinementStatus, ContextLabel, DomainPolicy, LabeledResource, PolicyConfig, PolicyMonitor,
    Principal, ReadObservation, RealmId, RuleDecision, SecurityLabel,
};
use crate::sanitize::{self, STRIPPED_ENV};
use crate::worker::{Worker, WorkerError, WorkerEvent};

pub struct BrokerConfig {
    pub state_root: PathBuf,
    pub buzz_command: PathBuf,
    pub membership_timeout: Duration,
    pub memory_max_bytes: usize,
    pub downstream_command: PathBuf,
    pub downstream_args: Vec<OsString>,
    pub policy: PolicyConfig,
}

struct Session<Phase> {
    phase: Phase,
}

struct AwaitingAudience {
    new_params: Value,
    deferred_controls: Vec<(String, Value)>,
}

struct BoundToDomain {
    audience: ResolvedAudience,
    context: BuzzContext,
    worker: Arc<Worker>,
    downstream_id: String,
    memory_injected: bool,
    policy: DomainPolicy,
}

struct Retired {
    channel_id: uuid::Uuid,
    domain_id: DomainId,
}

enum SessionState {
    Awaiting(Session<AwaitingAudience>),
    Bound(Box<Session<BoundToDomain>>),
    Retired(Session<Retired>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Revalidation {
    SameDomain,
    DifferentChannel,
    MembershipChanged,
}

impl Session<BoundToDomain> {
    fn revalidate(&self, observed: &ResolvedAudience) -> Revalidation {
        if self.phase.audience.channel_id != observed.channel_id {
            Revalidation::DifferentChannel
        } else if self.phase.audience.domain_id != observed.domain_id {
            Revalidation::MembershipChanged
        } else {
            Revalidation::SameDomain
        }
    }
}

struct ReverseRequest {
    worker: Arc<Worker>,
    downstream_id: Value,
}

pub struct Broker {
    config: BrokerConfig,
    resolver: AudienceResolver,
    initialize_params: RwLock<Option<Value>>,
    session_template: RwLock<Map<String, Value>>,
    sessions: RwLock<HashMap<String, Arc<Mutex<SessionState>>>>,
    workers: Mutex<HashMap<DomainId, Arc<Worker>>>,
    reverse_requests: Mutex<HashMap<String, ReverseRequest>>,
    next_reverse_id: AtomicU64,
    output: Mutex<BufWriter<tokio::io::Stdout>>,
    worker_tx: mpsc::UnboundedSender<WorkerEvent>,
    worker_rx: Mutex<Option<mpsc::UnboundedReceiver<WorkerEvent>>>,
    policy: PolicyMonitor,
}

impl Broker {
    pub async fn new(config: BrokerConfig) -> Result<Self> {
        tokio::fs::create_dir_all(&config.state_root)
            .await
            .with_context(|| format!("create {}", config.state_root.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tokio::fs::set_permissions(&config.state_root, std::fs::Permissions::from_mode(0o700))
                .await
                .with_context(|| format!("set permissions on {}", config.state_root.display()))?;
        }

        let policy = PolicyMonitor::new(config.policy.clone());
        let resolver =
            AudienceResolver::new(config.buzz_command.clone(), config.membership_timeout);
        let (worker_tx, worker_rx) = mpsc::unbounded_channel();
        Ok(Self {
            config,
            resolver,
            initialize_params: RwLock::new(None),
            session_template: RwLock::new(Map::new()),
            sessions: RwLock::new(HashMap::new()),
            workers: Mutex::new(HashMap::new()),
            reverse_requests: Mutex::new(HashMap::new()),
            next_reverse_id: AtomicU64::new(0),
            output: Mutex::new(BufWriter::new(tokio::io::stdout())),
            worker_tx,
            worker_rx: Mutex::new(Some(worker_rx)),
            policy,
        })
    }

    pub async fn run(self: Arc<Self>) -> Result<()> {
        let mut worker_rx = self
            .worker_rx
            .lock()
            .await
            .take()
            .ok_or_else(|| anyhow!("broker can only run once"))?;
        let event_broker = Arc::clone(&self);
        let event_task = tokio::spawn(async move {
            while let Some(event) = worker_rx.recv().await {
                if let Err(error) = event_broker.forward_worker_event(event).await {
                    tracing::error!(%error, "failed to forward downstream ACP event");
                }
            }
        });

        let mut requests = JoinSet::new();
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Some(line) = lines.next_line().await.context("read ACP stdin")? {
            if line.trim().is_empty() {
                continue;
            }
            let message: Value = match serde_json::from_str(&line) {
                Ok(message) => message,
                Err(error) => {
                    self.write(error_response(
                        Value::Null,
                        -32700,
                        format!("invalid JSON: {error}"),
                    ))
                    .await?;
                    continue;
                }
            };

            if message.get("method").is_none() && message.get("id").is_some() {
                self.forward_upstream_response(message).await?;
                continue;
            }

            let broker = Arc::clone(&self);
            requests.spawn(async move {
                if let Err(error) = broker.handle(message).await {
                    tracing::error!(%error, "ACP request handling failed");
                }
            });
        }

        while let Some(result) = requests.join_next().await {
            if let Err(error) = result {
                tracing::error!(%error, "ACP request task failed");
            }
        }
        let workers = self
            .workers
            .lock()
            .await
            .drain()
            .map(|(_, worker)| worker)
            .collect::<Vec<_>>();
        for worker in workers {
            worker.close().await;
        }
        event_task.abort();
        let _ = event_task.await;
        Ok(())
    }

    async fn handle(self: &Arc<Self>, message: Value) -> Result<()> {
        let id = message.get("id").cloned();
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            if let Some(id) = id {
                self.write(error_response(id, -32600, "missing method"))
                    .await?;
            }
            return Ok(());
        };
        let params = message.get("params").cloned().unwrap_or(Value::Null);

        let result = match method {
            "initialize" => self.initialize(params).await,
            "session/new" => self.session_new(params).await,
            "session/prompt" => self.session_prompt(params).await,
            "session/set_config_option"
            | "session/set_model"
            | "_goose/unstable/session/system-prompt/set" => {
                self.control(method, params, id.is_some()).await
            }
            _ => self.passthrough(method, params, id.is_some()).await,
        };

        if let Some(id) = id {
            match result {
                Ok(result) => {
                    self.write(json!({"jsonrpc": "2.0", "id": id, "result": result}))
                        .await?
                }
                Err(error) => {
                    tracing::warn!(
                        target: "security_decision",
                        decision = "request",
                        outcome = "deny",
                        method,
                        reason = %error,
                        "broker denied ACP request"
                    );
                    let (code, message) = rpc_error(&error);
                    self.write(error_response(id, code, message)).await?;
                }
            }
        } else if let Err(error) = result {
            tracing::warn!(method, %error, "ACP notification failed");
        }
        Ok(())
    }

    async fn initialize(&self, params: Value) -> Result<Value> {
        let mut slot = self.initialize_params.write().await;
        if slot.is_some() {
            bail!("initialize may only be called once");
        }
        *slot = Some(params.clone());
        drop(slot);

        for name in STRIPPED_ENV {
            if std::env::var_os(name).is_some() {
                tracing::info!(
                    target: "security_decision",
                    decision = "credential_inheritance",
                    outcome = "withhold",
                    credential = *name,
                    "broker retained a Buzz credential instead of passing it to the agent"
                );
            }
        }

        let probe_dir = self.config.state_root.join(".probe");
        let (probe, mut initialized) = Worker::spawn(
            DomainId::new("probe"),
            probe_dir.clone(),
            &self.config.downstream_command,
            &self.config.downstream_args,
            &params,
            self.worker_tx.clone(),
        )
        .await
        .context("initialize downstream ACP agent")?;

        tracing::info!(
            target: "security_decision",
            decision = "capability_probe",
            outcome = "allow",
            worker_pid = probe.pid,
            "broker proxied downstream ACP capabilities"
        );

        let synthetic = json!({"cwd": probe_dir, "mcpServers": []});
        match probe.request("session/new", synthetic).await {
            Ok(Value::Object(mut template)) => {
                template.remove("sessionId");
                *self.session_template.write().await = template;
            }
            Ok(_) => tracing::warn!("downstream session/new probe returned a non-object"),
            Err(error) => tracing::warn!(%error, "downstream session/new capability probe failed"),
        }
        probe.close().await;

        if let Value::Object(ref mut result) = initialized {
            let downstream = result.get("agentInfo").cloned();
            result.insert(
                "agentInfo".into(),
                json!({"name": "buzz-acp-audience-shim", "version": env!("CARGO_PKG_VERSION")}),
            );
            if let Some(downstream) = downstream {
                result.entry("_meta").or_insert_with(|| json!({}))["audienceShim"]
                    ["downstreamAgentInfo"] = downstream;
            }
        }
        Ok(initialized)
    }

    async fn session_new(&self, params: Value) -> Result<Value> {
        let cwd = params
            .get("cwd")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("session/new.cwd is required"))?;
        if !PathBuf::from(cwd).is_absolute() {
            bail!("session/new.cwd must be absolute");
        }
        if self.initialize_params.read().await.is_none() {
            bail!("initialize must precede session/new");
        }

        let session_id = format!("shim-{}", Uuid::new_v4());
        self.sessions.write().await.insert(
            session_id.clone(),
            Arc::new(Mutex::new(SessionState::Awaiting(Session {
                phase: AwaitingAudience {
                    new_params: params,
                    deferred_controls: Vec::new(),
                },
            }))),
        );
        let mut result = self.session_template.read().await.clone();
        result.insert("sessionId".into(), Value::String(session_id.clone()));
        tracing::info!(
            target: "security_decision",
            decision = "session_virtualization",
            outcome = "defer",
            %session_id,
            "broker deferred worker selection until Buzz supplies the response audience"
        );
        Ok(Value::Object(result))
    }

    async fn session_prompt(&self, params: Value) -> Result<Value> {
        let upstream_id = required_session_id(&params)?;
        let session = self.session(&upstream_id).await?;
        let context = match parse_buzz_context(&params) {
            Ok(context) => context,
            Err(error) => {
                tracing::warn!(
                    target: "security_decision",
                    decision = "buzz_context",
                    outcome = "deny",
                    session_id = %upstream_id,
                    reason = %error,
                    "broker could not authenticate an execution context from the ACP prompt framing"
                );
                return Err(error).context("resolve trusted Buzz context");
            }
        };
        let audience = match self.resolver.resolve(&context).await {
            Ok(audience) => audience,
            Err(error) => {
                tracing::warn!(
                    target: "security_decision",
                    decision = "membership_resolution",
                    outcome = "deny",
                    session_id = %upstream_id,
                    channel_id = %context.channel_id,
                    scope = %context.scope,
                    reason = %error,
                    "broker could not prove a permitted Buzz audience"
                );
                return Err(error).with_context(|| {
                    format!("resolve audience for channel {}", context.channel_id)
                });
            }
        };

        tracing::info!(
            target: "security_decision",
            decision = "membership_resolution",
            outcome = "allow",
            session_id = %upstream_id,
            channel_id = %audience.channel_id,
            audience_class = audience.class.as_str(),
            reader_hash = %audience.reader_hash,
            reader_count = audience.reader_count,
            "broker resolved the audience from authenticated Buzz membership"
        );

        // ACP exposes rendered text, not a verified requester identity. Keep the
        // requester set empty so policy falls back to its explicit wildcard
        // grants; do not infer authority from model-visible prompt strings.
        let requesters = BTreeSet::new();
        let requested_policy = self.domain_policy(&audience, &requesters)?;
        self.policy.register_domain(requested_policy.clone())?;
        for operation in [
            "buzz.read.current",
            "buzz.publish.current",
            "email.read",
            "drive.read",
            "shell.host",
            "buzz.publish.arbitrary",
        ] {
            let decision = self.policy.evaluate_call(&requested_policy.id, operation)?;
            self.log_rule_decision(&decision, &requested_policy, operation);
        }
        tracing::warn!(
            target: "security_decision",
            decision = "event_admission",
            outcome = "observed_not_verified",
            enforcement = "log_only",
            session_id = %upstream_id,
            requester_count = requesters.len(),
            signature_verified = false,
            "ACP exposes Buzz-rendered event framing, not the signed event required by the paper's event-admission rule"
        );
        tracing::info!(
            target: "security_decision",
            decision = "ifc_domain",
            outcome = "derive",
            enforcement = "log_only",
            session_id = %upstream_id,
            policy_domain_id = %requested_policy.id,
            audience_label = %requested_policy.audience.summary(),
            context = %requested_policy.context.summary(),
            epoch = %requested_policy.epoch,
            capabilities = %requested_policy.capabilities.summary(),
            "broker derived D = (Audience, Context, Epoch, Capabilities) from the current turn"
        );

        let mut state = session.lock().await;
        match &*state {
            SessionState::Awaiting(_) => {}
            SessionState::Retired(retired) => {
                bail!(
                    "execution domain {} for channel {} has been retired; create a fresh ACP session",
                    retired.phase.domain_id,
                    retired.phase.channel_id
                );
            }
            SessionState::Bound(bound) => match bound.revalidate(&audience) {
                Revalidation::SameDomain => {
                    // Paper rule `reuse(D,e)`: a matching audience alone is not enough.
                    // The log-only evaluator also compares context, epoch, and capabilities.
                    let decision = self
                        .policy
                        .evaluate_reuse(&bound.phase.policy, &requested_policy);
                    self.log_rule_decision(&decision, &requested_policy, "session_worker_reuse");
                }
                Revalidation::DifferentChannel => {
                    tracing::warn!(
                        target: "security_decision",
                        decision = "session_channel_binding",
                        outcome = "deny",
                        session_id = %upstream_id,
                        previous_channel_id = %bound.phase.audience.channel_id,
                        requested_channel_id = %audience.channel_id,
                        "a virtual ACP session cannot move to another Buzz channel"
                    );
                    bail!("ACP session is already bound to another Buzz channel");
                }
                Revalidation::MembershipChanged => {
                    let old_audience = bound.phase.audience.clone();
                    tracing::warn!(
                        target: "security_decision",
                        decision = "membership_epoch",
                        outcome = "retire",
                        session_id = %upstream_id,
                        channel_id = %audience.channel_id,
                        old_reader_hash = %old_audience.reader_hash,
                        new_reader_hash = %audience.reader_hash,
                        "membership changed, so the broker retired state created for the prior audience"
                    );
                    let old_domain = old_audience.domain_id.clone();
                    *state = SessionState::Retired(Session {
                        phase: Retired {
                            channel_id: old_audience.channel_id,
                            domain_id: old_domain.clone(),
                        },
                    });
                    drop(state);
                    self.retire_worker(&old_domain).await;
                    bail!("channel membership changed; execution domain retired, create a fresh ACP session");
                }
            },
        };

        if let SessionState::Awaiting(awaiting) = &*state {
            let bound = self
                .bind_session(
                    &upstream_id,
                    awaiting,
                    &context,
                    &audience,
                    &requested_policy,
                )
                .await?;
            *state = SessionState::Bound(Box::new(bound));
        }

        let SessionState::Bound(bound) = &mut *state else {
            bail!("session did not reach the bound typestate");
        };
        let worker = Arc::clone(&bound.phase.worker);
        let downstream_id = bound.phase.downstream_id.clone();
        let bound_context = bound.phase.context.clone();
        let state_dir = worker.state_dir.clone();
        // Rules for this turn use the freshly derived policy even when the current
        // prototype merely logs that full-domain reuse should have been rejected.
        bound.phase.policy = requested_policy.clone();
        let policy = bound.phase.policy.clone();
        let mut downstream_params = params.clone();
        downstream_params["sessionId"] = Value::String(downstream_id.clone());

        let prompt_observation = self
            .policy
            .observe_read(&policy.id, self.domain_resource(&policy, "buzz-prompt"))?;
        self.log_read_observation(&prompt_observation, &policy, "buzz_prompt");
        if !bound.phase.memory_injected {
            bound.phase.memory_injected = true;
            if let Some(history) = memory::load(&state_dir, self.config.memory_max_bytes).await? {
                let history_bytes = history.len();
                let memory_observation = self
                    .policy
                    .observe_read(&policy.id, self.domain_resource(&policy, "domain-memory"))?;
                self.log_read_observation(&memory_observation, &policy, "domain_memory");
                memory::inject(&mut downstream_params, &history)?;
                tracing::info!(
                    target: "security_decision",
                    decision = "domain_memory_read",
                    outcome = "allow",
                    session_id = %upstream_id,
                    domain_id = %audience.domain_id,
                    bytes = history_bytes,
                    "broker injected retained state from the same execution domain"
                );
            }
        }
        drop(state);

        worker.start_capture(&downstream_id).await;
        let response = worker.request("session/prompt", downstream_params).await;
        let output = worker.finish_capture(&downstream_id).await;
        let response = response.map_err(|error| anyhow!(error))?;
        let publish_bytes = if output.is_empty() {
            serde_json::to_vec(&response)
                .context("encode ACP response for IFC publication check")?
        } else {
            output.as_bytes().to_vec()
        };
        let publish = self.policy.evaluate_publish(
            &policy.id,
            &policy.audience,
            &policy.context,
            &publish_bytes,
        )?;
        self.log_rule_decision(&publish, &policy, "triggering_conversation");
        let bytes = memory::append(
            &state_dir,
            &upstream_id,
            &bound_context.channel_id.to_string(),
            &bound_context.scope,
            &params,
            &output,
        )
        .await?;
        tracing::info!(
            target: "security_decision",
            decision = "domain_memory_write",
            outcome = "allow",
            session_id = %upstream_id,
            domain_id = %audience.domain_id,
            bytes,
            "broker retained this turn only inside its execution domain"
        );
        let confinement = self.policy.status(&policy.id)?;
        self.log_confinement_status(&confinement, &upstream_id, "domain_memory_write");
        tracing::info!(
            target: "security_decision",
            decision = "response_flow",
            outcome = "allow",
            session_id = %upstream_id,
            channel_id = %audience.channel_id,
            domain_id = %audience.domain_id,
            ifc_policy_outcome = if publish.allowed { "allow" } else { "deny" },
            enforcement = "log_only",
            "broker returned agent output only to the Buzz session bound to this audience"
        );
        Ok(response)
    }

    async fn bind_session(
        &self,
        upstream_id: &str,
        awaiting: &Session<AwaitingAudience>,
        context: &BuzzContext,
        audience: &ResolvedAudience,
        policy: &DomainPolicy,
    ) -> Result<Session<BoundToDomain>> {
        let worker = self.worker_for(audience).await?;
        let (new_params, report) = sanitize::session_new(&awaiting.phase.new_params);
        for credential in report.removed_mcp_env {
            tracing::info!(
                target: "security_decision",
                decision = "mcp_credential",
                outcome = "withhold",
                session_id = upstream_id,
                domain_id = %audience.domain_id,
                %credential,
                "broker removed a Buzz credential from downstream MCP configuration"
            );
        }
        if report.removed_core_memory {
            tracing::info!(
                target: "security_decision",
                decision = "global_memory",
                outcome = "withhold",
                session_id = upstream_id,
                domain_id = %audience.domain_id,
                "broker withheld global agent memory because it has no compatible audience label"
            );
        }

        let result = worker
            .request("session/new", new_params)
            .await
            .map_err(|error| anyhow!(error))?;
        let downstream_id = result
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("downstream session/new response has no sessionId"))?
            .to_string();
        worker
            .bind_session(upstream_id.to_string(), downstream_id.clone())
            .await;

        for (method, mut params) in awaiting.phase.deferred_controls.clone() {
            params["sessionId"] = Value::String(downstream_id.clone());
            worker
                .request(&method, params)
                .await
                .map_err(|error| anyhow!(error))?;
        }

        tracing::info!(
            target: "security_decision",
            decision = "domain_selection",
            outcome = "allow",
            session_id = upstream_id,
            channel_id = %audience.channel_id,
            audience_class = audience.class.as_str(),
            domain_id = %audience.domain_id,
            worker_pid = worker.pid,
            "broker bound the virtual ACP session to an audience-scoped worker"
        );
        tracing::warn!(
            target: "security_decision",
            decision = "os_sandbox",
            outcome = "not_enforced",
            session_id = upstream_id,
            domain_id = %audience.domain_id,
            worker_pid = worker.pid,
            "experiment isolates processes and state paths but does not restrict host filesystem, process, keychain, or network access"
        );
        // Paper § "Confinement invariant": the induction only proves confidentiality
        // when every path into and out of ReachableState(D) is mediated. ACP lets this
        // prototype see prompts, permission requests, domain memory, and output, but not
        // direct filesystem/network/MCP traffic. Record that proof obligation explicitly.
        tracing::warn!(
            target: "security_decision",
            decision = "confinement_coverage",
            outcome = "not_proven",
            enforcement = "log_only",
            session_id = upstream_id,
            policy_domain_id = %policy.id,
            observed_paths = "buzz_prompt,domain_memory,acp_permission,acp_output",
            unobserved_paths = "filesystem,network,direct_mcp,process_memory,child_processes",
            "not every resource reachable by this worker crosses the policy monitor"
        );
        Ok(Session {
            phase: BoundToDomain {
                audience: audience.clone(),
                context: context.clone(),
                worker,
                downstream_id,
                memory_injected: false,
                policy: policy.clone(),
            },
        })
    }

    async fn control(&self, method: &str, params: Value, is_request: bool) -> Result<Value> {
        let upstream_id = required_session_id(&params)?;
        let session = self.session(&upstream_id).await?;
        let mut state = session.lock().await;
        let (worker, downstream_id) = match &mut *state {
            SessionState::Awaiting(awaiting) => {
                awaiting
                    .phase
                    .deferred_controls
                    .push((method.to_string(), params));
                tracing::info!(
                    target: "security_decision",
                    decision = "prebind_control",
                    outcome = "defer",
                    session_id = %upstream_id,
                    method,
                    "broker deferred a session control until the audience is known"
                );
                return Ok(json!({}));
            }
            SessionState::Bound(bound) => (
                Arc::clone(&bound.phase.worker),
                bound.phase.downstream_id.clone(),
            ),
            SessionState::Retired(retired) => {
                bail!(
                    "execution domain {} has been retired; create a fresh ACP session",
                    retired.phase.domain_id
                );
            }
        };
        drop(state);
        let mut forwarded = params;
        forwarded["sessionId"] = Value::String(downstream_id);
        if is_request {
            worker
                .request(method, forwarded)
                .await
                .map_err(|error| anyhow!(error))
        } else {
            worker.notify(method, forwarded).await?;
            Ok(Value::Null)
        }
    }

    async fn passthrough(&self, method: &str, params: Value, is_request: bool) -> Result<Value> {
        if let Some(upstream_id) = params.get("sessionId").and_then(Value::as_str) {
            let session = self.session(upstream_id).await?;
            let state = session.lock().await;
            let (worker, downstream_id) = match &*state {
                SessionState::Awaiting(_) => bail!("session audience is not known yet"),
                SessionState::Bound(bound) => (
                    Arc::clone(&bound.phase.worker),
                    bound.phase.downstream_id.clone(),
                ),
                SessionState::Retired(retired) => bail!(
                    "execution domain {} has been retired; create a fresh ACP session",
                    retired.phase.domain_id
                ),
            };
            drop(state);
            let mut forwarded = params;
            forwarded["sessionId"] = Value::String(downstream_id);
            if is_request {
                return worker
                    .request(method, forwarded)
                    .await
                    .map_err(|error| anyhow!(error));
            }
            worker.notify(method, forwarded).await?;
            return Ok(Value::Null);
        }

        if method == "authenticate" && is_request {
            let initialize = self
                .initialize_params
                .read()
                .await
                .clone()
                .ok_or_else(|| anyhow!("initialize must precede authenticate"))?;
            let state_dir = self.config.state_root.join(".authenticate");
            let (worker, _) = Worker::spawn(
                DomainId::new("authenticate"),
                state_dir,
                &self.config.downstream_command,
                &self.config.downstream_args,
                &initialize,
                self.worker_tx.clone(),
            )
            .await?;
            let result = worker
                .request(method, params)
                .await
                .map_err(|error| anyhow!(error));
            worker.close().await;
            return result;
        }

        bail!("cannot route `{method}` without an audience-bound session")
    }

    async fn worker_for(&self, audience: &ResolvedAudience) -> Result<Arc<Worker>> {
        let mut workers = self.workers.lock().await;
        if let Some(worker) = workers.get(&audience.domain_id) {
            return Ok(Arc::clone(worker));
        }
        let initialize = self
            .initialize_params
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("initialize must precede worker creation"))?;
        let state_dir = domain_state_dir(&self.config.state_root, &audience.domain_id);
        let (worker, _) = Worker::spawn(
            audience.domain_id.clone(),
            state_dir,
            &self.config.downstream_command,
            &self.config.downstream_args,
            &initialize,
            self.worker_tx.clone(),
        )
        .await?;
        workers.insert(audience.domain_id.clone(), Arc::clone(&worker));
        Ok(worker)
    }

    async fn retire_worker(&self, domain_id: &DomainId) {
        let worker = self.workers.lock().await.remove(domain_id);
        if let Some(worker) = worker {
            worker.close().await;
        }
    }

    async fn session(&self, session_id: &str) -> Result<Arc<Mutex<SessionState>>> {
        self.sessions
            .read()
            .await
            .get(session_id)
            .cloned()
            .ok_or_else(|| anyhow!("unknown ACP session {session_id}"))
    }

    async fn forward_worker_event(&self, event: WorkerEvent) -> Result<()> {
        let worker = self.workers.lock().await.get(&event.domain_id).cloned();
        let Some(worker) = worker else {
            // Probe/authenticate workers are intentionally transient. They should not normally
            // emit unsolicited traffic; ignoring it prevents stale events escaping their scope.
            return Ok(());
        };
        let mut message = worker.rewrite_for_upstream(event.message).await;
        if let Some(downstream_id) = message.get("id").cloned() {
            let id = format!(
                "shim-agent-request-{}",
                self.next_reverse_id.fetch_add(1, Ordering::Relaxed) + 1
            );
            message["id"] = Value::String(id.clone());
            self.reverse_requests.lock().await.insert(
                id,
                ReverseRequest {
                    worker,
                    downstream_id,
                },
            );
        }
        self.write(message).await
    }

    async fn forward_upstream_response(&self, mut response: Value) -> Result<()> {
        let key = response
            .get("id")
            .map(id_key)
            .ok_or_else(|| anyhow!("upstream response has no id"))?;
        let reverse = self
            .reverse_requests
            .lock()
            .await
            .remove(&key)
            .ok_or_else(|| anyhow!("response for unknown downstream request {key}"))?;
        response["id"] = reverse.downstream_id;
        reverse.worker.send(response).await
    }

    fn domain_policy(
        &self,
        audience: &ResolvedAudience,
        requesters: &BTreeSet<Principal>,
    ) -> Result<DomainPolicy> {
        let realm = RealmId::new(audience.realm_id.clone())?;
        let label = match &audience.readers {
            None => SecurityLabel::public(realm),
            Some(readers) => SecurityLabel::restricted(
                realm,
                readers
                    .iter()
                    .cloned()
                    .map(Principal::new)
                    .collect::<Result<BTreeSet<_>>>()?,
            ),
        };
        let context = match audience.class {
            crate::audience::AudienceClass::Public => ContextLabel::PublicCommunity,
            crate::audience::AudienceClass::Private | crate::audience::AudienceClass::Dm => {
                ContextLabel::Conversation(audience.channel_id)
            }
        };
        let capabilities = self
            .policy
            .effective_capabilities(audience.class.as_str(), requesters)?;
        DomainPolicy::new(
            audience.class.as_str(),
            label,
            context,
            audience.reader_hash.to_string(),
            capabilities,
        )
    }

    fn domain_resource(&self, policy: &DomainPolicy, id: &str) -> LabeledResource {
        LabeledResource {
            id: format!("{}:{id}", policy.id),
            label: policy.audience.clone(),
            context: policy.context.clone(),
        }
    }

    fn log_rule_decision(&self, decision: &RuleDecision, policy: &DomainPolicy, subject: &str) {
        tracing::info!(
            target: "security_decision",
            decision = decision.rule.as_str(),
            outcome = if decision.allowed { "allow" } else { "deny" },
            enforcement = "log_only",
            policy_domain_id = %policy.id,
            subject,
            reason = %decision.reason,
            "IFC rule evaluated"
        );
    }

    fn log_read_observation(
        &self,
        observation: &ReadObservation,
        policy: &DomainPolicy,
        source: &str,
    ) {
        self.log_rule_decision(&observation.decision, policy, source);
        tracing::info!(
            target: "security_decision",
            decision = "confinement_invariant",
            outcome = if observation.invariant_holds { "holds" } else { "violated" },
            enforcement = "log_only",
            policy_domain_id = %policy.id,
            source,
            state_label = %observation.state_label.summary(),
            violating_resources = observation.violating_resources,
            "process-state label updated after observed read"
        );
    }

    fn log_confinement_status(
        &self,
        status: &ConfinementStatus,
        session_id: &str,
        checkpoint: &str,
    ) {
        tracing::info!(
            target: "security_decision",
            decision = "confinement_invariant",
            outcome = if status.invariant_holds { "holds" } else { "violated" },
            enforcement = "log_only",
            session_id,
            checkpoint,
            policy_domain_id = %status.domain.id,
            state_label = %status.state_label.summary(),
            observed_resources = status.observed_resources,
            violating_resources = status.violating_resources,
            "IFC confinement status"
        );
    }

    async fn write(&self, message: Value) -> Result<()> {
        let mut bytes = serde_json::to_vec(&message).context("serialize upstream ACP message")?;
        bytes.push(b'\n');
        let mut output = self.output.lock().await;
        output.write_all(&bytes).await.context("write ACP stdout")?;
        output.flush().await.context("flush ACP stdout")
    }
}

fn required_session_id(params: &Value) -> Result<String> {
    params
        .get("sessionId")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| anyhow!("params.sessionId is required"))
}

fn id_key(id: &Value) -> String {
    match id {
        Value::String(value) => value.clone(),
        other => other.to_string(),
    }
}

fn error_response(id: Value, code: i32, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message.into()}
    })
}

fn rpc_error(error: &anyhow::Error) -> (i32, String) {
    if let Some(WorkerError::Rpc(Value::Object(rpc))) = error.downcast_ref::<WorkerError>() {
        let code = rpc.get("code").and_then(Value::as_i64).unwrap_or(-32001) as i32;
        let message = rpc
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("downstream ACP error")
            .to_string();
        (code, message)
    } else {
        (-32001, error.to_string())
    }
}
