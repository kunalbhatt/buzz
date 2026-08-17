use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};
use tokio::task::JoinHandle;

use crate::audience::DomainId;
use crate::sanitize::STRIPPED_ENV;

#[derive(Debug)]
pub struct WorkerEvent {
    pub domain_id: DomainId,
    pub message: Value,
}

#[derive(Debug, Error)]
pub enum WorkerError {
    #[error("downstream ACP error: {0}")]
    Rpc(Value),
    #[error("downstream ACP transport error: {0}")]
    Transport(String),
}

type PendingSender = oneshot::Sender<std::result::Result<Value, WorkerError>>;

pub struct Worker {
    pub domain_id: DomainId,
    pub state_dir: PathBuf,
    pub pid: Option<u32>,
    stdin: Mutex<ChildStdin>,
    child: Mutex<Child>,
    pending: Mutex<HashMap<String, PendingSender>>,
    upstream_to_downstream: RwLock<HashMap<String, String>>,
    downstream_to_upstream: RwLock<HashMap<String, String>>,
    captures: Mutex<HashMap<String, String>>,
    next_id: AtomicU64,
    reader_task: Mutex<Option<JoinHandle<()>>>,
    event_tx: mpsc::UnboundedSender<WorkerEvent>,
}

impl Worker {
    #[allow(clippy::too_many_arguments)]
    pub async fn spawn(
        domain_id: DomainId,
        state_dir: PathBuf,
        command: &Path,
        args: &[OsString],
        initialize_params: &Value,
        event_tx: mpsc::UnboundedSender<WorkerEvent>,
    ) -> Result<(Arc<Self>, Value)> {
        tokio::fs::create_dir_all(&state_dir)
            .await
            .with_context(|| format!("create worker state directory {}", state_dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tokio::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))
                .await
                .with_context(|| format!("set permissions on {}", state_dir.display()))?;
        }

        let mut child = Command::new(command);
        child
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .current_dir(&state_dir)
            .env("BUZZ_EXECUTION_DOMAIN", domain_id.as_str())
            .env("BUZZ_EXECUTION_STATE_DIR", &state_dir);
        for name in STRIPPED_ENV {
            child.env_remove(name);
        }
        #[cfg(unix)]
        child.process_group(0);

        let mut child = child
            .spawn()
            .with_context(|| format!("spawn downstream ACP command {}", command.display()))?;
        let pid = child.id();
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("downstream ACP process has no stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("downstream ACP process has no stdout"))?;

        let worker = Arc::new(Self {
            domain_id,
            state_dir,
            pid,
            stdin: Mutex::new(stdin),
            child: Mutex::new(child),
            pending: Mutex::new(HashMap::new()),
            upstream_to_downstream: RwLock::new(HashMap::new()),
            downstream_to_upstream: RwLock::new(HashMap::new()),
            captures: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(0),
            reader_task: Mutex::new(None),
            event_tx,
        });

        let reader_worker = Arc::clone(&worker);
        let task = tokio::spawn(async move {
            reader_worker.read_loop(stdout).await;
        });
        *worker.reader_task.lock().await = Some(task);

        let initialized = worker
            .request("initialize", initialize_params.clone())
            .await
            .map_err(|error| anyhow!(error))?;
        Ok((worker, initialized))
    }

    pub async fn request(
        &self,
        method: &str,
        params: Value,
    ) -> std::result::Result<Value, WorkerError> {
        let id = format!(
            "shim-internal-{}",
            self.next_id.fetch_add(1, Ordering::Relaxed) + 1
        );
        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert(id.clone(), tx);
        let send_result = self
            .send(json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params,
            }))
            .await;
        if let Err(error) = send_result {
            self.pending.lock().await.remove(&id);
            return Err(WorkerError::Transport(error.to_string()));
        }
        rx.await
            .map_err(|_| WorkerError::Transport("downstream response channel closed".to_string()))?
    }

    pub async fn notify(&self, method: &str, params: Value) -> Result<()> {
        self.send(json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }))
        .await
    }

    pub async fn send(&self, message: Value) -> Result<()> {
        let mut bytes = serde_json::to_vec(&message).context("serialize ACP message")?;
        bytes.push(b'\n');
        let mut stdin = self.stdin.lock().await;
        stdin
            .write_all(&bytes)
            .await
            .context("write downstream ACP message")?;
        stdin.flush().await.context("flush downstream ACP message")
    }

    pub async fn bind_session(&self, upstream_id: String, downstream_id: String) {
        self.upstream_to_downstream
            .write()
            .await
            .insert(upstream_id.clone(), downstream_id.clone());
        self.downstream_to_upstream
            .write()
            .await
            .insert(downstream_id, upstream_id);
    }

    pub async fn rewrite_for_upstream(&self, mut message: Value) -> Value {
        let downstream_id = message
            .pointer("/params/sessionId")
            .and_then(Value::as_str)
            .map(str::to_string);
        if let Some(downstream_id) = downstream_id {
            if let Some(upstream_id) = self
                .downstream_to_upstream
                .read()
                .await
                .get(&downstream_id)
                .cloned()
            {
                message["params"]["sessionId"] = Value::String(upstream_id);
            }
        }
        message
    }

    pub async fn start_capture(&self, downstream_session: &str) {
        self.captures
            .lock()
            .await
            .insert(downstream_session.to_string(), String::new());
    }

    pub async fn finish_capture(&self, downstream_session: &str) -> String {
        self.captures
            .lock()
            .await
            .remove(downstream_session)
            .unwrap_or_default()
    }

    pub async fn close(&self) {
        let mut child = self.child.lock().await;
        let killed_group = child.id().is_some_and(kill_process_group);
        if !killed_group && child.id().is_some() {
            let _ = child.kill().await;
        }
        let _ = child.wait().await;
        drop(child);
        if let Some(task) = self.reader_task.lock().await.take() {
            task.abort();
            let _ = task.await;
        }
    }

    async fn read_loop(self: Arc<Self>, stdout: ChildStdout) {
        let mut lines = BufReader::new(stdout).lines();
        loop {
            let line = match lines.next_line().await {
                Ok(Some(line)) => line,
                Ok(None) => break,
                Err(error) => {
                    tracing::error!(domain_id = %self.domain_id, %error, "downstream ACP read failed");
                    break;
                }
            };
            let message: Value = match serde_json::from_str(&line) {
                Ok(message) => message,
                Err(error) => {
                    tracing::warn!(domain_id = %self.domain_id, %error, "downstream ACP emitted invalid JSON");
                    continue;
                }
            };

            let id = message.get("id").cloned();
            let method = message.get("method").and_then(Value::as_str);
            if method.is_none() {
                if let Some(id) = id {
                    let key = id_key(&id);
                    if let Some(sender) = self.pending.lock().await.remove(&key) {
                        let result = if let Some(error) = message.get("error") {
                            Err(WorkerError::Rpc(error.clone()))
                        } else {
                            Ok(message.get("result").cloned().unwrap_or(Value::Null))
                        };
                        let _ = sender.send(result);
                    }
                }
                continue;
            }

            self.capture_agent_output(&message).await;
            if self
                .event_tx
                .send(WorkerEvent {
                    domain_id: self.domain_id.clone(),
                    message,
                })
                .is_err()
            {
                break;
            }
        }

        let mut pending = self.pending.lock().await;
        for (_, sender) in pending.drain() {
            let _ = sender.send(Err(WorkerError::Transport(
                "downstream ACP process exited".to_string(),
            )));
        }
    }

    async fn capture_agent_output(&self, message: &Value) {
        if message
            .pointer("/params/update/sessionUpdate")
            .and_then(Value::as_str)
            != Some("agent_message_chunk")
        {
            return;
        }
        let Some(session_id) = message.pointer("/params/sessionId").and_then(Value::as_str) else {
            return;
        };
        let Some(text) = message
            .pointer("/params/update/content/text")
            .and_then(Value::as_str)
        else {
            return;
        };
        if let Some(capture) = self.captures.lock().await.get_mut(session_id) {
            capture.push_str(text);
        }
    }
}

#[cfg(unix)]
fn kill_process_group(pid: u32) -> bool {
    use nix::sys::signal::{killpg, Signal};
    use nix::unistd::Pid;

    killpg(Pid::from_raw(pid as i32), Signal::SIGKILL).is_ok()
}

#[cfg(not(unix))]
fn kill_process_group(_pid: u32) -> bool {
    false
}

fn id_key(id: &Value) -> String {
    match id {
        Value::String(value) => value.clone(),
        other => other.to_string(),
    }
}
