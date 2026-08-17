#![deny(unsafe_code)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use anyhow::{Context, Result};
use serde_json::{json, Value};
use tempfile::TempDir;

const PUBLIC_A: &str = "11111111-1111-4111-8111-111111111111";
const PUBLIC_B: &str = "22222222-2222-4222-8222-222222222222";
const PRIVATE: &str = "33333333-3333-4333-8333-333333333333";
const DM: &str = "44444444-4444-4444-8444-444444444444";

struct TestShim {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    next_id: u64,
}

impl TestShim {
    fn spawn(root: &Path, fixture: &Path) -> Result<Self> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_buzz-acp-audience-shim"))
            .arg("--state-root")
            .arg(root.join("state"))
            .arg("--buzz-command")
            .arg(env!("CARGO_BIN_EXE_fake-buzz"))
            .arg("--log-format")
            .arg("json")
            .arg("--")
            .arg(env!("CARGO_BIN_EXE_fake-agent"))
            .env("FAKE_BUZZ_FIXTURE", fixture)
            .env("BUZZ_RELAY_URL", "wss://relay.example.test")
            .env("BUZZ_PRIVATE_KEY", "owner-private-key")
            .env("BUZZ_AUTH_TAG", "owner-attestation")
            .env(
                "RUST_LOG",
                "security_decision=info,buzz_acp_audience_shim=info",
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawn audience shim")?;
        Ok(Self {
            input: Some(child.stdin.take().context("shim stdin")?),
            output: BufReader::new(child.stdout.take().context("shim stdout")?),
            child,
            next_id: 0,
        })
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        self.next_id += 1;
        let id = self.next_id;
        let input = self.input.as_mut().context("shim stdin is closed")?;
        serde_json::to_writer(
            &mut *input,
            &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}),
        )?;
        input.write_all(b"\n")?;
        input.flush()?;

        loop {
            let mut line = String::new();
            self.output.read_line(&mut line)?;
            anyhow::ensure!(
                !line.is_empty(),
                "shim exited before responding to {method}"
            );
            let message: Value = serde_json::from_str(&line)?;
            if message.get("method").is_some() {
                if let Some(reverse_id) = message.get("id").cloned() {
                    serde_json::to_writer(
                        &mut *input,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": reverse_id,
                            "result": {"outcome": {"outcome": "selected", "optionId": "allow"}}
                        }),
                    )?;
                    input.write_all(b"\n")?;
                    input.flush()?;
                }
                continue;
            }
            if message.get("id") == Some(&json!(id)) {
                return Ok(message);
            }
        }
    }

    fn initialize(&mut self) -> Result<()> {
        let response = self.request(
            "initialize",
            json!({"protocolVersion": 1, "clientCapabilities": {}}),
        )?;
        anyhow::ensure!(
            response.get("result").is_some(),
            "initialize failed: {response}"
        );
        Ok(())
    }

    fn new_session(&mut self, cwd: &Path) -> Result<String> {
        let response = self.request(
            "session/new",
            json!({
                "cwd": cwd,
                "mcpServers": [{
                    "name": "buzz",
                    "command": "buzz-dev-mcp",
                    "args": [],
                    "env": [
                        {"name": "BUZZ_PRIVATE_KEY", "value": "secret"},
                        {"name": "BUZZ_AUTH_TAG", "value": "attestation"},
                        {"name": "SAFE", "value": "preserved"}
                    ]
                }],
                "systemPrompt": "[Base]\nnormal\n\n[Agent Memory — core]\nprivate global memory\n\n[Channel Canvas]\ncanvas"
            }),
        )?;
        response
            .pointer("/result/sessionId")
            .and_then(Value::as_str)
            .map(str::to_string)
            .with_context(|| format!("session/new failed: {response}"))
    }

    fn prompt(&mut self, session_id: &str, scope: &str, channel: &str) -> Result<Value> {
        let response = self.request(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [
                    {"type": "text", "text": format!("[Context]\nScope: {scope}\nChannel: test (#{channel})")},
                    {"type": "text", "text": "[Event]\nhello"}
                ]
            }),
        )?;
        Ok(response)
    }

    fn finish(mut self) -> Result<String> {
        drop(self.input.take());
        let status = self.child.wait()?;
        anyhow::ensure!(status.success(), "shim exited with {status}");
        let mut logs = String::new();
        self.child
            .stderr
            .take()
            .context("shim stderr")?
            .read_to_string(&mut logs)?;
        Ok(logs)
    }
}

impl Drop for TestShim {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn scopes_workers_credentials_memory_and_membership_epochs() -> Result<()> {
    let temp = TempDir::new()?;
    let fixture_path = temp.path().join("fixture.json");
    write_fixture(&fixture_path, false)?;
    let mut shim = TestShim::spawn(temp.path(), &fixture_path)?;
    shim.initialize()?;

    let public_a = shim.new_session(temp.path())?;
    let public_a_observation = observation(shim.prompt(&public_a, "channel", PUBLIC_A)?)?;
    assert_eq!(public_a_observation["processHasBuzzCredentials"], false);
    assert_eq!(public_a_observation["mcpHasBuzzCredentials"], false);
    assert_eq!(public_a_observation["hasGlobalCoreMemory"], false);
    assert_eq!(public_a_observation["hasDomainHistory"], false);
    assert_eq!(public_a_observation["permissionRoundTrip"], true);

    let public_b = shim.new_session(temp.path())?;
    let public_b_observation = observation(shim.prompt(&public_b, "channel", PUBLIC_B)?)?;
    assert_eq!(public_b_observation["pid"], public_a_observation["pid"]);
    assert_eq!(
        public_b_observation["domain"],
        public_a_observation["domain"]
    );
    assert_eq!(public_b_observation["hasDomainHistory"], true);

    let private = shim.new_session(temp.path())?;
    let private_observation = observation(shim.prompt(&private, "channel", PRIVATE)?)?;
    assert_ne!(private_observation["pid"], public_a_observation["pid"]);
    assert_ne!(
        private_observation["domain"],
        public_a_observation["domain"]
    );
    assert_eq!(private_observation["hasDomainHistory"], false);

    let private_again = shim.new_session(temp.path())?;
    let private_again_observation =
        observation(shim.prompt(&private_again, "channel", PRIVATE)?)?;
    assert_eq!(private_again_observation["pid"], private_observation["pid"]);
    assert_eq!(private_again_observation["hasDomainHistory"], true);

    let dm = shim.new_session(temp.path())?;
    let dm_observation = observation(shim.prompt(&dm, "dm", DM)?)?;
    assert_ne!(dm_observation["pid"], public_a_observation["pid"]);
    assert_ne!(dm_observation["pid"], private_observation["pid"]);

    write_fixture(&fixture_path, true)?;
    let retired = shim.prompt(&private, "channel", PRIVATE)?;
    assert!(retired.pointer("/error/message").is_some_and(|message| {
        message
            .as_str()
            .is_some_and(|message| message.contains("membership changed"))
    }));

    let missing_context = shim.new_session(temp.path())?;
    let rejected = shim.request(
        "session/prompt",
        json!({
            "sessionId": missing_context,
            "prompt": [{"type": "text", "text": "ordinary user content"}]
        }),
    )?;
    assert!(rejected.pointer("/error/message").is_some());

    let logs = shim.finish()?;
    for decision in [
        "membership_resolution",
        "domain_selection",
        "credential_inheritance",
        "mcp_credential",
        "global_memory",
        "domain_memory_read",
        "domain_memory_write",
        "membership_epoch",
        "response_flow",
        "buzz_context",
        "os_sandbox",
    ] {
        assert!(
            logs.contains(decision),
            "missing security decision {decision}"
        );
    }
    assert!(logs.contains("not_enforced"));
    assert!(!logs.contains("owner-private-key"));
    assert!(!logs.contains("owner-attestation"));
    assert!(!logs.contains("private global memory"));
    Ok(())
}

fn observation(response: Value) -> Result<Value> {
    response
        .pointer("/result/_meta/observation")
        .cloned()
        .with_context(|| format!("prompt failed: {response}"))
}

fn write_fixture(path: &Path, changed_private_membership: bool) -> Result<()> {
    let alice = "a".repeat(64);
    let bob = "b".repeat(64);
    let mallory = "c".repeat(64);
    let mut members = HashMap::from([
        (PRIVATE.to_string(), vec![alice.clone(), bob.clone()]),
        (DM.to_string(), vec![alice, bob]),
    ]);
    if changed_private_membership {
        members
            .get_mut(PRIVATE)
            .context("private fixture")?
            .push(mallory);
    }
    std::fs::write(
        path,
        serde_json::to_vec_pretty(&json!({
            "channels": [
                {"channel_id": PUBLIC_A, "name": "test", "channel_type": "stream", "visibility": "public", "archived": false},
                {"channel_id": PUBLIC_B, "name": "test", "channel_type": "stream", "visibility": "public", "archived": false},
                {"channel_id": PRIVATE, "name": "test", "channel_type": "stream", "visibility": "private", "archived": false},
                {"channel_id": DM, "name": "test", "channel_type": "dm", "visibility": "private", "archived": false}
            ],
            "members": members
        }))?,
    )?;
    Ok(())
}
