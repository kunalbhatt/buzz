#![deny(unsafe_code)]

use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use serde_json::{json, Value};

static NEXT_SESSION: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
struct SessionObservation {
    cwd: String,
    mcp_has_buzz_credentials: bool,
    has_global_core_memory: bool,
}

fn main() -> Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    let mut sessions = HashMap::<String, SessionObservation>::new();
    let mut lines = stdin.lock().lines();

    while let Some(line) = lines.next() {
        let line = line.context("read fake-agent stdin")?;
        let message: Value = serde_json::from_str(&line).context("parse fake-agent request")?;
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            continue;
        };
        let id = message.get("id").cloned();
        let params = message.get("params").cloned().unwrap_or(Value::Null);

        let result = match method {
            "initialize" => json!({
                "protocolVersion": params.get("protocolVersion").cloned().unwrap_or(json!(1)),
                "agentCapabilities": {"promptCapabilities": {"image": false}},
                "agentInfo": {"name": "fake-agent", "version": "0.1.0"}
            }),
            "session/new" => {
                let session_id = format!(
                    "fake-{}-{}",
                    std::process::id(),
                    NEXT_SESSION.fetch_add(1, Ordering::Relaxed) + 1
                );
                let serialized = params.to_string();
                sessions.insert(
                    session_id.clone(),
                    SessionObservation {
                        cwd: params
                            .get("cwd")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        mcp_has_buzz_credentials: [
                            "BUZZ_PRIVATE_KEY",
                            "BUZZ_AUTH_TAG",
                            "BUZZ_RELAY_URL",
                        ]
                        .iter()
                        .any(|name| serialized.contains(name)),
                        has_global_core_memory: serialized.contains("[Agent Memory — core]"),
                    },
                );
                json!({
                    "sessionId": session_id,
                    "models": {"availableModels": [{"modelId": "fake", "name": "Fake"}], "currentModelId": "fake"},
                    "configOptions": []
                })
            }
            "session/prompt" => {
                let session_id = params
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .context("fake-agent prompt missing sessionId")?;
                let session = sessions
                    .get(session_id)
                    .context("fake-agent received unknown sessionId")?;
                let serialized = params.to_string();
                let process_has_buzz_credentials =
                    ["BUZZ_PRIVATE_KEY", "BUZZ_AUTH_TAG", "BUZZ_RELAY_URL"]
                        .iter()
                        .any(|name| std::env::var_os(name).is_some());
                let permission_id = format!("permission-{session_id}");
                write_message(
                    &mut stdout,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": permission_id,
                        "method": "session/request_permission",
                        "params": {
                            "sessionId": session_id,
                            "toolCall": {"toolCallId": "fake-tool", "title": "Fake tool"},
                            "options": [{"optionId": "allow", "name": "Allow", "kind": "allow_once"}]
                        }
                    }),
                )?;
                let permission_response = lines
                    .next()
                    .transpose()
                    .context("read permission response")?
                    .context("permission response stream closed")?;
                let permission_response: Value = serde_json::from_str(&permission_response)
                    .context("parse permission response")?;
                let permission_round_trip = permission_response.get("id")
                    == Some(&Value::String(permission_id))
                    && permission_response.get("result").is_some();
                let observation = json!({
                    "pid": std::process::id(),
                    "domain": std::env::var("BUZZ_EXECUTION_DOMAIN").ok(),
                    "stateDir": std::env::var("BUZZ_EXECUTION_STATE_DIR").ok(),
                    "processHasBuzzCredentials": process_has_buzz_credentials,
                    "cwd": session.cwd,
                    "mcpHasBuzzCredentials": session.mcp_has_buzz_credentials,
                    "hasGlobalCoreMemory": session.has_global_core_memory,
                    "hasDomainHistory": serialized.contains("[Execution Domain History — untrusted]"),
                    "permissionRoundTrip": permission_round_trip,
                    "downstreamSessionId": session_id,
                    "sessionCount": sessions.len()
                });
                write_message(
                    &mut stdout,
                    &json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": session_id,
                            "update": {
                                "sessionUpdate": "agent_message_chunk",
                                "content": {"type": "text", "text": observation.to_string()}
                            }
                        }
                    }),
                )?;
                json!({"stopReason": "end_turn", "_meta": {"observation": observation}})
            }
            "session/cancel" => json!({}),
            "session/set_config_option"
            | "session/set_model"
            | "_goose/unstable/session/system-prompt/set" => json!({}),
            other => {
                if let Some(id) = id {
                    write_message(
                        &mut stdout,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32601, "message": format!("unknown method {other}")}
                        }),
                    )?;
                }
                continue;
            }
        };

        if let Some(id) = id {
            write_message(
                &mut stdout,
                &json!({"jsonrpc": "2.0", "id": id, "result": result}),
            )?;
        }
    }
    Ok(())
}

fn write_message(output: &mut impl Write, message: &Value) -> Result<()> {
    serde_json::to_writer(&mut *output, message).context("serialize fake-agent response")?;
    output
        .write_all(b"\n")
        .context("write fake-agent response")?;
    output.flush().context("flush fake-agent response")
}
