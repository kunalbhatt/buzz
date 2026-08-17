use std::collections::BTreeSet;

use serde_json::Value;

pub const STRIPPED_ENV: &[&str] = &["BUZZ_AUTH_TAG", "BUZZ_PRIVATE_KEY", "BUZZ_RELAY_URL"];

#[derive(Debug, Default)]
pub struct SanitizeReport {
    pub removed_mcp_env: BTreeSet<String>,
    pub removed_core_memory: bool,
}

pub fn session_new(params: &Value) -> (Value, SanitizeReport) {
    let mut sanitized = params.clone();
    let mut report = SanitizeReport::default();

    if let Some(servers) = sanitized
        .get_mut("mcpServers")
        .and_then(Value::as_array_mut)
    {
        for server in servers {
            let Some(env) = server.get_mut("env") else {
                continue;
            };
            if let Some(entries) = env.as_array_mut() {
                entries.retain(|entry| {
                    let name = entry.get("name").and_then(Value::as_str);
                    let remove = name.is_some_and(|name| STRIPPED_ENV.contains(&name));
                    if let Some(name) = name.filter(|_| remove) {
                        report.removed_mcp_env.insert(name.to_string());
                    }
                    !remove
                });
            } else if let Some(entries) = env.as_object_mut() {
                for name in STRIPPED_ENV {
                    if entries.remove(*name).is_some() {
                        report.removed_mcp_env.insert((*name).to_string());
                    }
                }
            }
        }
    }

    if let Some(prompt) = sanitized
        .get("systemPrompt")
        .and_then(Value::as_str)
        .map(str::to_string)
    {
        let stripped = strip_core_memory(&prompt);
        report.removed_core_memory |= stripped != prompt;
        sanitized["systemPrompt"] = Value::String(stripped);
    }
    if let Some(prompt) = sanitized
        .pointer("/_meta/systemPrompt/append")
        .and_then(Value::as_str)
        .map(str::to_string)
    {
        let stripped = strip_core_memory(&prompt);
        report.removed_core_memory |= stripped != prompt;
        sanitized["_meta"]["systemPrompt"]["append"] = Value::String(stripped);
    }

    (sanitized, report)
}

fn strip_core_memory(prompt: &str) -> String {
    const HEADER: &str = "[Agent Memory — core]";
    let Some(start) = prompt.find(HEADER) else {
        return prompt.to_string();
    };
    let section_start = if start >= 2 && &prompt[start - 2..start] == "\n\n" {
        start - 2
    } else {
        start
    };
    let after_header = start + HEADER.len();
    let section_end = prompt[after_header..]
        .find("\n\n[")
        .map(|offset| after_header + offset)
        .unwrap_or(prompt.len());
    let mut result = String::with_capacity(prompt.len());
    result.push_str(&prompt[..section_start]);
    result.push_str(&prompt[section_end..]);
    result.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_global_core_without_removing_following_sections() {
        let prompt = "[Base]\nbase\n\n[Agent Memory — core]\nsecret\n\n[Channel Canvas]\ncanvas";
        assert_eq!(
            strip_core_memory(prompt),
            "[Base]\nbase\n\n[Channel Canvas]\ncanvas"
        );
    }
}
