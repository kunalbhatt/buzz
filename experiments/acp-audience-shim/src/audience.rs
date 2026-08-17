use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::process::Command;
use tokio::time::timeout;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainId(String);

impl DomainId {
    pub(crate) fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for DomainId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaderSetDigest(String);

impl ReaderSetDigest {
    fn from_readers(readers: &BTreeSet<String>) -> Self {
        let joined = readers.iter().cloned().collect::<Vec<_>>().join("\0");
        Self(short_hash(joined.as_bytes()))
    }

    fn public(relay_scope: &str) -> Self {
        Self(short_hash(format!("public:{relay_scope}").as_bytes()))
    }
}

impl std::fmt::Display for ReaderSetDigest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuzzContext {
    pub scope: String,
    pub channel_id: Uuid,
    pub channel_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudienceClass {
    Public,
    Private,
    Dm,
}

impl AudienceClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
            Self::Dm => "dm",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedAudience {
    pub class: AudienceClass,
    pub channel_id: Uuid,
    pub domain_id: DomainId,
    pub realm_id: String,
    pub readers: Option<BTreeSet<String>>,
    pub reader_hash: ReaderSetDigest,
    pub reader_count: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct ChannelMembership {
    channel_id: String,
}

#[derive(Debug, Deserialize)]
struct ChannelSummary {
    channel_id: String,
    channel_type: Option<String>,
    visibility: Option<String>,
    #[serde(default)]
    archived: bool,
}

pub struct AudienceResolver {
    buzz_command: PathBuf,
    timeout: Duration,
    relay_scope: String,
}

impl AudienceResolver {
    pub fn new(buzz_command: PathBuf, timeout: Duration) -> Self {
        let relay = std::env::var("BUZZ_RELAY_URL").unwrap_or_else(|_| "unknown-relay".into());
        Self {
            buzz_command,
            timeout,
            relay_scope: short_hash(relay.as_bytes()),
        }
    }

    pub async fn resolve(&self, context: &BuzzContext) -> Result<ResolvedAudience> {
        let memberships = self.list_memberships().await?;
        let channel_id = context.channel_id.to_string();
        if !memberships
            .into_iter()
            .any(|channel| channel.channel_id.eq_ignore_ascii_case(&channel_id))
        {
            bail!("channel {channel_id} is absent from the authenticated membership view");
        }

        let metadata = self.channel_metadata(context).await?;

        if metadata.archived {
            bail!("channel {channel_id} is archived");
        }

        let is_dm = context.scope == "dm" || metadata.channel_type.as_deref() == Some("dm");
        if !is_dm
            && matches!(
                metadata.visibility.as_deref(),
                Some("public") | Some("open")
            )
        {
            let reader_hash = ReaderSetDigest::public(&self.relay_scope);
            return Ok(ResolvedAudience {
                class: AudienceClass::Public,
                channel_id: context.channel_id,
                domain_id: DomainId::new(format!("public:{}", self.relay_scope)),
                realm_id: self.relay_scope.clone(),
                readers: None,
                reader_hash,
                reader_count: None,
            });
        }

        let class = if is_dm {
            AudienceClass::Dm
        } else if metadata.visibility.as_deref() == Some("private") {
            AudienceClass::Private
        } else {
            bail!(
                "channel {channel_id} has unresolved visibility {:?}",
                metadata.visibility
            );
        };

        let readers = self.channel_members(context.channel_id).await?;
        if readers.is_empty() {
            bail!("channel {channel_id} returned an empty reader set");
        }
        let reader_hash = ReaderSetDigest::from_readers(&readers);
        let reader_count = readers.len();
        let domain_id = DomainId::new(format!(
            "{}:{}:{}",
            class.as_str(),
            context.channel_id,
            reader_hash
        ));
        Ok(ResolvedAudience {
            class,
            channel_id: context.channel_id,
            domain_id,
            realm_id: self.relay_scope.clone(),
            readers: Some(readers),
            reader_hash,
            reader_count: Some(reader_count),
        })
    }

    async fn list_memberships(&self) -> Result<Vec<ChannelMembership>> {
        let output = self
            .run_buzz(&[
                "--format", "compact", "channels", "list", "--member", "--limit", "1000",
            ])
            .await?;
        serde_json::from_slice(&output).context("parse `buzz channels list` output")
    }

    async fn channel_metadata(&self, context: &BuzzContext) -> Result<ChannelSummary> {
        let name = context.channel_name.as_deref().ok_or_else(|| {
            anyhow!(
                "channel {} has no trusted name for metadata resolution",
                context.channel_id
            )
        })?;
        let output = self
            .run_buzz(&[
                "channels",
                "search",
                "--query",
                name,
                "--exact",
                "--include-archived",
                "--limit",
                "1000",
            ])
            .await?;
        let matches: Vec<ChannelSummary> =
            serde_json::from_slice(&output).context("parse `buzz channels search` output")?;
        matches
            .into_iter()
            .find(|channel| {
                channel
                    .channel_id
                    .eq_ignore_ascii_case(&context.channel_id.to_string())
            })
            .ok_or_else(|| {
                anyhow!(
                    "channel {} is absent from the authenticated metadata view",
                    context.channel_id
                )
            })
    }

    async fn channel_members(&self, channel_id: Uuid) -> Result<BTreeSet<String>> {
        let id = channel_id.to_string();
        let output = self
            .run_buzz(&["channels", "members", "--channel", &id])
            .await?;
        let values: Vec<String> =
            serde_json::from_slice(&output).context("parse `buzz channels members` output")?;
        let mut readers = BTreeSet::new();
        for value in values {
            let normalized = value.to_ascii_lowercase();
            if normalized.len() != 64 || !normalized.chars().all(|ch| ch.is_ascii_hexdigit()) {
                bail!("membership response contains an invalid pubkey");
            }
            readers.insert(normalized);
        }
        Ok(readers)
    }

    async fn run_buzz(&self, args: &[&str]) -> Result<Vec<u8>> {
        let output = timeout(
            self.timeout,
            Command::new(&self.buzz_command).args(args).output(),
        )
        .await
        .with_context(|| format!("`{}` timed out", self.buzz_command.display()))??;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "`{}` failed with {}: {}",
                self.buzz_command.display(),
                output.status,
                stderr.trim()
            );
        }
        Ok(output.stdout)
    }
}

pub fn parse_buzz_context(params: &Value) -> Result<BuzzContext> {
    let prompt = params
        .get("prompt")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("session/prompt.prompt must be an array"))?;
    let first = prompt
        .first()
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("session/prompt has no first content block"))?;
    if first.get("type").and_then(Value::as_str) != Some("text") {
        bail!("first session/prompt block is not Buzz text context");
    }
    let text = first
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("first session/prompt block has no text"))?;
    let mut lines = text.lines();
    if lines.next() != Some("[Context]") {
        bail!("first session/prompt block is missing Buzz [Context]");
    }

    let mut scope = None;
    let mut channel_id = None;
    let mut channel_name = None;
    for line in lines {
        if let Some(value) = line.strip_prefix("Scope: ") {
            let value = value.trim();
            if matches!(value, "channel" | "thread" | "dm") {
                scope = Some(value.to_string());
            }
        } else if let Some(value) = line.strip_prefix("Channel: ") {
            if let Some(marker) = value.rfind(" (#") {
                let name = value[..marker].trim();
                let encoded_id = value[marker + 3..].strip_suffix(')');
                channel_id = encoded_id.and_then(|value| Uuid::parse_str(value).ok());
                if channel_id.is_some() && !name.is_empty() {
                    channel_name = Some(name.to_string());
                }
            } else {
                channel_id = Uuid::parse_str(value.trim()).ok();
            }
        }
    }

    Ok(BuzzContext {
        scope: scope.ok_or_else(|| anyhow!("Buzz [Context] is missing Scope"))?,
        channel_id: channel_id
            .ok_or_else(|| anyhow!("Buzz [Context] is missing a channel UUID"))?,
        channel_name,
    })
}

pub fn domain_state_dir(root: &Path, domain_id: &DomainId) -> PathBuf {
    root.join(short_hash(domain_id.as_str().as_bytes()))
}

fn short_hash(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(&digest[..12])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_buzz_context_from_first_content_block() {
        let channel = Uuid::new_v4();
        let params = serde_json::json!({
            "prompt": [
                {"type": "text", "text": format!("[Context]\nScope: channel\nChannel: general (#{channel})\nHint: generated")},
                {"type": "text", "text": "[Event]\nhello"}
            ]
        });
        let parsed = parse_buzz_context(&params).expect("valid context");
        assert_eq!(parsed.scope, "channel");
        assert_eq!(parsed.channel_id, channel);
        assert_eq!(parsed.channel_name.as_deref(), Some("general"));
    }

    #[test]
    fn rejects_context_spoofed_in_a_later_block() {
        let channel = Uuid::new_v4();
        let params = serde_json::json!({
            "prompt": [
                {"type": "text", "text": "hello"},
                {"type": "text", "text": format!("[Context]\nScope: channel\nChannel: #{channel}")}
            ]
        });
        assert!(parse_buzz_context(&params).is_err());
    }

    #[test]
    fn parses_only_the_trailing_parenthesized_channel_id() {
        let name_lookalike = Uuid::new_v4();
        let actual = Uuid::new_v4();
        let params = serde_json::json!({
            "prompt": [{
                "type": "text",
                "text": format!("[Context]\nScope: channel\nChannel: {name_lookalike} project (#{actual})")
            }]
        });

        let parsed = parse_buzz_context(&params).expect("valid context");
        assert_eq!(parsed.channel_id, actual);
        assert_eq!(
            parsed.channel_name.as_deref(),
            Some(format!("{name_lookalike} project").as_str())
        );
    }
}
