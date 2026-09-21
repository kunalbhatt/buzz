//! Codex compatibility and cached stable-release discovery.
//!
//! Only catalog discovery performs network I/O. Spawn/readiness/install planning
//! use the same cached result, so they cannot disagree about an Update action.

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

type Version = (u64, u64, u64);

// Astra's minimum Codex version. Check the adapter's actual CLI, not the CLI on PATH.
const MIN_CODEX_VERSION: Version = (0, 153, 0);
const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const RETRY_INTERVAL: Duration = Duration::from_secs(5 * 60);
const REGISTRY_URL: &str = "https://registry.npmjs.org/@agentclientprotocol%2fcodex-acp/latest";

#[derive(Default)]
struct ReleaseCache {
    latest: Option<Version>,
    next_check: Option<Instant>,
}

fn cache() -> &'static Mutex<ReleaseCache> {
    static CACHE: OnceLock<Mutex<ReleaseCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(ReleaseCache::default()))
}

pub(super) fn parse_version(value: &str) -> Option<Version> {
    let mut parts = value.split('.');
    let version = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    parts.next().is_none().then_some(version)
}

pub(super) fn needs_update(
    adapter: Option<Version>,
    cli: Option<Version>,
    latest: Option<Version>,
) -> bool {
    match (adapter, cli) {
        (Some(adapter), Some(cli)) => {
            adapter < super::codex_version::MIN_CODEX_ACP_VERSION
                || cli < MIN_CODEX_VERSION
                || latest.is_some_and(|latest| adapter < latest)
        }
        _ => true,
    }
}

pub(super) fn latest_cached() -> Option<Version> {
    cache().lock().ok().and_then(|cache| cache.latest)
}

/// Refresh the cached stable Codex adapter release during catalog discovery.
pub(crate) fn refresh() {
    refresh_with(|| fetch_latest(REGISTRY_URL), cache(), Instant::now());
}

fn refresh_with(
    fetch: impl FnOnce() -> Option<Version>,
    cache: &Mutex<ReleaseCache>,
    now: Instant,
) {
    {
        let Ok(mut cache) = cache.lock() else {
            return;
        };
        if cache.next_check.is_some_and(|next| now < next) {
            return;
        }
        // Reserve this check before releasing the lock to avoid parallel requests.
        cache.next_check = Some(now + RETRY_INTERVAL);
    }
    if let Some(latest) = fetch() {
        if let Ok(mut cache) = cache.lock() {
            cache.latest = Some(latest);
            cache.next_check = Some(now + CHECK_INTERVAL);
        }
    }
    // Offline/registry failures keep the last known release, or just the local
    // compatibility floors when no successful check has happened yet.
}

fn fetch_latest(url: &str) -> Option<Version> {
    use std::io::Read;

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .ok()?;
    let response = client.get(url).send().ok()?.error_for_status().ok()?;
    let mut body = String::new();
    response.take(64 * 1024).read_to_string(&mut body).ok()?;
    let package: serde_json::Value = serde_json::from_str(&body).ok()?;
    if package.get("name")?.as_str()? != "@agentclientprotocol/codex-acp" {
        return None;
    }
    parse_version(package.get("version")?.as_str()?)
}

#[cfg(test)]
mod tests;
