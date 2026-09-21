use std::path::Path;
use std::process::Command;
use std::time::Duration;

use crate::managed_agents::AcpAvailabilityStatus;

/// The oldest `codex-acp` version supported by Buzz managed agents.
///
/// Older 1.x adapters are detected successfully, but can still bundle a Codex runtime
/// that cannot use newer models. Adapter 1.6.2 bundles Codex 0.148.x, which rejects
/// GPT-6 Astra even when the separately installed Codex CLI has been updated.
/// Published adapter 1.10.0 depends on `@openai/codex ^0.153.3`.
///
/// Bump policy: raise this only when a newer adapter fixes a defect that breaks managed
/// agents, and only to a version already published on npm — every user below the floor is
/// offered a reinstall on their next discovery pass.
pub(crate) const MIN_CODEX_ACP_VERSION: (u64, u64, u64) = (1, 10, 0);

/// Probe the full version of a `codex-acp` binary by running `--version`.
///
/// The 1.x adapter (`@agentclientprotocol/codex-acp`) outputs
/// `@agentclientprotocol/codex-acp <major>.<minor>.<patch>` on stdout and exits 0.
/// The old 0.16.x adapter (`@zed-industries/codex-acp`) is a Rust binary that does
/// not recognise `--version` and exits non-zero.
///
/// Returns the `(major, minor, patch)` triple on success, `None` on any failure
/// (non-zero exit, unparseable output, timeout, or missing binary).
///
/// The parse is deliberately strict: exactly three numeric dot-separated components.
/// Partial versions (`1.2`) and prerelease tags (`1.2.0-rc1`) return `None` and so
/// classify as [`AcpAvailabilityStatus::AdapterOutdated`] — failing closed offers a
/// reinstall rather than running an adapter whose version cannot be compared.
///
/// Probes use the shared bounded command runner: a five-second deadline,
/// capped output, and process-tree cleanup on every exit path.
#[cfg(test)]
pub(crate) fn probe_codex_acp_version(binary_path: &Path) -> Option<(u64, u64, u64)> {
    probe_codex_acp_version_with_path(
        binary_path,
        crate::managed_agents::readiness::cli_probe::augmented_path().as_deref(),
    )
}
pub(crate) fn probe_codex_acp_version_with_path(
    binary_path: &Path,
    augmented_path: Option<&str>,
) -> Option<(u64, u64, u64)> {
    probe_codex_version(
        binary_path,
        &["--version"],
        "@agentclientprotocol/codex-acp",
        augmented_path,
    )
}

fn probe_codex_version(
    binary_path: &Path,
    args: &[&str],
    product: &str,
    augmented_path: Option<&str>,
) -> Option<(u64, u64, u64)> {
    let mut command = Command::new(binary_path);
    command.args(args);
    if let Some(path) = augmented_path {
        command.env("PATH", path);
    }
    let output = super::bounded_command::output_with_timeout(command, Duration::from_secs(5))?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut words = stdout.split_whitespace();
    if words.next()? != product {
        return None;
    }
    let version = super::codex_updates::parse_version(words.next()?)?;
    words.next().is_none().then_some(version)
}

/// Classifies a resolved codex-acp binary path as [`AcpAvailabilityStatus::Available`]
/// or [`AcpAvailabilityStatus::AdapterOutdated`].
///
/// The 0.16.x adapter (`@zed-industries/codex-acp`) does not recognise `--version`
/// and exits non-zero — that probe failure yields `AdapterOutdated`. An adapter is
/// available only when both the adapter and its actual Codex runtime pass the
/// version floors and no newer stable adapter was found by discovery.
///
/// Used by `discover_acp_runtimes`, `cli_login_requirements`, and
/// `install_acp_runtime_blocking` so the version-gate logic is not duplicated.
pub(crate) fn codex_adapter_availability(path: &Path) -> AcpAvailabilityStatus {
    if codex_adapter_is_outdated_with_path(
        path,
        crate::managed_agents::readiness::cli_probe::augmented_path().as_deref(),
    ) {
        AcpAvailabilityStatus::AdapterOutdated
    } else {
        AcpAvailabilityStatus::Available
    }
}

/// Returns `true` when the codex-acp binary at `path` is below
/// [`MIN_CODEX_ACP_VERSION`] or cannot be probed using `augmented_path`. Thin wrapper
/// around [`codex_adapter_is_outdated_with_path`].
#[cfg(test)]
pub(crate) fn codex_adapter_is_outdated(path: &Path) -> bool {
    codex_adapter_is_outdated_with_path(
        path,
        crate::managed_agents::readiness::cli_probe::augmented_path().as_deref(),
    )
}

/// Returns `true` when the codex-acp binary at `path` is below
/// the supported floors, a newer stable release is cached, or either version
/// cannot be probed with the supplied PATH.
pub(crate) fn codex_adapter_is_outdated_with_path(
    path: &Path,
    augmented_path: Option<&str>,
) -> bool {
    let adapter = probe_codex_acp_version_with_path(path, augmented_path);
    if !matches!(adapter, Some(version) if version >= MIN_CODEX_ACP_VERSION) {
        return true;
    }
    // `cli --version` is intercepted by the adapter and returns its own version.
    // `cli -V` reaches the exact Codex runtime that this adapter will launch,
    // including inherited CODEX_PATH overrides; probing `codex` on PATH can check a different install.
    let cli = probe_codex_version(path, &["cli", "-V"], "codex-cli", augmented_path);
    super::codex_updates::needs_update(adapter, cli, super::codex_updates::latest_cached())
}
