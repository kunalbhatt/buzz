#![deny(unsafe_code)]

mod audience;
mod broker;
mod memory;
mod policy;
mod sanitize;
mod worker;

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Result};
use broker::{Broker, BrokerConfig};
use clap::{Parser, ValueEnum};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LogFormat {
    Pretty,
    Json,
}

#[derive(Debug, Parser)]
#[command(
    name = "buzz-acp-audience-shim",
    about = "Audience-scoped ACP broker experiment"
)]
struct Args {
    /// Root for per-domain retained memory and worker state.
    #[arg(long)]
    state_root: PathBuf,

    /// Authenticated Buzz CLI used to resolve channel metadata and membership.
    #[arg(long, default_value = "buzz")]
    buzz_command: PathBuf,

    /// Maximum domain-history bytes injected into a fresh ACP session.
    #[arg(long, default_value_t = 64 * 1024)]
    memory_max_bytes: usize,

    /// Timeout for each membership-resolution CLI call.
    #[arg(long, default_value_t = 10)]
    membership_timeout_secs: u64,

    /// Optional JSON policy defining bot, requester, domain, and operation capabilities.
    #[arg(long)]
    policy: Option<PathBuf>,

    /// Human-readable or JSON logs. Logs always go to stderr.
    #[arg(long, value_enum, default_value_t = LogFormat::Pretty)]
    log_format: LogFormat,

    /// Downstream ACP agent command and arguments.
    #[arg(last = true, required = true, num_args = 1.., allow_hyphen_values = true)]
    downstream: Vec<OsString>,
}

fn init_logging(format: LogFormat) -> Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("buzz_acp_audience_shim=info,security_decision=info"));
    match format {
        LogFormat::Pretty => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .with_target(true)
            .try_init()
            .map_err(|error| anyhow::anyhow!("initialize logging: {error}"))?,
        LogFormat::Json => tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .with_target(true)
            .try_init()
            .map_err(|error| anyhow::anyhow!("initialize JSON logging: {error}"))?,
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    init_logging(args.log_format)?;

    let Some((downstream_command, downstream_args)) = args.downstream.split_first() else {
        bail!("downstream ACP command is required after --");
    };

    let config = BrokerConfig {
        state_root: args.state_root,
        buzz_command: args.buzz_command,
        membership_timeout: std::time::Duration::from_secs(args.membership_timeout_secs),
        memory_max_bytes: args.memory_max_bytes,
        downstream_command: PathBuf::from(downstream_command),
        downstream_args: downstream_args.to_vec(),
        policy: policy::PolicyConfig::load(args.policy.as_deref())?,
    };

    let broker = Arc::new(Broker::new(config).await?);
    broker.run().await
}
