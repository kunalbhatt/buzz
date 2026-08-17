#![deny(unsafe_code)]

use std::collections::HashMap;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
struct Fixture {
    channels: Vec<Value>,
    members: HashMap<String, Vec<String>>,
}

fn main() -> Result<()> {
    let fixture_path = std::env::var_os("FAKE_BUZZ_FIXTURE")
        .map(PathBuf::from)
        .context("FAKE_BUZZ_FIXTURE is required")?;
    let fixture: Fixture = serde_json::from_slice(
        &std::fs::read(&fixture_path)
            .with_context(|| format!("read {}", fixture_path.display()))?,
    )
    .with_context(|| format!("parse {}", fixture_path.display()))?;
    let args = std::env::args().skip(1).collect::<Vec<_>>();

    if contains_sequence(&args, &["channels", "list"]) {
        let memberships = fixture
            .channels
            .iter()
            .map(|channel| {
                serde_json::json!({
                    "channel_id": channel.get("channel_id"),
                    "name": channel.get("name"),
                })
            })
            .collect::<Vec<_>>();
        println!("{}", serde_json::to_string(&memberships)?);
        return Ok(());
    }
    if contains_sequence(&args, &["channels", "search"]) {
        println!("{}", serde_json::to_string(&fixture.channels)?);
        return Ok(());
    }
    if contains_sequence(&args, &["channels", "members"]) {
        let channel = args
            .windows(2)
            .find_map(|pair| (pair[0] == "--channel").then_some(pair[1].as_str()))
            .context("channels members requires --channel")?;
        let members = fixture
            .members
            .get(channel)
            .with_context(|| format!("fixture has no members for {channel}"))?;
        println!("{}", serde_json::to_string(members)?);
        return Ok(());
    }
    bail!("unsupported fake buzz invocation: {}", args.join(" "))
}

fn contains_sequence(args: &[String], sequence: &[&str]) -> bool {
    args.windows(sequence.len()).any(|window| {
        window
            .iter()
            .map(String::as_str)
            .eq(sequence.iter().copied())
    })
}
