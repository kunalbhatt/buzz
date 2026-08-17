# Rust ACP audience broker experiment

This experiment tests how much coarse information-flow isolation can be added by replacing an agent's configured ACP command. It remains useful as a transport and worker-routing prototype, but it is not the canonical policy boundary: an external ACP process receives rendered prompts too late to authenticate Buzz events or label every piece of context assembled by `buzz-acp`.

The corresponding harness prototype now lives behind `buzz-acp --information-flow audit`. That hook sees typed, signed events before prompt rendering and is the source of truth for rule evaluation. The shim remains standalone so its process-routing ideas can be tested without changing the relay or desktop app.

The broker is an ACP server to `buzz-acp` and an ACP client to the existing agent:

```text
buzz-acp
    |
    | ACP over stdio
    v
buzz-acp-audience-shim       owns Buzz credentials and resolves membership
    |-- public:<relay> worker       #general and #random sessions
    |-- private:<channel>:<epoch>   restricted-channel sessions
    `-- dm:<channel>:<epoch>        DM sessions
```

`session/new` does not include the Buzz channel UUID. The broker therefore returns a virtual session ID and waits for the first `session/prompt`. `buzz-acp` places its generated `[Context]` block first in that prompt. The broker reads the scope and channel UUID from that block, resolves the channel using the authenticated `buzz` CLI, chooses an execution domain, and only then creates the real downstream ACP session.

## Internal model

The Rust implementation represents the lifecycle as typestates:

```text
Session<AwaitingAudience>
    -- authenticated audience resolution --> Session<BoundToDomain>
    -- membership change -----------------> Session<Retired>
```

The runtime map erases those states into a `SessionState` enum at the JSON-RPC boundary, but each variant contains a complete typed state. A bound session always has its audience, worker, downstream session ID, and memory state together. A retired session cannot be forwarded to an agent.

`DomainId` and `ReaderSetDigest` are distinct newtypes. Private and DM domain identity includes a digest of the current sorted reader set:

```text
private:<channel UUID>:<reader-set digest>
dm:<channel UUID>:<reader-set digest>
```

Public channels deliberately share `public:<relay digest>`. This implements the coarse policy where information from any public Buzz channel may flow to any other public Buzz channel on the same relay.

## Membership resolution

For every prompt, the broker runs authenticated read-only Buzz queries:

```bash
buzz --format compact channels list --member --limit 1000
buzz channels search --query <trusted-channel-name> --exact --include-archived
buzz channels members --channel <channel-uuid>
```

The first query proves that the owner belongs to the channel. The metadata search returns the stable channel type, visibility, and archived fields, and the broker requires its UUID to match the UUID in Buzz's generated context block. Restricted channels and DMs also require a non-empty, valid reader set from the final query. Unknown, archived, malformed, or ambiguously classified channels fail closed.

The audience is re-resolved before every prompt. If a private channel or DM has a different reader-set digest, the broker kills that domain's worker and retires the virtual session. The caller must create a fresh session; the old process is never asked to forget information it has already seen.

## Domain-scoped memory

Each domain gets its own state directory. The broker records user text and streamed agent output in `domain-memory.jsonl` with mode `0600`. When it creates a fresh ACP session in the same domain, it injects a bounded tail of that history as an explicitly untrusted user content block.

Existing `[Agent Memory — core]` text is withheld because the broker cannot prove that global memory has a reader set compatible with the current domain. Public channels share public memory; each private channel and DM has separate retained memory.

## Credentials and passthrough behavior

The broker keeps `BUZZ_PRIVATE_KEY`, `BUZZ_AUTH_TAG`, and `BUZZ_RELAY_URL`. It removes them from both the downstream process environment and ACP `mcpServers[].env`. Other session parameters, model controls, notifications, updates, permission requests, and session-bound extension methods pass through with virtual/downstream session IDs translated in both directions.

Model and config changes received before the first prompt are held until the session is bound. Initialization capabilities and session model metadata are probed from the real agent instead of being hard-coded by the shim.

## Security-decision logs

Logs go to stderr so stdout remains valid ACP NDJSON. `--log-format json` produces structured records for decisions including:

- membership resolution and reader-set digest;
- execution-domain and worker selection;
- credential and global-memory withholding;
- domain-memory reads and writes;
- pre-bind control deferral;
- membership-epoch retirement; and
- the explicit absence of OS sandbox enforcement.

The logs never include private keys, auth attestations, message text, or member public keys.

## Build and test

```bash
. ./bin/activate-hermit
cargo test --manifest-path experiments/acp-audience-shim/Cargo.toml
```

The end-to-end test runs the real Rust broker against fake ACP and Buzz executables. It verifies public-worker sharing, private and DM separation, credential stripping, global-memory stripping, domain-memory reuse, fail-closed context parsing, membership-change retirement, and security-decision logs.

To place another ACP agent behind the broker:

```bash
cargo run --manifest-path experiments/acp-audience-shim/Cargo.toml \
  --bin buzz-acp-audience-shim -- \
  --state-root /absolute/path/to/audience-state \
  --buzz-command /absolute/path/to/buzz \
  --log-format json \
  -- /absolute/path/to/downstream-acp-agent [agent arguments...]
```

## Deliberately out of scope

This prototype does not apply a macOS sandbox, container, or VM boundary. Workers have separate processes and broker-selected state directories, but they can still access ambient host files, keychains, processes, and networks using whatever authority the host gives them. The broker logs `os_sandbox=not_enforced` whenever it binds a worker so this limitation is not mistaken for an enforced guarantee.

It also does not solve integrity attacks in which public or internet-originated text causes an owner-authorized tool to take a harmful action. CaMeL/FIDES-style provenance and authorization checks would be a separate layer. This experiment tests the narrower claim that the ACP insertion point can enforce Buzz audience separation, membership epochs, credential withholding, and retained-memory separation.
