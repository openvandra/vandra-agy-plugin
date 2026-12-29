# vandra-agy-plugin

External [Vandra](https://github.com/openvandra/vandra) `agent/3` plugin for Google Antigravity CLI (`agy`) backed by [`herdr-core`](https://github.com/herdrdev/herdr-core) (default) or [Superlogical Rex](https://www.superlogical.com/rex/docs/what-is-rex) (`--backend=rex`).

## Features

- **Native Live Terminal Passthrough (`terminal_stream`)**: Full 1:1 framed bridge to `herdr-core` with `SIZE_CONTROL`, `AUTOMATIC_INPUT` (emulator query reply isolation), `FOCUS`, `FACTS` (light/dark display colors & cell pixels), `observe` read-only mode, touch `typing`/`release`, scrollback `history`, passive reconnect (`resumed`), structured `reason`/`exit_code`/`signal`, and `Cmd+V` image/file paste (`terminal-put`).
- **Optional Superlogical Rex Backend (`--backend=rex`)**: Launches AGY sessions inside Rex Server panes (`rex new`/`rex run`, `rex send --submit`, `rex send-key`, `rex capture --format=vt`, `rex events --json`), letting you view and take over the exact same live AGY session from Rex Mac/iOS apps.
- **OSC 7501 Status & Live Title Sync**: Explicitly enables `AGY_CLI_OSC7501=on`, decodes full OSC 7501 status (`state`, `kind`, `app`, `title`, `msg`), and syncs AGY conversation titles into Vandra via `titles` and `terminal_title`.
- **Full Multi-Account Isolation & Mid-Session Switching**: Matches Vandra's `agy-acp` account support (`agent_accounts`, `agent_account_switch`, headless `agy login --no-browser`, per-account `HOME` isolation, macOS `git`/`gh` wrappers, per-account models & quota limits, and crash-safe SQLite session transfer).
- **Structured Chat & Transcript Projection**: Reads AGY's native `transcript.jsonl` + `transcript_full.jsonl`, streams live items (`output/live`), projects thinking/text/tool calls/results/diffs/usage, and bridges AGY approval, subagent, and multi-select question dialogs through Vandra's `output/ask`.
- **Full Vandra MCP Tool Callbacks (`output/call`)**: Bundles `vandra-agy-plugin mcp-shim` (env-gated via `VANDRA_MCP_*` so standalone `agy` usage stays untouched) backed by a per-plugin `0600` Unix socket broker.
- **Persistent Sessions Across Restarts**: Keeps running `agy` processes alive across Vandra Node restarts and plugin updates (`detach`, `processes`, `stops`, `dormant`).

## Requirements

- `agy` CLI installed (`~/.local/bin/agy` or on `PATH`)
- Terminal backend:
  - Default: `herdr-core` (`curl -fsSL https://releases.herdr.dev/core/install.sh | sh`)
  - Optional Rex backend: Superlogical `rex` CLI installed (`--backend=rex` or `VANDRA_AGY_BACKEND=rex`)
- Vandra Node with `terminal_stream` support

## Build

```sh
go build -o vandra-agy-plugin ./cmd/vandra-agy-plugin
```

## Run with Vandra

Register the plugin on a Vandra Node (choose any non-shipped ID such as `agy-herdr` or `agy-rex`):

```sh
# Default (herdr-core backend)
vandra --plugin agy-herdr=/path/to/vandra-agy-plugin

# Optional Superlogical Rex backend (via env or wrapper script passing --backend=rex)
VANDRA_AGY_BACKEND=rex vandra --plugin agy-rex=/path/to/vandra-agy-plugin
```

Rex backend options (flags or environment variables):
- `--backend=herdr|rex` (`VANDRA_AGY_BACKEND`)
- `--rex-bin` (`REX_BIN`) — explicit path to `rex` CLI
- `--rex-server` (`REX_SERVER`) — connect to a specific Rex server
- `--rex-host` (`REX_HOST`) — run AGY blocks on a specific Rex remote host
- `--rex-session` (`REX_VANDRA_SESSION`) — place all Vandra AGY blocks inside one shared Rex session instead of one Rex session per conversation

## Verify with Vandra

```sh
vandra plugin check ./vandra-agy-plugin
```

## License

MIT
