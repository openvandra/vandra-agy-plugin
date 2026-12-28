# vandra-agy-plugin

External [Vandra](https://github.com/openvandra/vandra) `agent/3` plugin for Google Antigravity CLI (`agy`) backed by [`herdr-core`](https://github.com/herdrdev/herdr-core).

## Features

- **Native Live Terminal Passthrough (`terminal_stream`)**: Full 1:1 framed bridge to `herdr-core` with `SIZE_CONTROL`, `AUTOMATIC_INPUT` (emulator query reply isolation), `FOCUS`, `FACTS` (light/dark display colors & cell pixels), `observe` read-only mode, touch `typing`/`release`, scrollback `history`, passive reconnect (`resumed`), structured `reason`/`exit_code`/`signal`, and `Cmd+V` image/file paste (`terminal-put`).
- **Structured Chat & Transcript Projection**: Reads AGY's native `transcript.jsonl` + `transcript_full.jsonl`, streams live items (`output/live`), projects thinking/text/tool calls/results/usage, and surfaces AGY approval dialogs through Vandra's `output/ask`.
- **Full Vandra MCP Tool Callbacks (`output/call`)**: Bundles `vandra-agy-plugin mcp-shim` (env-gated via `VANDRA_MCP_*` so standalone `agy` usage sees an empty tool list and stays untouched) backed by a per-plugin `0600` Unix socket broker.
- **Persistent Sessions Across Restarts**: `herdr-core` keeps running `agy` processes alive across Vandra Node restarts and plugin updates (`detach`, `processes`, `stops`, `dormant`).

## Requirements

- `agy` CLI installed (`~/.local/bin/agy` or on `PATH`)
- `herdr-core` installed (`curl -fsSL https://releases.herdr.dev/core/install.sh | sh`)
- Vandra Node with `terminal_stream` support

## Build

```sh
go build -o vandra-agy-plugin ./cmd/vandra-agy-plugin
```

## Run with Vandra

Register the plugin on a Vandra Node (choose any non-shipped ID such as `agy-herdr`):

```sh
vandra --plugin agy-herdr=/path/to/vandra-agy-plugin
```

## Verify with Vandra

```sh
vandra plugin check ./vandra-agy-plugin
```

## License

MIT
