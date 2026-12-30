# okproxy

okproxy makes a web application on your computer or in your home network
available on the internet, under your own domain. You run both ends yourself.

```
browser ──HTTPS──▶ okproxy server ◀──tunnel── okproxy client ──HTTP──▶ your application
                   (public address)            (Mac, Linux, behind NAT)
```

- **Zero third-party tooling.** Server, client, web UI, and CA tool are one
  static Go binary (~10 MB) built strictly with the **Go standard library and OS
  tools** (no external Go modules, no `go.sum`, no Node or Caddy on the server).
  The macOS menu bar shell (`macos/`) uses **Swift + AppKit** only, and the
  embedded client UI uses vendored **OkCore** static assets (`web/vendor/okcore/`)
  with no frontend build step.
- **Post-quantum tunnel.** ML-KEM-1024 + P-384 key exchange, ML-DSA-87 + P-384
  mutual authentication on both sides, with no downgrade or fallback.
- **Each domain belongs to one client.** Revoke a client and live sessions end
  within 5 seconds.
- **HTTP as it is.** Streaming uploads and downloads of any size, WebSockets,
  and server-sent events with per-stream flow control.
- **Stays up.** Reconnects automatically after sleep, network changes, and
  restarts, and supports simultaneous multipath lanes (Wi-Fi, Ethernet, USB).
- **Native HTTPS built in** (`--edge`), obtaining and renewing certificates via
  ACME on ports 80/443 without Caddy or another reverse proxy.

## Start Here: Fresh Server and One-by-One Client Rollout

Stand up an **entirely new Go server** and move clients **one at a time**,
leaving any existing legacy Node/Caddy server and legacy clients untouched:

1. **New Linux server + Linux/aZero clients:** follow
   [docs/fresh-install.md](docs/fresh-install.md) (`scripts/deploy/server-go.sh fresh`
   with `--local` or SSH, native `--edge` on ports 80/443 + 9443, and
   `scripts/deploy/client-go.sh`).
2. **macOS side-by-side client (`OkProxy Go.app`):** follow
   [docs/mac-fresh.md](docs/mac-fresh.md) (`macos/scripts/build.sh --prod` and
   `scripts/deploy/mac-fresh.sh`, installing into `~/Applications` with isolated
   state in `~/.okproxy-go` and no `sudo`).
3. **Move one client at a time (e.g. aZero/Linux and OkBrainCC/Mac):** follow
   [docs/client-rollout.md](docs/client-rollout.md) for registry publishing,
   verification, DNS cutover, and single-client rollback.
4. **Post-quantum security, CA boundaries, and incident response:** read
   [docs/pq-security.md](docs/pq-security.md).

### Fresh Paths at a Glance

| Target | Fresh Go paths (legacy untouched) |
|---|---|
| Admin CA machine | `~/.okproxy-ca/` (`ca.key` or `ca.sealed`, `registry.json`) — never put on the server |
| New Linux server | `/opt/okproxy-go/`, `/var/lib/okproxy/{server.okproxy,registry.json,acme/}`, unit `okproxy-go.service` |
| Linux / aZero client (`SCOPE=system`) | `/opt/okproxy-client-go/<name>/`, `/var/lib/okproxy-client/<name>.okproxy`, unit `okproxy-client-go-<name>.service` |
| Linux / aZero client (`SCOPE=user`, no sudo) | `~/.local/share/okproxy-client-go/<name>/`, `~/.okproxy-go/clients/<name>.okproxy`, user unit `okproxy-client-go-<name>.service` |
| macOS `OkProxy Go.app` (`--prod` / `--dev`) | `~/Applications/OkProxy Go[-Dev].app`, `~/.okproxy-go[-dev]/`, local UI `http://127.0.0.1:4781/` (`4782` dev) |
| Standalone `okproxy app` | `~/.okproxy-go/` (`~/.okproxy-go-dev/` with `--dev`), local UI `http://127.0.0.1:4781/` (`4782` dev) |
| Per-identity local lock (Go clients) | `~/.okproxy-locks/` (or `--lock-dir`) |

## OkBrainCC Integration

OkBrainCC embeds the Go `okproxy` client directly rather than relying on Node
or the legacy macOS app:

- **Pinned build from local checkout:** OkBrainCC pins a commit of this
  repository via `OKPROXY_COMMIT` and builds the static binary from a local
  checkout (`OKPROXY_DIR`, default `../okproxy`) into `Contents/MacOS/okproxy`,
  signing it with the app bundle.
- **Supervised child process:** OkBrainCC launches and monitors:
  ```bash
  okproxy client --owner OkBrainCC --status-fd 3 --exit-on-stdin-eof \
    --identity <path-to-client.okproxy> --target <host:port>
  ```
  `--status-fd 3` emits newline-delimited JSON status updates (connection state,
  lanes, expiry, traffic, errors), and `--exit-on-stdin-eof` ensures the tunnel
  stops cleanly whenever OkBrainCC exits. See [docs/client.md](docs/client.md#status-for-other-programs).
- **Same CA & lock safety:** Issue OkBrainCC its own `.okproxy` identity from
  your new server's CA (`./okproxy.sh ca issue-client`). Because `okproxy client` and
  `OkProxy Go.app` share the per-identity lock (`~/.okproxy-locks/`), two
  processes on the same Mac cannot accidentally use the same identity at once.

## Quick Start on One Machine

You need Go 1.27.4 or newer, and any local web app (here on port 3000):

```bash
scripts/build-go.sh
mkdir demo
```

**1. Create a fresh CA, server identity, client identity, and registry:**

```bash
./okproxy.sh ca init         --dir demo/ca
./okproxy.sh ca issue-server --dir demo/ca --host 127.0.0.1 --out demo/server.okproxy
./okproxy.sh ca issue-client --dir demo/ca --name laptop --domain app.example.test \
                             --server 127.0.0.1:9443 --out demo/laptop.okproxy
./okproxy.sh ca export       --dir demo/ca --install demo/registry.json
```

**2. Start the server** (port 9443 for clients, 127.0.0.1:8080 for local HTTP):

```bash
./okproxy.sh server --identity demo/server.okproxy --registry demo/registry.json
```

**3. Start the client** in another terminal:

```bash
./okproxy.sh client --identity demo/laptop.okproxy --target localhost:3000
```

**4. Test it** in a third terminal:

```bash
curl -H 'Host: app.example.test' http://127.0.0.1:8080/
```

`./okproxy.sh app` runs the same client with its embedded OkCore web UI at
`http://127.0.0.1:4781/` (storing state in `~/.okproxy-go`, separate from any
legacy `~/.okproxy`). Delete `demo/` when done — it holds private keys.

## Node and Go in This Repository

| | Where | State |
|---|---|---|
| **Go (active)** | `cmd/`, `internal/`, `web/`, `macos/`, `okproxy.sh`, `scripts/build-go.sh`, `scripts/deploy/{server,client,lib}-go.sh`, `scripts/deploy/mac-fresh.sh` | current version; use the fresh-server guides above |
| **Legacy Node (untouched)** | `apps/`, `packages/`, `macos-client/`, `scripts/deploy/setup-*.sh` | kept untouched until the old deployment is retired: [docs/legacy-node.md](docs/legacy-node.md) |

**Do not delete or modify the Node code before retiring the old deployment.**
The legacy Mac app runs from a checkout of `main` and updates with `git pull`.
Old in-place migration instructions (`docs/deploy.md` sections 4–5) and
`scripts/deploy/mac-go.sh` (`canary`/`main`) are superseded for fresh setups.

## Documentation

| Guide | Purpose |
|---|---|
| [docs/fresh-install.md](docs/fresh-install.md) | **Primary:** brand-new Linux Go `--edge` server (`--local` or SSH), registry publishing, Linux/aZero clients, updates, rollback |
| [docs/mac-fresh.md](docs/mac-fresh.md) | **Primary (macOS):** side-by-side `OkProxy Go.app` in `~/Applications` (`~/.okproxy-go`, no `sudo`, legacy app untouched) |
| [docs/client-rollout.md](docs/client-rollout.md) | **Primary:** moving clients (aZero/Linux, OkBrainCC/Mac) one at a time onto the new server, verification, single-client rollback |
| [docs/pq-security.md](docs/pq-security.md) | Post-quantum tunnel security model, algorithms, primary-source references, CA operations, stolen-key response |
| [docs/server.md](docs/server.md) | `okproxy server` flags, modes (`--edge` and `--behind-proxy`), limits, status file |
| [docs/client.md](docs/client.md) | `okproxy client` flags, multipath, Linux/macOS usage, `--status-fd` contract for OkBrainCC, troubleshooting |
| [docs/deploy.md](docs/deploy.md) | Full deployment reference (fresh summary + superseded legacy in-place Node/Caddy migration notes) |
| [.design/13-go-rewrite.md](.design/13-go-rewrite.md) | Design decisions, benchmarks, and known limits |

## Build and Test

```bash
scripts/build-go.sh               # dist/: static Linux & macOS binaries (amd64/arm64) + SHA256SUMS
./okproxy.sh version              # run the matching dist/ binary for this host (Linux/macOS, amd64/arm64)
macos/scripts/build.sh --prod     # macos/dist/OkProxy Go.app (on macOS, Swift + AppKit only)
macos/scripts/build.sh --dev      # macos/dist/OkProxy Go-Dev.app

gofmt -l cmd internal tests web   # formatting check
go vet ./...                      # static analysis
go test -race -count=1 ./...      # full Go test suite (temp dirs + loopback only)
sh tests/okproxy_sh_test.sh       # root ./okproxy.sh launcher tests (temp copies + fake uname)
node --test tests/web/*.mjs       # web UI view logic tests
macos/scripts/test.sh             # Swift unit + bundle isolation tests (on macOS)
```

All Go tests use temporary directories and isolated loopback ports, require no
root or SSH, and never touch an installed okproxy.

| Directory | Contents |
|---|---|
| `cmd/okproxy` | CLI entrypoints (`server`, `client`, `app`, `ca`, `status`, `version`) |
| `internal/pki`, `internal/dualauth` | CA (`ca.key` / `ca.sealed`), `.okproxy` identity files, monotonic registry, PQ+P-384 mutual auth |
| `internal/wire` | Frame protocol v2: multiplexed streams, multipath lanes, per-stream flow control |
| `internal/server`, `internal/edge`, `internal/acme` | Tunnel server, router, native ACME HTTP-01 + TLS edge |
| `internal/client`, `internal/app`, `web` | Tunnel client, loopback web backend, embedded OkCore web UI |
| `macos` | Swift + AppKit menu bar shell (`OkProxy Go.app`) around `okproxy app --menu` |
| `scripts/deploy` | Fresh server/client/macOS installers with dry-run, gates, and durable rollback |
| `tests/go`, `tests/deploy-go`, `tests/web` | End-to-end, mocked deployment, and web UI tests |

## License

MIT
