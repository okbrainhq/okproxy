# okproxy

okproxy makes a web application on your computer or in your home network
available on the internet, under your own domain. You run both ends yourself.

```
browser ──HTTPS──▶ okproxy server ◀──tunnel── okproxy client ──HTTP──▶ your application
                   (public address)            (Mac, Linux, behind NAT)
```

- **One program without dependencies.** Server, client, web page and certificate
  tool are one static binary of about 10 MB, made with the Go standard library only.
- **Post-quantum tunnel.** ML-KEM-1024 with P-384 for the keys, ML-DSA-87 and P-384
  for the identities of both sides. There is no fallback to anything weaker.
- **Each domain belongs to one client.** Revoke a client and it is gone in 5 seconds.
- **HTTP as it is.** Uploads and downloads of any size, WebSockets, server-sent
  events. A slow browser does not slow down the others.
- **Stays up.** The client comes back after sleep, network changes and restarts,
  and can use Wi-Fi, Ethernet and USB at the same time.
- **HTTPS built in**, with certificates by ACME, or behind a proxy such as Caddy.

## Node and Go

This repository holds two versions:

| | Where | State |
|---|---|---|
| **Go** | `cmd/`, `internal/`, `web/`, `macos/`, `scripts/deploy/*-go.sh` | the new version, described here |
| **Node** | `apps/`, `packages/`, `macos-client/`, `scripts/deploy/setup-*.sh` | in use until the move is finished: [docs/legacy-node.md](docs/legacy-node.md) |

**Do not delete the Node code from `main` before the move is finished.** The old
Mac app runs the client from a checkout of `main` and updates it with `git pull`,
so it would not start any more. The way back from a failed step also needs the
Node version. [docs/deploy.md](docs/deploy.md) describes the move, step by step.
After its last phase the Node code can go, in a change of its own.

## Quick start on one machine

You need Go 1.27.4 or newer, and any web application, here on port 3000.

```bash
CGO_ENABLED=0 go build -o okproxy ./cmd/okproxy
mkdir demo
```

**1. Make the keys.** `ca init` asks for a new passphrase, and the next two
commands ask for it again.

```bash
./okproxy ca init         --dir demo/ca
./okproxy ca issue-server --dir demo/ca --host 127.0.0.1 --out demo/server.okproxy
./okproxy ca issue-client --dir demo/ca --name laptop --domain app.example.test \
                          --server 127.0.0.1:9443 --out demo/laptop.okproxy
./okproxy ca export       --dir demo/ca --install demo/registry.json
```

**2. Start the server**, which listens on port 9443 for clients and on
127.0.0.1:8080 for browsers:

```bash
./okproxy server --identity demo/server.okproxy --registry demo/registry.json
```

**3. Start the client** in another terminal:

```bash
./okproxy client --identity demo/laptop.okproxy --target localhost:3000
```

**4. Try it** in a third one:

```bash
curl -H 'Host: app.example.test' http://127.0.0.1:8080/
```

`./okproxy app` is the same client with a web page, where you import
`demo/laptop.okproxy` and enter the target.

The files `*.okproxy` and the directory `demo/ca` are private keys. Delete `demo`
when you are done.

## Documentation

| | |
|---|---|
| [docs/deploy.md](docs/deploy.md) | install on real machines, move from Node, updates, renewal, revocation, when something goes wrong |
| [docs/server.md](docs/server.md) | options, limits, modes and status of the server |
| [docs/client.md](docs/client.md) | options, multipath, status and error messages of the client |
| [docs/pq-security.md](docs/pq-security.md) | what the tunnel protects and what it does not; the CA; what to do when something is stolen |
| [.design/13-go-rewrite.md](.design/13-go-rewrite.md) | why it is built this way, and how it compares with Node |

## Build and test

```bash
scripts/build-go.sh           # dist/: Linux and macOS, amd64 and arm64
macos/scripts/build.sh --dev  # the menu bar app; on a Mac, with the Swift compiler

go test ./...                 # everything, about a minute
go test -race ./...           # needs a C compiler
go test ./tests/go            # only the end-to-end tests: the real program, as separate processes
node --test tests/web/*.mjs   # logic of the web page
macos/scripts/test.sh         # on a Mac
npm test                      # the Node version
```

Without `node` and `openssl` the tests with old Node clients are skipped. The tests
need no root, stay on this machine, write only to temporary directories, and never
touch an installed okproxy.

| Directory | |
|---|---|
| `cmd/okproxy` | the commands |
| `internal/pki`, `internal/dualauth` | CA, identity files and registry; mutual authentication |
| `internal/wire` | the tunnel protocol: streams, lanes, flow control |
| `internal/server`, `internal/edge`, `internal/acme` | server; HTTPS and certificates |
| `internal/client`, `internal/app`, `web` | client; its web page |
| `macos` | menu bar app around `okproxy app` |
| `scripts/deploy` | installation with checks and automatic return |
| `tests/go`, `tests/deploy-go` | end-to-end tests; deployment tests without root |

## License

MIT
