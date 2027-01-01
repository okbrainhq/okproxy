# okproxy server (Go)

`okproxy server` accepts tunnel clients on one port and passes requests from
browsers to the client that owns the domain. It replaces `apps/server`.

```
okproxy server --identity server.okproxy --registry registry.json --status-file /run/okproxy/status.json
```

It stops on SIGTERM or SIGINT: WebSockets get a close frame (1001) at once,
running requests have 5 s, and the process ends within 10 s. A second signal
ends it immediately.

## Files

| File | Read | Notes |
|---|---|---|
| `--identity` (`/var/lib/okproxy/server.okproxy`) | at start | from `./okproxy.sh ca issue-server`; restart after a renewal |
| `--registry` (`/var/lib/okproxy/registry.json`) | at start, then every 5 s | from `./okproxy.sh ca export`; decides who may serve which domain, [aliases](domain-alias.md) included |
| `--legacy-dir` | see below | only during the move from Node |
| `--edge-state-dir` (`/var/lib/okproxy/acme`) | by the edge | ACME account, certificates and keys |
| `--status-file` | written | see below |

The server does not start if a file it needs is missing or damaged.

While it runs, a new registry takes effect within 5 seconds. Clients that were
revoked or replaced, or that have expired, lose their session with all requests
and WebSockets. If the new file is damaged, or older than the current one, the
last good version stays in force, and the status says so. A bad upload locks
nobody out and brings no revoked client back.

Install the registry with `./okproxy.sh ca export --install PATH` or with a rename, so
that the server never sees half a file.

The registry can give a client one more host name, an **alias**, without a new
identity: `./okproxy.sh ca alias add NAME DOMAIN`. Requests for it go to the
session of that client, and the name gets its certificate like a domain. While
a client serves only some of the domains of its identity, its alias gets 502.
See [domain-alias.md](domain-alias.md) for the steps and the way back.

## Modes

**Behind a proxy** (default, `--behind-proxy`): plain HTTP on `--http-addr`
(`127.0.0.1:8080`) for a proxy such as Caddy on the same machine.

- `X-Forwarded-Proto` is believed only from a loopback address.
- Targets see the proxy's address (`127.0.0.1`) as `X-Forwarded-For`, as they did
  with Node. `--forward-client-ip` sends the browser's address instead.
- `GET /_okproxy/caddy-ask?domain=D` tells the proxy whether it may get a
  certificate for D: 200 or 404. It answers only the proxy itself. A request that
  the proxy forwards for a browser goes to the target.

**Edge** (`--edge --accept-tos`): serves browsers directly over HTTPS, HTTP/2
included, and gets certificates by ACME. Port 80 must be reachable from the
internet. Options: `--edge-http-addr` (`:80`), `--edge-https-addr` (`:443`),
`--edge-state-dir`, `--acme-directory`, `--acme-contact`.

HTTPS requires **TLS 1.3 with a post-quantum hybrid key exchange**,
`X25519MLKEM768` or `SecP384r1MLKEM1024`. There is no classical fallback and no
option for one. Older browsers cannot connect, and neither can command line
tools, webhooks, crawlers or monitors without ML-KEM support. They get a failed
handshake, not an HTTP status, and the server does not log it, because every
public port attracts scanners that fail the same way. The
[list of clients](pq-security.md#public-https-who-can-connect) says who is
affected. The certificates themselves stay classical (ECDSA) until public CAs
issue post-quantum ones, and so may the
[connection to the CA](pq-security.md#the-exception-the-certificate-authority).

This applies only to `--edge`. Behind a proxy, that proxy decides which TLS
versions and key exchanges it accepts.

To take over the certificates of Caddy, run this once before the first start, as
the user of the service. It prints the domains and exits:

```
okproxy server --import-caddy /var/lib/caddy/.local/share/caddy --edge-state-dir /var/lib/okproxy/acme
```

## Limits and timers

Times are milliseconds, as in Node, or durations such as `5m`.

| Option | Default | |
|---|---|---|
| `--max-streams` | 100 | concurrent requests per client; more get 503; at most 4096 |
| `--max-body-size` | 230686720 | bytes per request body; more get 413 |
| `--stream-timeout` | 5m | a request without any progress gets 504, or is cut |
| `--keepalive-interval` | 10s | PING to clients |
| `--keepalive-timeout` | 25s | a client that does not answer for so long is disconnected |
| `--http-keepalive-timeout` | 1h | idle connections of the proxy; 0 is unlimited |
| `--http-headers-timeout` | 1h 5s | at least the value above plus 5 s |

Fixed: 50 WebSockets per client, 5 minutes until an idle WebSocket is closed, 64
connections per client, 128 connections that are not authenticated yet, 16 of
them from one address (loopback has no such limit).

What a browser gets when there is no answer from the target:

| Status | Meaning |
|---|---|
| 400 | the Host header is not a domain name, or the path is invalid, such as `/100%`; with a Node client also a GET, HEAD, OPTIONS, DELETE or TRACE with a body |
| 404 `Unknown tunnel domain` | no client is registered for it |
| 502 `Tunnel client not connected for D` | the client is offline; for an [alias](domain-alias.md#rules) also if the client serves only some of its domains |
| 502 `Bad Gateway` | the client gave up, or its connection broke |
| 503 | a limit was reached, or the registry cannot be read and does not list the domain |
| 504 | timeout |

A response that breaks off in the middle ends the connection. It never looks
complete.

One session can carry 65,536 requests. After 57,344 the server ends it at the
first moment without requests, and the client is back half a second later. A
session that is never idle, for example because a WebSocket is always open, ends
at the hard limit with everything in it, as it did with Node.

Headers that only concern one connection are not passed on, in both directions:
`Connection` and every header it names, `Keep-Alive`, `TE` and so on.

## Status

`--status-file` is JSON with mode 0600. It is written as soon as the ports are open, on
every change and at least every 5 seconds, always atomically, and removed on a clean
stop.

```json
{
  "v": 1, "pid": 4711, "mode": "behind-proxy",
  "started": "...", "updated": "...", "identityExpires": "...",
  "registry": {"generation": 7, "healthy": true},
  "legacy": {"healthy": false, "error": "why"},
  "sessions": [{
    "key": "dual:<hex serial>", "name": "mac", "domains": ["app.example.com"],
    "aliases": ["shop.example.net"],
    "since": "...", "activeStreams": 2,
    "lanes": [{"name": "en0", "since": "...", "rttMs": 11.5}]
  }],
  "handover": [{"domain": "app.example.com", "holder": "legacy:12", "takeovers": 1, "last": "..."}]
}
```

`legacy` and `handover` are present only if they are in use, and `aliases` only
if the session serves one now. The key of a Node client is
`legacy:<decimal serial>`.

Scripts do not have to parse it:

```
okproxy status --status-file PATH [--wait 90s] [--expect KEY_OR_NAME]...
```

| Exit code | |
|---|---|
| 0 | written in the last 15 s, registry and legacy files healthy, every `--expect` connected |
| 1 | anything else, after waiting for `--wait`; the reason is on stderr |
| 2 | wrong options |

The output has a line `generation N`, and one line per client that starts with
`session KEY`. It lists the domains of the session, and an alias as
`alias:NAME`. The command also reads the status file of `okproxy client`: then
0 means `connected`, and the output has a line `state S`.

## Checking a website

```
okproxy probe [--connect HOST:PORT] [--output FILE] [--timeout 15s] URL
```

This fetches a website once and prints the status code, or `000` if there was no
answer or FILE cannot be created. The exit code is 0 only if the whole answer
arrived and was written to FILE, 1 if not (the reason is on stderr) and 2 for
wrong options, which print no code. If the answer breaks off or FILE cannot take
all of it, the code is still that of the answer. A URL with a user name or
password is refused as a wrong option, and so is any other `@` in it (write
`%40`): use a public page, or expect the `401`. It does not follow redirects, and
it always verifies the certificate. `--connect 127.0.0.1:443` asks the server on
this machine whatever DNS says. Unlike the curl of many systems, it can do the
key exchange that `--edge` requires. It also offers classical groups, so it
works with other websites too, and does not prove that a site refuses them.

## Moving from Node (Legacy In-Place Hosts Only)

> **Brand-new server?** Skip this section and follow
> [docs/fresh-install.md](fresh-install.md) and
> [docs/client-rollout.md](client-rollout.md) — no `--legacy-dir` or
> `--legacy-handover` is needed.

`--legacy-dir DIR` accepts the existing Node clients (protocol v2) on the same port.
They need TLS 1.3 with `X25519MLKEM768`, which is what the Node client always used.
DIR is a release of the old server, or a symlink to one:

```
certs/server-key.pem  certs/server-cert.pem  ca/ca-cert.pem     read at start
ca/crl.txt  ca/issued-domains.json                              read every 5 s
```

`crl.txt` must exist, even if it is empty. A line that is not a decimal serial is an
error, not an unknown entry. While the server runs, a serial that was revoked
once stays revoked.

A domain with an owner in the registry belongs to that owner only, also while it
is offline. So **the upload of a registry that lists the domain of a Node client
disconnects that client within 5 seconds.** To let it serve until the new client
is there, name the domain:

```
--legacy-handover app.example.com      (repeatable)
```

- While the owner is not connected, the Node client serves the domain.
- When the owner connects, it takes the domain at once and the Node client is
  disconnected. While the owner is there, the Node client gets nothing.
- When the owner leaves, the Node client can have it back. That is the way back
  if the new client does not work.
- Every change is logged as a warning and counted in the status file.

Steps: start with `--legacy-dir` and `--legacy-handover`, wait for the Node client
(`okproxy status --expect legacy:<serial>`), upload the registry, start the new
client, wait for it (`--expect <name>`), and test. At the end stop the Node
client and remove both options.

Differences that a Node client may notice:

- GET, HEAD, OPTIONS, DELETE and TRACE with a body get 400. The Node client passes
  such a body on without its length, and the target takes it for another request.
  Whoever can reach the website could send hidden requests that way, past the
  rules of a proxy in front. Behind a Go client these bodies work.
- A response that runs more than 4 MiB ahead of a slow browser is cut, because
  that protocol has no flow control. Other requests go on. The Node server ended
  the whole session in this case. New clients do not have the problem.
- As before, an upload that runs more than 4 MiB ahead of the target ends the
  session of a Node client with everything in it.
- When the client process hangs or its network changes, a new session replaces the
  old one after 2 seconds without an answer, not after 25.
