# 13 — Rewrite in Go

Date: 2026-12-29. Status: built and tested, not in production yet. How to move is
in [docs/deploy.md](../docs/deploy.md).

## Why

- **Post-quantum identities.** The Node version has a hybrid key exchange, but RSA
  certificates. Go 1.27 has ML-DSA in its standard library, in certificates and TLS.
- **One slow browser cut everybody off.** The old transport ends the session of a
  client when one response is 4 MiB behind.
- **Fewer moving parts.** Node, a checkout of this repository and Caddy on the
  server become one file that is copied and can be rolled back.

## Decisions

| Decision | Reason |
|---|---|
| One static binary for server, client, app and CA; standard library only | Nothing to install on a target, no supply chain, the same version everywhere |
| Key exchange `SecP384r1MLKEM1024`, ML-DSA-87 inside TLS, then a proof with P-384 bound to the session. No fallback | An attacker has to break both. ML-DSA alone is young; P-384 alone falls to a quantum computer. TLS inside TLS would encrypt twice, and composite certificates do not exist in Go |
| A registry of issued keys instead of a revocation list | A certificate forged with a stolen CA key is useless. A file that is missing or damaged fails closed at start, and never lets a revoked client back in |
| Clients pin the keys of the server, not its certificates | The same protection in the other direction. Renewing a certificate needs no change on the clients |
| The CA is a sealed file on the owner's computer | The old scripts could create it on the public server |
| Frame protocol v2 stays | Old and new clients work on the same port, so the server can move first and each client later |
| Credit windows between Go peers, and errors that end one stream | A slow browser only slows down its own request |
| A domain has exactly one owner; certificate-bound mode only | Routing never depends on who connected last. The old mode for a single client was left out |
| A request reaches the target at most once | `net/http` repeats a GET when a kept connection closes. Only the browser can know if that is safe |
| HTTPS with ACME is built in, but Caddy works too | The first step of the move changes as little as possible |
| The built-in HTTPS accepts only hybrid key exchange (TLS 1.3, `X25519MLKEM768` or `SecP384r1MLKEM1024`), without an option for more | Decided by the owner in December 2026: recorded traffic stays secret for every visitor. Clients without ML-KEM cannot connect. The outgoing connection to the CA is the exception, because Let's Encrypt has no hybrid group in production |
| `okproxy probe` for website checks | The curl of many servers has no ML-KEM and would report an outage |
| Plain files with atomic writes, no database | There is nothing to query |
| Deployment waits until all clients are back and the websites answer, otherwise it goes back by itself | The Mac is reachable only through the tunnel. Open ports prove nothing |
| `--legacy-handover` | A new client can take over a domain and give it back while the old one stays connected |
| The menu bar app is a small Swift shell around `okproxy app` | All logic is tested once, on every system |

**Node stays in `main` until the move is finished.** The old Mac app runs its client
from a checkout of `main` and updates it with `git pull`. Without the Node code it
would not start again, and the way back from a failed step would be gone. After
phase 5 of the runbook, the owner removes it in a separate change.

## What was found on the way

- **The Node client lets requests be smuggled.** It passes the body of a GET, HEAD,
  OPTIONS, DELETE or TRACE on without a length, so the target reads the body as the
  next request. The version in use has this bug. The Go server refuses such requests
  for Node clients, so the server cutover closes it.
- **The Node tunnel waits for 40 ms in each direction** when little is going on,
  because `TCP_NODELAY` is off: small frames wait for a delayed ACK. This explains
  the 12 requests per second below. With `setNoDelay(true)` on both ends, in a
  copy, it was 6,300. The old test `test-streaming.js` fails on the machine used
  here for the same reason, on `main` too, and passes in that copy.
- **Tests on an overloaded machine find product bugs.** The whole suite ran many times
  on 10, 4, 2 and 1 CPUs at once. Besides impatient tests this showed a client that kept
  a WebSocket for ever when the browser left a stuck target, a server that wrote a
  healthy status file although its port was in use, and checks in the deploy scripts
  that failed at random (`printf … | grep -q` with `pipefail`).

## Performance

Intel Core Ultra 9 275HX with 24 CPUs, Linux 7.3, Go 1.27.5, Node 26.15.1. Browser,
target, server and client on this machine over loopback, one tunnel connection.
Medians of three runs:

| Server / client | Node / Node | Go / Node | Go / Go |
|---|---|---|---|
| Small requests, one at a time | 12/s | 24/s | **5,490/s** |
| Small requests, 32 at a time | 3,900 to 11,400/s | 2,300/s | **23,800/s** |
| … slowest 1 % take longer than | 86 ms | 46 ms | **3.0 ms** |
| … CPU time per request | 0.11 ms | 0.30 ms | 0.28 ms |
| Download of 1 GiB | 810 MiB/s | 990 MiB/s | **1,540 MiB/s** |
| … CPU time | 3.1 s | 2.7 s | 3.1 s |
| Memory when idle, server + client | 60 + 60 MiB | 12 + 60 MiB | **12 + 12 MiB** |
| Highest memory in the whole run | 241 + 228 MiB | 23 + 181 MiB | **24 + 30 MiB** |

- *Go / Node* is the state in the middle of the move.
- Node varies a lot with 32 requests at a time, depending on how the delayed ACKs
  fall. One earlier run had 370/s.
- With many requests, Go is faster because it uses several CPUs, not because it needs
  less: a small request costs more CPU time than with Node. Why was not examined. At
  the few requests per second of a private tunnel it does not matter.
- Loopback hides the network. Over the internet its bandwidth and delay decide. The
  40 ms of Node come on top of them.

Method: `OKPROXY_BENCH=1 go test -count=1 -v -run TestCompareWithNode ./tests/go` on
an otherwise idle machine. It takes 40 seconds. Small requests are `GET /hello` with
an answer of 5 bytes, for 3 s with one browser connection and up to 6 s with 32,
and never so many that the limit of a session is reached.
The download is the median of five. Memory is RSS from `/proc`, CPU time is the sum
of server and client.

## Known limits

- One session carries 65,536 requests, as with Node. The server replaces it at a
  quiet moment before that. A client that is never idle, for example with a
  WebSocket that is always open, loses its open requests once at the limit. Between
  Go peers a higher limit is possible.
- The path of a request is exact with one exception, a path that starts with `//`:
  see [docs/client.md](../docs/client.md).
- If the target answers with `Connection: close, X-Name`, the header `X-Name` is not
  removed. Go hides the list when it contains `close`.
- The proof with P-384 is a protocol of our own and has had no independent audit.
- Real root, systemd and the Mac are not part of the tests in this repository on
  Linux. The runbook checks them step by step.
