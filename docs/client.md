# The tunnel client (Go)

`okproxy client` connects to your okproxy server and answers the requests for
your domains from a program on this computer or in its network. It runs on Linux
and macOS and needs nothing but the `okproxy` binary and an identity file.

## Get an identity

An identity file (`*.okproxy`) holds the keys of one client, the domains it may
serve, the server address and the keys of the server. Make it where your CA is:

```
./okproxy.sh ca issue-client --name laptop --domain app.example.com --server tunnel.example.com:9443
./okproxy.sh ca export --install registry.json     # then put this file on the server
```

Copy `laptop.okproxy` to the client. It is a private key: keep its mode at 0600.
The client refuses files that others can read.

- It is valid for one year. A new file for the same name (`--replace`) takes its
  place; restart the client with it.
- If the server gets new keys, clients need new files. If only its certificates
  are renewed, they do not.

## Run it

```
okproxy client --identity laptop.okproxy --target localhost:3000
```

It keeps the tunnel up until you stop it, and connects again by itself after
lost connections, sleep and network changes. `okproxy app` is the same client
with a web page.

| Option | Meaning |
|---|---|
| `--identity FILE` | identity file; required |
| `--target HOST:PORT` | local HTTP service; required. IPv6: `[::1]:3000` |
| `--server HOST:PORT` | other address for the server. Its certificate must contain this name |
| `--domain NAME` | serve only this domain of the identity; can be repeated |
| `--preserve-host` | send the public host name to the target. Otherwise it sees `Host: HOST:PORT` of `--target` |
| `--target-timeout T` | time for the target to answer after a request is complete (30 s) |
| `--target-keepalive-timeout T` | how long idle connections to the target are kept (1 h) |
| `--multipath` | connect over every network interface, see below |
| `--parallel-sockets N` | connections, with `--multipath` per interface: 1 to 32 (1) |
| `--owner NAME` | name shown to another program that wants the same identity |
| `--lock-dir DIR` | place of the lock (`~/.okproxy-locks`) |
| `--status-fd N`, `--status-file FILE` | status for other programs, see below |
| `--exit-on-stdin-eof` | stop when standard input ends |

`T` is a number of milliseconds or a duration such as `30s`. `0` means no limit.

The target gets `X-Forwarded-For`, `-Host` and `-Proto`. `X-Forwarded-Host` is
the public name of the request: a domain of the identity, or the
[alias](domain-alias.md) that the registry gives this client. Values that a browser
sends under these names are dropped, and so are `Origin` and `Referer`, except
for WebSockets. Headers that only concern one connection end there, in both
directions: `Connection` and every header it names, `Keep-Alive`, `TE` and so on.

**A request is sent at most once.** The client never repeats a request, because
it cannot know whether the target has already acted on it. If the target closes
an idle connection just when a request goes out on it, the browser gets 502. If
you see this often, set `--target-keepalive-timeout` below the idle timeout of
the target.

**The path arrives byte for byte**, with its query, escapes and double slashes.
There is one exception: in a path that starts with `//`, characters that do not
belong into a URL (``" # < > \ ^ ` { | }`` and bytes above 0x7F) are
percent-encoded, but not in the query. Paths with an invalid escape such as
`/100%` do not come this far; the server answers 400.

**One client per identity.** A second client with the same identity on this
computer, also a copy or a renewed file, stops with exit code 3 and says which
program is running. On another computer, the server refuses it.

## Desktop app and menu socket (`okproxy app`)

`okproxy app` runs the same tunnel client with its embedded local web UI
(`http://127.0.0.1:4781/`, or `4782` with `--dev`) and state in `~/.okproxy-go`
(`~/.okproxy-go-dev` with `--dev`).

| Option | Meaning |
|---|---|
| `--dev` | development instance: port 4782, state in `~/.okproxy-go-dev` |
| `--port N` | local port of the page (default 4781, with `--dev` 4782) |
| `--state-dir DIR` | directory for settings, managed copies and logs |
| `--menu` | JSON lines protocol on stdin and stdout (macOS menu bar shell) |
| `--menu-socket PATH` | serve the same JSON lines protocol on a Unix stream socket for multiple clients (Linux bar apps; cannot be combined with `--menu`) |
| `--print-url` | print the URL of the page to stdout (ignored with `--menu`) |
| `--mock[=S]` | pretend tunnel (`connected`, `connecting`, `reconnecting`, `failed`); requires `--state-dir` |

### Managing client key files

In the **Client keys** section of the web UI (or via the menu commands
`add-identity`, `use-identity` and `remove-identity`), you can register
`*.okproxy` client key files in two ways:

- **By path (used in place):** add an absolute path or a path starting with
  `~/`. The file is never copied, deleted or modified, and is re-read on every
  tunnel start so replacing the file with a renewed certificate for the same
  client takes effect on restart. OkProxy records the client name and CA for
  each key when it is registered and refuses to route without them: replacing
  the file with a different client (or a key from a different CA) is refused
  with a clear message and leaves any running tunnel alone. It must be a regular
  file (not a symlink or FIFO) owned by your user with no group/other
  permissions (`chmod 600 FILE`). The UI also lists unregistered `*.okproxy`
  files found directly in `~/` and `~/.okproxy-keys/`, plus any older
  `identity.okproxy` sitting in the state directory so you can add it in one
  click and set its local target yourself (it is never auto-migrated or
  auto-started, and old top-level targets are never carried over).
- **Import a copy:** choose or drag-and-drop a `*.okproxy` file to copy it into
  a newly created file under `identities/` in the state directory (marked as an
  imported copy and referenced by filename and content digest only, so OkProxy
  never overwrites an existing file or follows a symlinked `identities/`
  directory).

At most **64** client keys can be registered at once. Only one registered key is
active at a time. `server`, `target` and `domains` overrides are stored only
inside each registered key in `settings.json` (and each key's `target` is shown
in the list and exposed on `identities` entries) so switching keys never sends
one key's domains to another key's local target. Every settings save from the
web UI (both setup and connection settings) carries `identityId` for the key it
was prepared for; the backend rejects saves with HTTP 409 if another key became
active first, and setup and settings forms keep their values, dirty state and
bound key ID synchronized on active-key changes. Before switching, renewing, or
restarting while a tunnel is running, OkProxy checks the candidate key file,
local target and domain overrides once and starts from that exact checked
configuration; if any check or save fails, the old file, settings and running
tunnel remain untouched. When the tunnel is stopped, switching to a key without
a target remains allowed so you can configure it next. Both
`POST /api/identities/use` and the menu command `use-identity` accept an
optional `target` field, which is validated and stored for that key in the same
write; in the web UI, choosing **Use** on a key without a target asks for its
local target in place before switching. Removing a by-path key only unregisters
it. Removing or renewing an imported copy deletes the old copy only inside that
operation and only when `identities/` is a real directory inside the state
directory, the file is a regular non-symlink file whose contents still match
the SHA-256 digest recorded when it was copied, and no other registration uses
it; otherwise OkProxy leaves the file untouched, finishes the operation, and
tells you the exact path that was left.

### Unix menu socket (`--menu-socket`)

- Parent directory must be owned by the current user with mode `0700` (created
  if missing); the socket is created with mode `0600`.
- Default paths used on Linux: `$XDG_RUNTIME_DIR/okproxy-go/menu.sock` (dev:
  `$XDG_RUNTIME_DIR/okproxy-go-dev/menu.sock`).
- Ownership is serialized by a companion lock file beside the socket path, and
  an already-listening socket is refused even from another state directory. Only
  a proven stale socket (`ECONNREFUSED`) is replaced, and clean exit
  (`SIGTERM`/`SIGINT`) unlinks only the socket instance created by that process.
- Each client receives `{"url":...}`, a full
  `{"status":...,"autostart":...,"identities":[...]}` line, and subsequent
  updates. Command `{"error":...}` lines go only to the client that sent the
  command. Disconnecting or stalling one client never stops the app or blocks
  other clients.

## Linux

For managed deployments (including aZero), use `scripts/deploy/client-go.sh`
(see [docs/fresh-install.md](fresh-install.md) and
[docs/client-rollout.md](client-rollout.md)):

- `SCOPE=system`: `/opt/okproxy-client-go/<name>/`, `/var/lib/okproxy-client/<name>.okproxy`, unit `okproxy-client-go-<name>.service`
- `SCOPE=user` (no sudo): `~/.local/share/okproxy-client-go/<name>/`, `~/.okproxy-go/clients/<name>.okproxy`, user unit `okproxy-client-go-<name>.service`

Or run manually as a systemd user service, `~/.config/systemd/user/okproxy-go.service`:

```
[Service]
ExecStart=%h/bin/okproxy client --identity %h/.okproxy-go/clients/laptop.okproxy --target localhost:3000
Restart=on-failure
RestartPreventExitStatus=2 3

[Install]
WantedBy=default.target
```

```
systemctl --user enable --now okproxy-go
loginctl enable-linger        # keep it running without a login
journalctl --user -u okproxy-go
```

In a hardened system service the home directory may be read-only. Then set
`--lock-dir` to a directory that the service can write to.

## macOS

For the standalone side-by-side menu bar app (`~/Applications/OkProxy Go.app`,
state in `~/.okproxy-go`, no `sudo`), follow [docs/mac-fresh.md](mac-fresh.md).
You can also run `okproxy client` (or `okproxy app`) directly in a terminal.
While the Mac sleeps the tunnel is down; after waking up it is back
within a few seconds. To keep a Mac awake: `caffeinate -i okproxy client …`.

## Multipath

`--multipath` opens connections over every interface that reaches the server,
such as Wi-Fi and Ethernet, and each has its own source address. Every frame
goes over all of them and the fastest copy wins, so a slow or jumpy network
matters less. Media, range requests and large binary uploads use one connection
each, to save bandwidth.

- If an interface disappears, open requests are cut off once and the client
  connects again over the others, usually within a second. If an interface goes
  silent without disappearing, that takes about ten seconds.
- Only IPv4 is used. VPN, bridge and other virtual interfaces of macOS are left out.
- `--parallel-sockets` helps against packet loss on one interface, also without
  `--multipath`. There are at most 64 connections in total.

## Status for other programs

`--status-fd 3` writes JSON lines to file descriptor 3. The first line is

```
{"v":1,"version":"1.2.3"}
```

and each further line is a complete status: at once when the state, the error or
a connection changes, and at most every 2 seconds for the counters.

```
{"v":1,"state":"connected","since":"…","reconnects":0,"server":"tunnel.example.com:9443",
 "target":"localhost:3000","name":"laptop","domains":["app.example.com"],"certExpires":"…",
 "lanes":[{"name":"default","state":"connected","since":"…","rttMs":21.4}],
 "activeStreams":2,"bytesIn":1200,"bytesOut":54000}
```

- `state` is `connecting`, `connected`, `reconnecting`, `stopped` or `failed`.
  The last line has one of the last two.
- `error` says why there is no connection. The client goes on trying: every
  3 seconds after network errors, and up to every minute if the server refuses
  the identity.
- `--status-file FILE` keeps the same object in a file (mode 0600, replaced
  atomically). It is not rewritten for the counters alone. After a crash it
  still shows the last status.

A program that starts the client as a child (for example,
`okproxy client --owner MyApp --status-fd 3 --exit-on-stdin-eof`) should
also pass `--exit-on-stdin-eof` and hold a pipe to its standard input. The
client then stops when that program ends, however it ends. Do not use this
option with `/dev/null` as input.

| Exit code | Meaning |
|---|---|
| 0 | stopped by SIGTERM, SIGINT, SIGHUP or the end of standard input |
| 1 | any other error |
| 2 | wrong options, or an identity that is unusable or expired |
| 3 | the identity is in use on this computer |

The log goes to standard error. It contains paths of failed requests, but no
query strings and no keys.

## If it does not connect

| Message | What to do |
|---|---|
| `the server refused this identity: unknown to the server` | install the newest `registry.json` on the server |
| `… revoked`, `the identity has expired` | ask for a new identity file |
| `… domain-active` | another client serves this domain; stop it there |
| `session-active` | the server still holds the last connection; clears up within half a minute, unless another computer uses this identity |
| `the server does not have the keys in this identity file` | the server got new keys and you need a new file. If nobody changed them, do not continue: this may not be your server |
| `the server certificate is not valid at this time` | check the clock of this computer, then renew the certificates of the server |
| `cannot connect: …` | network, address or firewall |

The browser shows 502 if the target does not accept connections or closes them
without an answer, and 504 if it does not answer in time.
