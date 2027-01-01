# Deploying okproxy (Go)

> **Deploying to a brand-new server?** Follow **[fresh-install.md](fresh-install.md)**
> (`scripts/deploy/server-go.sh fresh <user@new-host | --local>`). It installs
> native Go `--edge` (ports 80/443 + 9443) directly with no Node, Caddy, or SSH
> requirement, and leaves any old setup untouched.

You run every command in the repository on your own computer, or directly on a
Linux server/client with `--local` (no SSH required). The Mac script runs on
the Mac.

- [1. How it works](#1-how-it-works)
- [2. Prepare](#2-prepare)
- [3. First installation (fresh server)](#3-first-installation-fresh-server)
- [4. Moving a live system from Node to Go](#4-moving-a-live-system-from-node-to-go)
- [5. Moving away from Caddy](#5-moving-away-from-caddy)
- [6. Updates](#6-updates)
- [7. Renewal](#7-renewal)
- [8. Revocation](#8-revocation)
- [9. When something goes wrong](#9-when-something-goes-wrong)

## 1. How it works

A **fresh server** starts directly in stage `edge` using `server-go.sh fresh`
(native Go ACME HTTPS on ports 80/443 and tunnel on 9443, no Node or Caddy).
Legacy hosts migrating from Node/Caddy move through four stages:

| Stage | Reached with | Port 9443 and 127.0.0.1:8080 | Browsers reach | Old Node clients |
|---|---|---|---|---|
| `side` | `install` | Node server; Go tests on 127.0.0.1:9444 and :8081 | Caddy | work |
| `legacy` | `cutover` | Go | Caddy | work |
| `proxy` | `end-legacy` | Go | Caddy | refused |
| `edge` | `fresh` or `edge` | Go (only 9443) | Go | refused |

Every change of a stage and every update works like this:

1. All checks run first. If one fails, nothing was changed.
2. Pre-commit state (prior release target, permanent unit, identity, and
   enabled states) is backed up persistently under `/opt/okproxy-go/` (or
   `/opt/okproxy-client-go/<name>/`).
3. The new state starts in `/run`. Clients reconnect within a few seconds.
4. The gate waits up to 90 seconds for all `EXPECT_SESSIONS`, then probes all
   `LIVE_DOMAINS` (requiring a complete transfer, rejecting okproxy's
   own router errors such as `Unknown tunnel domain`, and checking `2xx`/`3xx`
   or explicit `LIVE_CHECKS` codes).
5. `keep` commits permanent files, reloads systemd, and updates boot enablement
   while keeping the persistent recovery marker active until every step
   succeeds.
6. If any trial, gate, or commit step fails (or a reboot interrupts commit),
   recovery restores every modified object and boot state and verifies the
   recovered service before claiming `The old state is back.`. If restoration or
   verification fails, it prints `MANUAL ACTION NEEDED` and preserves the
   backup.

This runs on the server as its own systemd unit. **If your SSH connection drops,
do nothing**: it finishes or goes back alone. Look at the result with `status`.
A boot-recovery oneshot unit (`okproxy-recovery-go.service` /
`okproxy-client-recovery-<name>.service`) reconciles interrupted commits on
startup.

Add `--dry-run` to any action to see what it would do. Add `--local` to run
directly on the target Linux host without SSH.

Files on the server:

| Path | Content |
|---|---|
| `/opt/okproxy-go/current`, `previous` | the release in use and the one before |
| `/opt/okproxy-go/deploy.log` | the last deployment |
| `/opt/okproxy-go/pending.state`, `rollback-backup/` | persistent recovery state during a deployment (removed on completion) |
| `/usr/local/lib/systemd/system/okproxy-go.service` | the server unit |
| `/usr/local/lib/systemd/system/okproxy-recovery-go.service` | boot-recovery oneshot for interrupted commits |
| `/var/lib/okproxy/server.okproxy` | private keys of the server |
| `/var/lib/okproxy/registry.json` | who may connect (updated only by `fresh`, `install`, or `registry`) |
| `/var/lib/okproxy/acme/` | ACME account and TLS certificates (`--edge`) |

## 2. Prepare

The servers need Linux with systemd, `curl` and `sudo`, but no Go, Node or git.
The scripts install no packages and never change the SSH server.

```bash
scripts/build-go.sh                              # needs Go; writes dist/
cp .deploy.server-go.example .deploy.server-go   # then edit it
cp .deploy.client-go.example .deploy.client-go   # only for Linux clients
```

Create the CA once, on a computer that is not the server (`./okproxy.sh` runs
the matching `dist/` binary for your host). Read
[pq-security.md](pq-security.md) for what it protects.

```bash
./okproxy.sh ca init
./okproxy.sh ca issue-server --host tunnel.example.com --out ~/server.okproxy
```

`--host` is the name that clients connect to. `./okproxy.sh ca init` writes an
unencrypted CA (`ca.key`) by default, relying on file permissions and disk
encryption; pass `--passphrase` to encrypt it in `ca.sealed`. Keep the directory
private and never put it on the server. Copy `~/.okproxy-ca` to an offline place
if you will need to add or renew identities later, or delete `ca.key` once
everything is set up so no new identities can be issued (identities then expire
after 365 days and replacing them needs a new CA and new files for the server
and every client).

## 3. First installation (fresh server)

See **[fresh-install.md](fresh-install.md)** for the full step-by-step guide
with file transfer boundaries, separate hostnames, and `--local` (no-SSH) setup.

Summary for a brand-new server (no Node or Caddy):

1. **Server.** In `.deploy.server-go`, set `SERVER_IDENTITY`, `REGISTRY`, and
   `ACCEPT_TOS=yes` (and optional `ACME_CONTACT`). Leave `LIVE_DOMAINS` and
   `EXPECT_SESSIONS` empty for initial bootstrap, and leave legacy/Caddy
   settings unset. Run with an explicit target (`--local` on the server or
   `user@new-host` over SSH):

   ```bash
   scripts/deploy/server-go.sh fresh --local          # or: fresh deploy@new-tunnel.example.com
   scripts/deploy/server-go.sh firewall --local       # allows SSH + 80, 443, 9443, enables UFW
   scripts/deploy/server-go.sh status --local
   ```

   If your provider has its own firewall, open 80, 443 and 9443 there.

2. **First client.** Issue the client identity on your admin machine and publish
   the registry separately:

   ```bash
   ./okproxy.sh ca issue-client --name nas --domain nas.new.example.com \
     --server new-tunnel.example.com:9443 --out ~/nas.okproxy
   scripts/deploy/server-go.sh registry --local       # or: registry
   ```

   In `.deploy.client-go`, pick a distinct `CLIENT_NAME`, set `IDENTITY` to the
   fresh `.okproxy` file, leave `OLD_UNIT` blank for an independent service, and
   leave `CHECK_URL` blank until DNS points to the new server:

   ```bash
   scripts/deploy/client-go.sh install --local        # or: install
   ```

3. **Verify and lock in gates.** Open `https://nas.new.example.com/` (native
   `--edge` obtains its ACME certificate automatically). Then set
   `LIVE_DOMAINS="nas.new.example.com"` and `EXPECT_SESSIONS="nas"` in
   `.deploy.server-go` (plus `LIVE_CHECKS` if an app intentionally returns
   `401`/`403` or uses a health path), optionally set `CHECK_URL` (and
   `CHECK_STATUS` if needed) in `.deploy.client-go`, and delete the local
   transfer copies `~/server.okproxy` and `~/nas.okproxy`.

## 4. Moving a live system from Node to Go (Superseded for New Servers)

> **Superseded for fresh servers and macOS:** For a brand-new Go server with
> one-by-one client adoption (leaving the old setup untouched), follow
> **[fresh-install.md](fresh-install.md)**, **[mac-fresh.md](mac-fresh.md)**,
> and **[client-rollout.md](client-rollout.md)** instead.
> Note: `scripts/deploy/mac-go.sh canary` and `main` are **disabled** because
> `macos/scripts/build.sh` now builds the isolated side-by-side
> `OkProxy Go.app` (`~/.okproxy-go`); use `scripts/deploy/mac-fresh.sh` on macOS.

Do the phases in this order only if migrating an existing Linux Node server in place. You can stop after any phase and continue days later.

Until phase 5 is done:

- **Do not run the old `setup-server.sh`** after the cutover.
- **Do not delete the Node code from `main`.** The old Mac app updates itself from
  there and would not start any more.

### Phase 0: record and save (changes nothing)

In the repository, before the Go code is merged into `main`:

```bash
git tag legacy-node main
```

On the server:

```bash
systemctl cat okproxy | tee ~/okproxy-before.txt     # must contain --cert-bound-domains
sudo cp -a /var/lib/caddy ~/caddy-before
sudo cp /etc/caddy/Caddyfile ~/Caddyfile-before
sudo cat /var/lib/okproxy/current/ca/issued-domains.json
```

The last file gives you the settings in `.deploy.server-go`:

- `LIVE_DOMAINS`: **every** domain that is online now. This list also protects the
  old clients: only for these domains may an old client stay connected after its
  successor was issued.
- `EXPECT_SESSIONS`: `legacy:N` for every connected client, where N is the last
  entry of its `serials`. Example: `"legacy:2 legacy:5"`.

On the Mac, "Start Client Automatically" must be on in the old app. The way back
needs it.

### Phase 1: Go server next to the Node server

```bash
scripts/deploy/server-go.sh install
scripts/deploy/server-go.sh status
```

- **Check:** the stage is `side`, the units `okproxy` and `okproxy-go` are active,
  and the last line is `RESULT: ok`. On the server, this prints `200` for each of
  your domains:

  ```bash
  curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8081/_okproxy/caddy-ask?domain=app.example.com'
  ```
- **Back:** nothing to do. `sudo systemctl stop okproxy-go` ends the test.

### Phase 2: the server cutover

All clients reconnect once. That takes a few seconds.

```bash
scripts/deploy/server-go.sh cutover --dry-run
scripts/deploy/server-go.sh cutover
```

- **Check:** the last line is `RESULT: ok`. Open every domain in a browser.
  `status` shows a `session legacy:N` line for each client.
- **Back:** automatic if the gate fails. Later: `scripts/deploy/server-go.sh rollback`.

Let it run for a few days.

### Phase 3: a canary on the Mac (Superseded — use `mac-fresh.sh`)

> **Disabled in `mac-go.sh`:** `scripts/deploy/mac-go.sh canary` is disabled
> because `macos/scripts/build.sh` builds the isolated `OkProxy Go-Dev.app`
> (`~/.okproxy-go-dev`). Follow **[mac-fresh.md](mac-fresh.md)** (`scripts/deploy/mac-fresh.sh install --dev`) instead.

### Phase 4: the main domain on the Mac (Superseded — use `mac-fresh.sh`)

> **Disabled in `mac-go.sh`:** `scripts/deploy/mac-go.sh main` is disabled
> because `macos/scripts/build.sh` builds `OkProxy Go.app` (`~/.okproxy-go`)
> side by side rather than replacing `/Applications/OkProxy Client.app`.
> Follow **[mac-fresh.md](mac-fresh.md)** and **[client-rollout.md](client-rollout.md)**
> (`scripts/deploy/mac-fresh.sh install`) instead. `scripts/deploy/mac-go.sh restore`
> remains available only if you already have a pre-existing `~/.okproxy/rollback/app.zip` backup.

**Every Linux client** moves using `scripts/deploy/client-go.sh`: issue its
identity, publish the registry, and configure `.deploy.client-go` (leave
`OLD_UNIT` empty for an independent Go service, or set `OLD_UNIT` only when
intentionally replacing an existing systemd unit):

```bash
scripts/deploy/client-go.sh install --local        # or: install (over SSH)
```

- **Back:** automatic if the tunnel does not connect. Later: `client-go.sh uninstall`
  removes the Go client (and starts `OLD_UNIT` again if one was set). Change `EXPECT_SESSIONS` each time.

### Phase 5: end the old mode

Only when all clients run Go and have survived a reboot. `status` must show no
`session legacy:` line, and `EXPECT_SESSIONS` must have only new names.

```bash
scripts/deploy/server-go.sh end-legacy
```

- **Check:** the last line is `RESULT: ok`.
- **Back:** `scripts/deploy/server-go.sh rollback`.

After some days, remove the rest. **From here there is no way back to Node.**

1. Canary: quit the dev app, then `./okproxy.sh ca revoke canary` and
   `scripts/deploy/server-go.sh registry`.
2. Mac: `rm -rf ~/.okproxy/{node,repo,certs,rollback}`.
3. Server: `sudo rm -rf /etc/systemd/system/okproxy.service /opt/okproxy` and
   `sudo systemctl daemon-reload`.
4. Remove the Node code from `main`.
5. Last: delete the old CA key everywhere, `.ca/ca-key.pem` on your computer and
   `/var/lib/okproxy/{ca,releases/*/ca}/ca-key.pem` on the server.

## 5. Moving away from Caddy (Legacy In-Place Hosts Only)

Optional. Needs stage `proxy`. okproxy then serves ports 80 and 443 and gets the
certificates itself. Set `ACCEPT_TOS=yes` and, if you want mails, `ACME_CONTACT`.

```bash
scripts/deploy/server-go.sh edge --dry-run
scripts/deploy/server-go.sh edge
```

It imports Caddy's certificates first, so nothing depends on a new one. It refuses
if Caddy serves anything else. Caddy's files are not changed.

**This also ends classical HTTPS.** Caddy accepts old clients, okproxy accepts only
TLS 1.3 with a post-quantum hybrid key exchange. Older browsers, and command line
tools, webhooks, crawlers or monitors without ML-KEM support, cannot connect any
more. Look at [the list](pq-security.md#public-https-who-can-connect) before this
step. There is no option to keep them, except to stay with Caddy.

- **Check:** every domain works in a current browser, and `http://` redirects to `https://`.
- **Back:** automatic if the gate fails. Later: `scripts/deploy/server-go.sh rollback`
  starts Caddy again. Uninstall Caddy only when you no longer want this.

Public certificates now renew by themselves. Port 80 must stay open for that.

## 6. Updates

```bash
git pull && scripts/build-go.sh
scripts/deploy/server-go.sh update                 # or: update --local
scripts/deploy/client-go.sh update                 # or: update --local
```

- `server-go.sh update` updates only the binary and/or server identity — it
  **never** stages or modifies `/var/lib/okproxy/registry.json`. Publish
  registry changes separately with `scripts/deploy/server-go.sh registry`.
- An edge server that still accepts classical key exchange stops doing so with this
  update. See [who can connect](pq-security.md#public-https-who-can-connect).
- Website checks for `https://` use `okproxy probe`, or `curl` if no installed
  release has that command. `cannot check the website from this machine` means
  that this curl has no ML-KEM, not that the website is down. The checks require a
  complete transfer, reject
  okproxy's own router errors (`Unknown tunnel domain`), and accept `2xx`/`3xx`
  by default. Use `LIVE_CHECKS="domain[/path]=code[,code...]"` on the server or
  `CHECK_STATUS=401,403` on Linux clients for intentional non-2xx/3xx codes or
  custom health paths.
- A website check cannot log in. `CHECK_URL`, `LIVE_DOMAINS`, `LIVE_CHECKS` and
  the URLs of `mac-go.sh` and `okproxy probe` are refused if they contain a user
  name or password, because these would end up in process lists and logs. The
  scripts stop before they contact or change anything, and do not show the value.
  Remove the credentials and use a public page, or accept the `401`. Any `@`
  counts: write `%40` in a path. A URL also needs `http://` or `https://`. Paths
  and queries do appear in logs, so put no secret there either.
- To let one more host name reach a client that already works, add an alias
  and publish the registry: [domain-alias.md](domain-alias.md). The server
  must be updated before it gets a registry with an alias.
- `server-go.sh registry` checks `--registry-generation N` independently of
  unrelated legacy faults and **never** downgrades `registry.json` to an older
  generation on timeout or error (fix by publishing a newer generation).

On the Mac (side-by-side `OkProxy Go.app`, see [mac-fresh.md](mac-fresh.md)):

```bash
macos/scripts/build.sh --prod
scripts/deploy/mac-fresh.sh install --restart --dry-run
scripts/deploy/mac-fresh.sh install --restart
```

- **Back:** automatic if the check fails on Linux (`update --previous` reverts
  the server or Linux client binary). On the Mac, rebuild/reinstall the previous
  commit with `scripts/deploy/mac-fresh.sh install --restart` (your existing
  `~/.okproxy-go/settings.json` and registered keys are preserved).

## 7. Renewal

Identities last 365 days. `./okproxy.sh ca list` marks those with less than 30 days
left, and `server-go.sh status` shows the date of the server. Put it in your
calendar: nothing renews them for you.

**The server.** The keys stay the same, so clients need nothing. Fetch the current
file first:

```bash
ssh -t deploy@tunnel.example.com 'sudo install -m 600 -o "$USER" /var/lib/okproxy/server.okproxy server.okproxy'
scp deploy@tunnel.example.com:server.okproxy . && ssh deploy@tunnel.example.com rm server.okproxy
./okproxy.sh ca issue-server --host tunnel.example.com --renew --current server.okproxy
```

Set `SERVER_IDENTITY=server-renewed.okproxy`, then:

```bash
scripts/deploy/server-go.sh update
rm server.okproxy server-renewed.okproxy
```

**A client.** The registry goes first. **From then until the client has its new
file, its domain is offline.** So do both steps directly after each other, and not
through the tunnel that you are renewing.

```bash
./okproxy.sh ca issue-client --name nas --domain nas.example.com \
  --server tunnel.example.com:9443 --replace --out ~/nas.okproxy
scripts/deploy/server-go.sh registry && scripts/deploy/client-go.sh update
```

For the Mac, copy the new file there before you upload the registry. Then open
OkProxy from its menu on the Mac and import the file.

## 8. Revocation

A lost or stolen client:

```bash
./okproxy.sh ca revoke nas
scripts/deploy/server-go.sh registry
```

- **Check:** the script says "The server uses generation N now", and `status` has no
  `session` line for this client. It is disconnected within 5 seconds.
- Take the client out of `EXPECT_SESSIONS` and `LIVE_DOMAINS`.
- There is no way back. Issue a new identity instead.

For a stolen server file or CA, follow "If something is stolen" in
[pq-security.md](pq-security.md).

## 9. When something goes wrong

| You see | Do this |
|---|---|
| The SSH connection dropped | `server-go.sh status`. It says if the action is still running. At most it takes 20 minutes |
| `nothing was changed` | Fix the reason that is shown and run the action again |
| `The old state is back` | The live system works. Read the reason above that line |
| `MANUAL ACTION NEEDED` on the server | See "By hand" below |
| `MANUAL ACTION NEEDED` on the Mac | `open "/Applications/OkProxy Client.app"` and look at its log |
| `the server has registry generation X` | You used an old copy of the CA directory. Use the newest one |
| `Caddy also serves other sites` | Move those sites first, or stay with Caddy |

**By hand, on the server, without the repository:**

```bash
sudo bash /opt/okproxy-go/deploy/server-remote-go.sh status
sudo bash /opt/okproxy-go/deploy/server-remote-go.sh recover
sudo bash /opt/okproxy-go/deploy/server-remote-go.sh rollback
sudo journalctl -u okproxy-go -n 100
```

If nothing else helps before phase 5, start the Node server directly. This also
stops the Go server, until the next reboot:

```bash
sudo systemctl start okproxy caddy
```
