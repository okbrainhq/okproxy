# Deploying okproxy (Go)

You run every command yourself, in the repository, on your own computer. The
Mac script is the exception: it runs on the Mac.

- [1. How it works](#1-how-it-works)
- [2. Prepare](#2-prepare)
- [3. First installation](#3-first-installation)
- [4. Moving the live system from Node to Go](#4-moving-the-live-system-from-node-to-go)
- [5. Moving away from Caddy](#5-moving-away-from-caddy)
- [6. Updates](#6-updates)
- [7. Renewal](#7-renewal)
- [8. Revocation](#8-revocation)
- [9. When something goes wrong](#9-when-something-goes-wrong)

## 1. How it works

The server is always in one stage. Each action goes one step, and `rollback`
goes one step back.

| Stage | Reached with | Port 9443 and 127.0.0.1:8080 | Browsers reach | Old Node clients |
|---|---|---|---|---|
| `side` | `install` | Node server; Go tests on 127.0.0.1:9444 and :8081 | Caddy | work |
| `legacy` | `cutover` | Go | Caddy | work |
| `proxy` | `end-legacy` | Go | Caddy | refused |
| `edge` | `edge` | Go (only 9443) | Go | refused |

Every change of a stage and every update works like this:

1. All checks run first. If one fails, nothing was changed.
2. The new state starts. Clients reconnect within a few seconds.
3. The gate waits up to 90 seconds for all `EXPECT_SESSIONS`, then all
   `LIVE_DOMAINS` must answer.
4. If anything fails, the old state starts again by itself.

This runs on the server as its own systemd unit. **If your SSH connection drops,
do nothing**: it finishes or goes back alone. Look at the result with `status`.
A reboot in the middle also returns to the old state.

Add `--dry-run` to any action to see what it would do.

Files on the server:

| Path | Content |
|---|---|
| `/opt/okproxy-go/current`, `previous` | the release in use and the one before |
| `/opt/okproxy-go/deploy.log` | the last deployment |
| `/usr/local/lib/systemd/system/okproxy-go.service` | the unit |
| `/var/lib/okproxy/server.okproxy` | private keys of the server |
| `/var/lib/okproxy/registry.json` | who may connect |
| `/var/lib/okproxy/current/` | certificates of the old Node server, only read |

## 2. Prepare

The servers need Linux with systemd, `curl` and `sudo`, but no Go, Node or git.
The scripts install no packages and never change the SSH server.

```bash
scripts/build-go.sh                              # needs Go; writes dist/
cp .deploy.server-go.example .deploy.server-go   # then edit it
cp .deploy.client-go.example .deploy.client-go   # only for Linux clients
```

`okproxy` below is the binary for your computer, for example:

```bash
okproxy() { "$PWD/dist/okproxy-darwin-arm64" "$@"; }
```

Create the CA once, on a computer that is not the server. Read
[pq-security.md](pq-security.md) for what it protects.

```bash
okproxy ca init
okproxy ca issue-server --host tunnel.example.com --out ~/server.okproxy
```

`--host` is the name that clients connect to. Copy `~/.okproxy-ca` to an offline
place now. Without it and its passphrase you can never issue anything again.

## 3. First installation

For a new server without the old okproxy. DNS for the tunnel host and for every
app domain must already point to the server.

1. **Server.** Set `DEPLOY_HOST` and `SERVER_IDENTITY`. Leave `LIVE_DOMAINS` and
   `EXPECT_SESSIONS` empty for now.

   ```bash
   okproxy ca issue-client --name nas --domain nas.example.com \
     --server tunnel.example.com:9443 --out ~/nas.okproxy
   scripts/deploy/server-go.sh install
   scripts/deploy/server-go.sh firewall    # allows SSH first, then turns UFW on
   scripts/deploy/server-go.sh cutover
   ```

   If your provider has its own firewall, open 80, 443 and 9443 there.

2. **Client.** Leave `CHECK_URL` empty for now, because HTTPS does not work yet.

   ```bash
   scripts/deploy/client-go.sh install             # or: install --local
   ```

3. **HTTPS.** Set `LIVE_DOMAINS="nas.example.com"`, `EXPECT_SESSIONS="nas"` and
   `ACCEPT_TOS=yes`.

   ```bash
   scripts/deploy/server-go.sh edge
   ```

4. **Check:** `https://nas.example.com/` works in a browser. Then set `CHECK_URL`
   and delete `~/server.okproxy` and `~/nas.okproxy`.

## 4. Moving the live system from Node to Go

Do the phases in this order. You can stop after any phase and continue days later.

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

### Phase 3: a canary on the Mac

The new app runs next to the old one, on a second domain. It is also your second
way in during phase 4. Create a DNS record `canary.example.com` first.

```bash
okproxy ca issue-client --name canary --domain canary.example.com \
  --server tunnel.example.com:9443 --out ~/canary.okproxy
scripts/deploy/server-go.sh registry
```

Copy `canary.okproxy` to the Mac. In the repository on the Mac:

```bash
macos/scripts/build.sh --dev
scripts/deploy/mac-go.sh canary --identity ~/canary.okproxy --url https://canary.example.com/
```

- **Check:** the script says "The canary works". Use the canary domain from another
  network for a day.
- **Back:** quit "OkProxy Client-Dev". The live app was not touched.

### Phase 4: the main domain on the Mac

```bash
okproxy ca issue-client --name mac --domain app.example.com \
  --server tunnel.example.com:9443 --out ~/mac.okproxy
scripts/deploy/server-go.sh registry
```

The old app keeps working, because the domain is in `LIVE_DOMAINS`. Copy
`mac.okproxy` to the Mac. In the repository on the Mac:

```bash
macos/scripts/build.sh --prod
scripts/deploy/mac-go.sh main --identity ~/mac.okproxy \
  --url https://app.example.com/ --canary-url https://canary.example.com/
```

This saves the old app, swaps the apps and starts a watchdog that belongs to
launchd. The watchdog compares the public address with the answer from before for
3 minutes. If it does not come back, the watchdog restores the old app. Your
connection may drop meanwhile. Look at the result with `mac-go.sh status`.

- **Check:** the last line is `RESULT: ok`. `RESULT: restored` means that the old
  app runs again; the reason is above it and in `~/.okproxy/logs/okproxy.log`.
- **Then:** set `EXPECT_SESSIONS` to the new name (`mac` instead of `legacy:2`).
- **From now on, do not go back to the Node server.** A Go client cannot connect to
  it. Bring the clients back first (`restore`, `uninstall`), then the server.
- **Reboot the Mac once** while the canary still runs. Both domains must come back.
- **Back:** `scripts/deploy/mac-go.sh restore`, also days later. Without the
  repository: `bash ~/.okproxy/rollback/mac-go.sh restore`.

**Every Linux client** moves the same way. Issue its identity, upload the
registry, and set `OLD_UNIT` to the unit of the old client and `CHECK_URL` to its
address in `.deploy.client-go`:

```bash
scripts/deploy/client-go.sh install              # or: install --local
```

- **Back:** automatic if the tunnel does not connect. Later: `client-go.sh uninstall`
  starts `OLD_UNIT` again. Change `EXPECT_SESSIONS` each time.

### Phase 5: end the old mode

Only when all clients run Go and have survived a reboot. `status` must show no
`session legacy:` line, and `EXPECT_SESSIONS` must have only new names.

```bash
scripts/deploy/server-go.sh end-legacy
```

- **Check:** the last line is `RESULT: ok`.
- **Back:** `scripts/deploy/server-go.sh rollback`.

After some days, remove the rest. **From here there is no way back to Node.**

1. Canary: quit the dev app, then `okproxy ca revoke canary` and
   `scripts/deploy/server-go.sh registry`.
2. Mac: `rm -rf ~/.okproxy/{node,repo,certs,rollback}`.
3. Server: `sudo rm -rf /etc/systemd/system/okproxy.service /opt/okproxy` and
   `sudo systemctl daemon-reload`.
4. Remove the Node code from `main`.
5. Last: delete the old CA key everywhere, `.ca/ca-key.pem` on your computer and
   `/var/lib/okproxy/{ca,releases/*/ca}/ca-key.pem` on the server.

## 5. Moving away from Caddy

Optional. Needs stage `proxy`. okproxy then serves ports 80 and 443 and gets the
certificates itself. Set `ACCEPT_TOS=yes` and, if you want mails, `ACME_CONTACT`.

```bash
scripts/deploy/server-go.sh edge --dry-run
scripts/deploy/server-go.sh edge
```

It imports Caddy's certificates first, so nothing depends on a new one. It refuses
if Caddy serves anything else. Caddy's files are not changed.

- **Check:** every domain works in a browser, and `http://` redirects to `https://`.
- **Back:** automatic if the gate fails. Later: `scripts/deploy/server-go.sh rollback`
  starts Caddy again. Uninstall Caddy only when you no longer want this.

Public certificates now renew by themselves. Port 80 must stay open for that.

## 6. Updates

```bash
git pull && scripts/build-go.sh
scripts/deploy/server-go.sh update
scripts/deploy/client-go.sh update
```

On the Mac:

```bash
macos/scripts/build.sh --prod
scripts/deploy/mac-go.sh main --url https://app.example.com/ --without-canary
```

- **Back:** automatic if the check fails. Later: `update --previous` for the server
  and Linux clients. On the Mac, install the older build the same way; `restore`
  brings back the old Node app, not the version before.

## 7. Renewal

Identities last 365 days. `okproxy ca list` marks those with less than 30 days
left, and `server-go.sh status` shows the date of the server. Put it in your
calendar: nothing renews them for you.

**The server.** The keys stay the same, so clients need nothing. Fetch the current
file first:

```bash
ssh -t deploy@tunnel.example.com 'sudo install -m 600 -o "$USER" /var/lib/okproxy/server.okproxy server.okproxy'
scp deploy@tunnel.example.com:server.okproxy . && ssh deploy@tunnel.example.com rm server.okproxy
okproxy ca issue-server --host tunnel.example.com --renew --current server.okproxy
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
okproxy ca issue-client --name nas --domain nas.example.com \
  --server tunnel.example.com:9443 --replace --out ~/nas.okproxy
scripts/deploy/server-go.sh registry && scripts/deploy/client-go.sh update
```

For the Mac, copy the new file there before you upload the registry. Then open
OkProxy from its menu on the Mac and import the file.

## 8. Revocation

A lost or stolen client:

```bash
okproxy ca revoke nas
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
sudo bash /opt/okproxy-go/deploy/server-remote-go.sh rollback
sudo journalctl -u okproxy-go -n 100
```

If nothing else helps before phase 5, start the Node server directly. This also
stops the Go server, until the next reboot:

```bash
sudo systemctl start okproxy caddy
```
