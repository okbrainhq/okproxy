# Fresh Installation (Go-Only Native Edge)

Use this guide when deploying okproxy onto a **completely new Linux server**
while leaving any existing okproxy/Node/Caddy setup untouched.

The server runs native Go `--edge` directly on ports `80` (ACME HTTP-01 +
HTTPS redirect), `443` (HTTPS / HTTP/2 with automatic Let's Encrypt
certificates), and `9443` (PQ-hybrid mTLS tunnel). No Node, Caddy, or legacy
mode is installed or needed.

> **Before you start: port 443 accepts only post-quantum hybrid key exchange**
> (TLS 1.3 with `X25519MLKEM768` or `SecP384r1MLKEM1024`), without a fallback or
> an option for one. Your websites will **not** work for older browsers, nor for
> command line tools, webhooks, crawlers or monitors without ML-KEM support.
> Check the ones you depend on against
> [the list](pq-security.md#public-https-who-can-connect) first. The website
> certificates themselves stay classical until public CAs issue post-quantum
> ones.

## 1. Separate Hostnames and DNS

Pick **new hostnames** that do not collide with any live service you want to
keep untouched:

| Purpose | Example placeholder | DNS record |
|---|---|---|
| Tunnel server host | `new-tunnel.example.com` | `A` / `AAAA` -> `<NEW_SERVER_IP>` |
| First app (canary) | `app1.new.example.com` | `A` / `AAAA` -> `<NEW_SERVER_IP>` |
| Second app | `app2.new.example.com` | `A` / `AAAA` -> `<NEW_SERVER_IP>` |

Create DNS for `new-tunnel.example.com` before starting the server. Create DNS
for each app hostname before testing HTTPS or setting `CHECK_URL` /
`LIVE_DOMAINS` for that app.

Open TCP ports **80**, **443**, and **9443** (plus your SSH port if using SSH)
in your cloud/provider firewall.

## 2. Build and Create the CA (Admin Machine Only)

Run these steps on your own trusted admin computer (never create the CA on the
tunnel server):

```bash
# Build static Linux and macOS binaries + SHA256SUMS into dist/
scripts/build-go.sh

# 1. Initialize a new CA (writes unencrypted ca.key by default;
#    pass --passphrase to encrypt it in ca.sealed with >= 16 characters)
./okproxy.sh ca init

# 2. Issue the server identity for the new tunnel hostname
./okproxy.sh ca issue-server \
  --host new-tunnel.example.com \
  --out ~/new-server.okproxy

# 3. Export the initial registry (generation 2 after issue-server)
./okproxy.sh ca export --install ~/new-registry.json
```

Back up `~/.okproxy-ca/` (`ca.key` or `ca.sealed`, plus `registry.json`) to an
offline location if you plan to add clients or renew identities later. An
unencrypted `ca.key` relies on file permissions and disk encryption; keep the
directory private and never copy it to a server or client.

**Deleting the CA keys after setup (supported option).** If you do not want this
CA to ever issue additional identities, you can delete `ca.key` (or `ca.sealed`)
once the server and all clients are set up and verified. Keep `registry.json`
(it holds no secrets) if you still want `./okproxy.sh ca list`, `ca revoke`, and
`ca export` to work. Consequence: once the CA keys are deleted, identities
cannot be renewed, so they stop working when they expire (365 days), and
replacing them requires creating a new CA and new files for the server and every
client.

## 3. File Transfer Boundaries

Keep secret boundaries strict across machines:

| File | Created on | Copy to new server? | Copy to client? | After install |
|---|---|---|---|---|
| `~/.okproxy-ca/ca.key` or `ca.sealed` | Admin machine | **NEVER** | **NEVER** | Keep offline / admin machine only, or delete after setup |
| `~/new-server.okproxy` | Admin machine | **Yes** (`/var/lib/okproxy/server.okproxy`, mode `0600`) | **NEVER** | Delete local copy on admin machine |
| `~/new-registry.json` (or `~/.okproxy-ca/registry.json`) | Admin machine | **Yes** (`/var/lib/okproxy/registry.json`, mode `0644`, public metadata only) | No | Keep updated via `registry` action |
| `~/app1.okproxy` | Admin machine | **NEVER** | **Yes** (only to the `app1` client host, mode `0600`) | Delete local copy on admin machine |
| `dist/okproxy-linux-<arch>` + `dist/SHA256SUMS` | Admin machine | **Yes** | **Yes** | Public release binaries |

## 4. Fresh Server Install (Native `--edge`)

Prerequisites on the new Linux server: `systemd`, `curl`, and root or `sudo`
access. No Go, Node, git, Caddy, or other third-party tooling is required on the
server (the release binary is static Go stdlib only).

`scripts/deploy/server-go.sh fresh` enforces safety guards:
- Requires an **explicit CLI target** (`--local` or `user@new-host`) — never
  reuses `DEPLOY_HOST` from any config file or `.deploy.server`.
- Requires **`ACCEPT_TOS=yes`** (explicit consent to the ACME CA terms).
- Requires existing **`SERVER_IDENTITY`** and **`REGISTRY`** files.
- **Rejects** legacy/Caddy variables (`LEGACY_DIR`, `CADDY_DATA`, `CADDYFILE`,
  `FORWARD_CLIENT_IP`).
- **Fails safely** if any existing `okproxy-go`, legacy `okproxy`,
  `/var/lib/okproxy/{current,server.okproxy,registry.json}`, or active `caddy`
  is detected on the host.
- **Bootstraps before any client connects**: `LIVE_DOMAINS` and
  `EXPECT_SESSIONS` start empty.

### Option A: Directly on the New Server (No SSH Required)

Copy the repo (or `scripts/deploy/`, `dist/`, `new-server.okproxy`, and
`new-registry.json`) to the new server via your preferred channel, then on the
new server:

```bash
cp .deploy.server-go.example .deploy.server-go
```

Edit `.deploy.server-go` on the new server:

```bash
SERVER_IDENTITY=~/new-server.okproxy
REGISTRY=~/new-registry.json
DIST=dist
ACCEPT_TOS=yes
ACME_CONTACT=ops@example.com
LIVE_DOMAINS=""
EXPECT_SESSIONS=""
```

Preview, then install and verify:

```bash
scripts/deploy/server-go.sh fresh --local --dry-run
scripts/deploy/server-go.sh fresh --local
scripts/deploy/server-go.sh firewall --local   # optional: allows SSH + 80/443/9443, enables UFW
scripts/deploy/server-go.sh status --local
```

Delete the temporary `~/new-server.okproxy` copy once `RESULT: ok` appears.

### Option B: Remotely Over SSH From Your Admin Machine

On your admin machine, create `.deploy.server-go`:

```bash
DEPLOY_HOST=deploy@new-tunnel.example.com
# SSH_PORT=2222
SERVER_IDENTITY=~/new-server.okproxy
REGISTRY=~/.okproxy-ca/registry.json
DIST=dist
ACCEPT_TOS=yes
ACME_CONTACT=ops@example.com
LIVE_DOMAINS=""
EXPECT_SESSIONS=""
```

Pass the new host **explicitly** on the `fresh` command line:

```bash
scripts/deploy/server-go.sh fresh deploy@new-tunnel.example.com --dry-run
scripts/deploy/server-go.sh fresh deploy@new-tunnel.example.com
scripts/deploy/server-go.sh firewall deploy@new-tunnel.example.com   # optional
scripts/deploy/server-go.sh status
```

Delete `~/new-server.okproxy` from your admin machine after `RESULT: ok`.

### Expected `status` Output (Bootstrap)

`status` shows:
- `Stage:   edge`
- `Release: <version>-<hash>`
- `Unit:    okproxy-go active, at boot enabled`
- Server identity expiry date
- `generation 2` and `registry healthy`
- `RESULT: ok`

## 5. Add Clients One at a Time

Add one client at a time so each service is verified independently.

### Step 5.1: Issue a Client Identity and Publish the Registry

On your admin machine:

```bash
./okproxy.sh ca issue-client \
  --name app1 \
  --domain app1.new.example.com \
  --server new-tunnel.example.com:9443 \
  --out ~/app1.okproxy

# If using Option A (no SSH), export and copy the updated registry to the server:
./okproxy.sh ca export --install ~/new-registry.json
```

Publish the updated registry to the new server (this reloads live within 5 s
without restarting `okproxy-go` or dropping existing sessions):

```bash
# Directly on the new server (--local):
scripts/deploy/server-go.sh registry --local

# Or from your admin machine (SSH):
scripts/deploy/server-go.sh registry
```

> Registry updates are strictly monotonic: if the server cannot confirm the new
> generation, `registry.json` is **never** downgraded to an older file on disk.
> Fix any registry problem by publishing a newer generation.

### Step 5.2: Install a Linux Client

Transfer `~/app1.okproxy` (mode `0600`) to the `app1` client host (or keep it on
your admin machine if deploying to the client over SSH).

Copy `.deploy.client-go.example` to `.deploy.client-go` (for additional clients
on the same admin machine, use separate files such as
`OKPROXY_CONFIG=.deploy.client-go-app2`):

```bash
# DEPLOY_HOST=me@client1.example.com   # omit when using --local
CLIENT_NAME=app1                       # distinct name -> okproxy-client-go-app1
IDENTITY=~/app1.okproxy                # first install MUST supply a fresh existing file
TARGET=localhost:3000
SCOPE=system                           # or SCOPE=user (no sudo)
# Leave OLD_UNIT empty for an independent Go service.
# Leave CHECK_URL empty until app1.new.example.com DNS points to the new server.
# CHECK_URL=https://app1.new.example.com/
# CHECK_STATUS=200                     # optional; default expects 2xx/3xx and a complete answer
```

Install directly on the client host (`--local`) or via SSH:

```bash
# On the client host (no SSH):
scripts/deploy/client-go.sh install --local --dry-run
scripts/deploy/client-go.sh install --local
scripts/deploy/client-go.sh status --local

# Or from your admin machine (SSH):
scripts/deploy/client-go.sh install
scripts/deploy/client-go.sh status
```

Verify the session on the server (`server-go.sh status` shows `session dual:... app1: app1.new.example.com`).
Native `--edge` begins background ACME HTTP-01 certificate issuance on port 80
as soon as a domain appears in `/var/lib/okproxy/registry.json` (and stores
issued certificates under `/var/lib/okproxy/acme`), so make sure DNS for
`app1.new.example.com` points to the new server before or right when publishing
the registry. Then verify `https://app1.new.example.com/` in a current browser or with
`okproxy probe https://app1.new.example.com/`. An error from `curl` may only mean
that it has no ML-KEM (OpenSSL before 3.5), which okproxy requires. See
[docs/client-rollout.md](client-rollout.md) for full one-client cutover and
single-client rollback steps.

Fresh Linux client paths (leaving any legacy `~/.okproxy` and `okproxy-client-*`
units untouched):
- `SCOPE=system`: `/opt/okproxy-client-go/<name>/`, `/var/lib/okproxy-client/<name>.okproxy`, unit `okproxy-client-go-<name>.service`
- `SCOPE=user` (no sudo): `~/.local/share/okproxy-client-go/<name>/`, `~/.okproxy-go/clients/<name>.okproxy`, user unit `okproxy-client-go-<name>.service`

Once `app1.new.example.com` is live:
1. Delete the transfer copy `~/app1.okproxy`.
2. Add `app1.new.example.com` to `LIVE_DOMAINS` and `app1` to `EXPECT_SESSIONS` in `.deploy.server-go`.
3. Optionally set `CHECK_URL=https://app1.new.example.com/` (and `CHECK_STATUS=401,403` if your app intentionally returns 401/403) in `.deploy.client-go` for future client updates.
4. Repeat Step 5 for the next client (`app2`, etc.), using a distinct `CLIENT_NAME` and separate config file.

For macOS clients, follow [docs/mac-fresh.md](mac-fresh.md) to install
`OkProxy Go.app` side by side in `~/Applications` (`~/.okproxy-go`, no `sudo`),
or run the standalone `okproxy client` / `okproxy app` CLI (see [docs/client.md](client.md#macos)).

## 6. How to Update

### Server Binary Update (Never Touches `registry.json`)

```bash
scripts/build-go.sh
# Directly on the server (--local) or remotely (SSH):
scripts/deploy/server-go.sh update --local
# Or: scripts/deploy/server-go.sh update
```

- Before any client connects (`LIVE_DOMAINS=""`, `EXPECT_SESSIONS=""`), `update`
  runs in bootstrap mode and gates on server health.
- Once clients are connected, `update` requires both `LIVE_DOMAINS` and
  `EXPECT_SESSIONS` to be set.
- Website checks use `okproxy probe`, because the `curl` of many servers has no
  post-quantum key exchange. Only if no installed release has that command do they
  use `curl`; if that has no ML-KEM either, they stop with `cannot check the
  website from this machine` rather than report an outage. They require a
  complete transfer, reject okproxy's own router errors (`Unknown tunnel domain`, `Tunnel client not
  connected`), and default to `2xx`/`3xx`. For apps with a health endpoint or
  intentional `401`/`403`, set `LIVE_CHECKS`:

  ```bash
  LIVE_CHECKS="app1.new.example.com/healthz=200 admin.new.example.com/=401,403"
  ```

- `update` **never** stages or modifies `/var/lib/okproxy/registry.json`. Always
  publish registry changes separately with `scripts/deploy/server-go.sh registry`.
- To revert to the prior binary:

  ```bash
  scripts/deploy/server-go.sh update --previous --local
  ```

### Linux Client Binary Update

```bash
scripts/deploy/client-go.sh update --local
# Revert to prior binary:
scripts/deploy/client-go.sh update --previous --local
```

(`update` keeps the already-installed identity if you deleted the local transfer
copy after first install.)

## 7. Renewal and Revocation

Identities are valid for 365 days (`./okproxy.sh ca list` flags those with < 30 days
left; `server-go.sh status` prints the server expiry date).

**Renew the server identity** (keys stay unchanged, so clients need no changes):

```bash
# Copy current /var/lib/okproxy/server.okproxy to your admin machine (mode 0600), then:
./okproxy.sh ca issue-server --host new-tunnel.example.com --renew --current ~/server.okproxy --out ~/server-renewed.okproxy
# Set SERVER_IDENTITY=~/server-renewed.okproxy in .deploy.server-go, then:
scripts/deploy/server-go.sh update --local   # or: update
rm -f ~/server.okproxy ~/server-renewed.okproxy
```

**Renew a client identity** (publish registry first, then update the client
immediately — do not run this through the client tunnel being replaced):

```bash
./okproxy.sh ca issue-client --name app1 --domain app1.new.example.com \
  --server new-tunnel.example.com:9443 --replace --out ~/app1.okproxy
scripts/deploy/server-go.sh registry --local && scripts/deploy/client-go.sh update --local
rm -f ~/app1.okproxy
```

**Give a client one more host name** (an alias; the client keeps its identity
and needs no update — see [domain-alias.md](domain-alias.md) for DNS, checks and
the way back):

```bash
./okproxy.sh ca alias add app1 shop.example.net
scripts/deploy/server-go.sh registry --local
```

**Revoke a client**:

```bash
./okproxy.sh ca revoke app1
scripts/deploy/server-go.sh registry --local
```

Then remove `app1` from `EXPECT_SESSIONS` and its domain from `LIVE_DOMAINS`.

## 8. Durable Rollback and Recovery

Every server and client deployment records pre-commit backups (prior release
symlink, unit file, identity, and enabled states) persistently in
`/opt/okproxy-go/pending.state` and `/opt/okproxy-go/rollback-backup` (or under
`/opt/okproxy-client-go/<name>/`), and installs a boot-recovery oneshot unit
(`okproxy-recovery-go.service` / `okproxy-client-recovery-<name>.service`).

- If a gate or commit step fails (including unit rename, `daemon-reload`, or
  `enable`/`disable`), recovery restores every modified file and boot state and
  verifies the recovered service before printing `The old state is back.`.
- If a power loss or reboot interrupts a commit, systemd runs the boot-recovery
  unit on startup before services launch.
- If recovery cannot restore a file or the recovered service fails health
  verification, it prints `MANUAL ACTION NEEDED` and never claims success. Inspect
  and run local recovery on the server with:

  ```bash
  sudo bash /opt/okproxy-go/deploy/server-remote-go.sh status
  sudo bash /opt/okproxy-go/deploy/server-remote-go.sh recover
  sudo journalctl -u okproxy-go -n 100
  ```
