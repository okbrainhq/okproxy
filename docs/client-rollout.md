# Move one client at a time to a fresh Go server

Start with [the fresh server installation](fresh-install.md). Leave the old
server, its DNS name, keys and configuration alone. Keep each old client and
its route available until that client's new path is verified. No old credentials
or compatibility mode are needed on the new host.

Use a **dedicated tunnel name** such as `tunnel-new.example.com:9443` for all
new clients. It must resolve to the new server and match its issued identity.
Browsers use separate names. Move one row at a time, in either order:

| Client | Go identity name | Public app name | Optional test name |
|---|---|---|---|
| aZero / Linux | `azero` | `azero.example.com` | `azero-test.example.com` |
| Mac (macOS) | `mac` | `mac.example.com` | `mac-test.example.com` |

## Checklist for one row

1. **Record a way back.** Save this app's current DNS records (including IPv6
   and aliases), TTL, target host:port, client startup settings and a known
   response. Lower the TTL ahead of time and let the previous TTL expire.
   Keep access to the client outside the tunnel. Check the local HTTP target
   directly and note which other clients already work on the new server.

2. **Choose the name and timing.** For a rehearsal, point only the test name
   at the new host and use a separate name and file such as `azero-test` and
   `azero-test.okproxy` in the steps below. A canary certificate covers **only
   the canary**. Stop the rehearsal client before reusing its app or service.
   Repeat with the actual name and its own identity at cutover; don't just
   change DNS underneath a canary-only identity.

   The Go edge requests certificates for registered domains, even before a
   client connects. Don't publish the actual name to the new registry days
   early: HTTP-01 validation for that exact name must reach the new host on
   TCP 80. A local hosts entry or `curl --resolve` doesn't change the CA's
   route. Coordinate the registry upload, client start and DNS change in one
   window. **Expect a possible HTTPS gap** during DNS propagation, issuance
   or retries. Keep port 80 open for renewal and 443 for browsers.

3. **Issue only this client.** On the operator machine use the same current
   Go CA used for the new server. Check `./okproxy.sh ca list` for conflicts. For
   the actual aZero name, for example:

   ```bash
   ./okproxy.sh ca issue-client --name azero --domain azero.example.com \
     --server tunnel-new.example.com:9443 --out ~/azero.okproxy
   ./okproxy.sh ca inspect ~/azero.okproxy
   ```

   Verify the name, domains and destination. Transfer only this private file
   securely (mode `0600`), never the CA. Repeat `--domain` only for aliases
   that belong to the same client and are ready to move together. Don't use
   `--replace` to add a client: it revokes existing owners matching the name
   **or any domain**, including their other routes.

4. **Publish and connect.** Verify `.deploy.server-go` points to the **new**
   host and `REGISTRY` to the complete updated Go CA registry (default
   `~/.okproxy-ca/registry.json`). From the repository:

   ```bash
   scripts/deploy/server-go.sh registry
   scripts/deploy/server-go.sh status
   ```

   Check the new generation and the existing sessions. The running server
   reloads the registry; no server restart or reinstall is needed. Start only
   the selected client:

   - **aZero (Linux):** use a separate `.deploy.client-go` on Linux. Set
     `CLIENT_NAME=azero`, `IDENTITY=~/azero.okproxy` (check the file exists),
     and `TARGET` to the actual local HTTP endpoint, e.g. `127.0.0.1:3000`.
     Leave `OLD_UNIT=` and `CHECK_URL=` empty. Otherwise installation can stop
     the old service or check an address still served by the old host. Run
     `scripts/deploy/client-go.sh install --local --dry-run`, then
     `scripts/deploy/client-go.sh install --local`, then
     `scripts/deploy/client-go.sh status --local`. Both `SCOPE=system`
     (`/opt/okproxy-client-go/azero`, `/var/lib/okproxy-client/azero.okproxy`)
     and `SCOPE=user` (`~/.local/share/okproxy-client-go/azero`,
     `~/.okproxy-go/clients/azero.okproxy`, no sudo) stay completely separate
     from legacy `~/.okproxy` and `okproxy-client-*`. Check the unit is active,
     enabled and the client connected to the new server.
   - **Mac (macOS):** use the standalone side-by-side menu bar app by
     following [the fresh Mac instructions](mac-fresh.md) (`~/Applications/OkProxy Go.app`,
     `~/.okproxy-go`) with `mac.okproxy` and the Mac's own target, or run
     the standalone `okproxy client` CLI directly (see [docs/client.md](client.md)).
     Do not run two instances against the same identity file at the same time,
     and do not use aZero's identity or stop its service.

5. **Check sessions before switching DNS.** On the new server, as a user
   able to read the status file, check the selected name and add an `--expect`
   for each previously connected client:

   ```bash
   okproxy status --status-file /run/okproxy/status.json --wait 60s --expect azero
   # Once both are running:
   okproxy status --status-file /run/okproxy/status.json --expect azero --expect mac
   ```

6. **Switch and verify.** Change only this app's DNS to the new host. Check
   all A/AAAA records and CNAME targets; don't move a shared alias or wildcard.
   A connected tunnel doesn't prove public HTTPS. Check the certificate and
   expected app response from outside, e.g. `okproxy probe https://azero.example.com/`,
   or `curl -v` without `-k`. That curl needs ML-KEM (OpenSSL 3.5 or newer): the
   new edge accepts only post-quantum hybrid key exchange, so older browsers and
   tools, webhooks, crawlers and monitors without it stop working for this name
   ([list](pq-security.md#public-https-who-can-connect)). Confirm the peer IP is
   the new host, try a real app operation and a live stream if applicable, and recheck earlier domains. If TLS fails,
   check DNS, port 80 and the edge log's `nextAttempt`. Keep both paths while
   caches drain. Verify client restart and reconnection before retiring just
   its old client. Only then add verified names to `EXPECT_SESSIONS` and
   domains to `LIVE_DOMAINS` for future deployment checks.

## Roll back only this client

- Before switching DNS, stop just the failed new client. After switching,
  confirm the old client is running, restore just this app's saved DNS records
  and verify the old route. Allow for cached answers pointing to the new host;
  keep it serving if possible until they expire. On Linux stop the selected
  `okproxy-client-go-azero` unit in its configured scope; on Mac stop the new
  tunnel. Leave the other clients running and recheck them. Remove only the
  rolled-back entries from deployment checks. Don't roll back the server or
  restore an older registry.
- **Retry with the same Go identity:** keep the installed file private. Stop
  the other instance first, including any automatic restart. Only one instance
  may use it. Linux `uninstall` deletes the installed file; `update --previous`
  changes the binary, not the identity or DNS.
- **Abandon a new identity:** confirm the exact name or serial with
  `./okproxy.sh ca list`, then revoke only that unused identity (for example
  `./okproxy.sh ca revoke azero-test`) and publish with `scripts/deploy/server-go.sh registry`.
  Check server status and the surviving routes. Revocation is permanent; if
  a file was replaced or revoked, issue a new one rather than restoring it.
