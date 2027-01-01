# A second host name for a client (alias)

An alias lets one more host name reach the web app of a client that already
works. Example: `app1.new.example.com` is served by the client `app1`, and
`shop.example.net` should reach the same app.

The alias is one line in the registry. The client keeps its identity file, its
keys and its running session. Nothing is restarted on the client, and the
client needs no update.

The other way to a second name is a new identity with two `--domain` options
(`ca issue-client --replace`). That replaces the file on the client.

- [What it does](#what-it-does)
- [Set up](#set-up)
- [Roll back](#roll-back)
- [What the web app sees](#what-the-web-app-sees)
- [Rules](#rules)

## What it does

```
./okproxy.sh ca alias add    NAME|SERIAL DOMAIN
./okproxy.sh ca alias remove DOMAIN
```

Both commands change only `registry.json` in the CA directory, like `ca revoke`.
They need neither the CA keys nor a passphrase. The change takes effect when the
registry is on the server, within 5 seconds and without a restart.

With the alias in the registry, the server:

- sends every request for the alias to the session of that client, so to the
  one `--target` of that client;
- gets a certificate for the alias by itself, over HTTP-01 on port 80, exactly
  as for the domains of clients (behind Caddy, `/_okproxy/caddy-ask` says yes);
- answers `502 Tunnel client not connected for DOMAIN` while the client is
  away, and `404 Unknown tunnel domain` when the alias is removed.

A client cannot ask for an alias, not even its own. Who gets one is decided
only by whoever may write the registry.

## Set up

The commands are for the layout of [fresh-install.md](fresh-install.md): your
admin machine has the repository, the CA in `~/.okproxy-ca` and
`.deploy.server-go`. Add `--local` to every `server-go.sh` command if you run
them on the server itself.

Set the two names once, in the shell you use for the steps:

```bash
CLIENT=app1                 # NAME of the client in: ./okproxy.sh ca list
ALIAS=shop.example.net      # the new host name
```

### 1. DNS

Point `A` (and `AAAA`, if the server has IPv6) of the alias to the tunnel
server, like the domain of the client. Port 80 of the server must be reachable,
because the certificate comes over HTTP-01. If the zone of the alias has `CAA`
records, they must allow `letsencrypt.org`.

Do this first. A certificate request for a name without DNS fails and is
repeated later, with growing pauses.

### 2. Update the server

The server must know aliases **before** it gets a registry with one. Build and
update it, and check:

```bash
git pull
scripts/build-go.sh
scripts/deploy/server-go.sh update --dry-run
scripts/deploy/server-go.sh update
scripts/deploy/server-go.sh status
```

`status` must end with `RESULT: ok`. Clients reconnect within a few seconds
during the update. They need no update themselves. As for every update with
connected clients, `LIVE_DOMAINS` and `EXPECT_SESSIONS` must be set in
`.deploy.server-go`.

### 3. Add the alias and publish the registry

```bash
./okproxy.sh ca list
./okproxy.sh ca alias add "$CLIENT" "$ALIAS"
./okproxy.sh ca list
```

The second list shows the client with `DOMAIN,alias:shop.example.net` and a
generation that is one higher. Then publish:

```bash
scripts/deploy/server-go.sh registry
```

With `--local` on the server, bring the registry there first:

```bash
./okproxy.sh ca export --install ~/new-registry.json    # on the admin machine
# copy ~/new-registry.json to the server, to the path of REGISTRY in .deploy.server-go
scripts/deploy/server-go.sh registry --local            # on the server
```

A server that is too old refuses the file with `cannot inspect the registry`
and changes nothing. Do step 2 then.

### 4. Check

```bash
scripts/deploy/server-go.sh status
./okproxy.sh probe "https://$ALIAS/"
```

- `status` shows the session of the client with the alias:
  `session dual:... app1: app1.new.example.com alias:shop.example.net, ...`.
- `probe` prints the status code that the web app gives for this host name. It
  prints `000` until the certificate is there, which takes some seconds. The
  log on the server says when: `sudo journalctl -u okproxy-go -n 50` has a line
  `edge: new certificate` with the name.

If you want `update` to check the alias from now on, add it to `LIVE_DOMAINS`
in `.deploy.server-go`. The check expects `2xx` or `3xx` for `/`. If the app
answers something else for the alias, name a path and a code, for example
`LIVE_CHECKS="shop.example.net/=404"`.

## Roll back

Remove the alias and publish the registry:

```bash
./okproxy.sh ca alias remove "$ALIAS"
scripts/deploy/server-go.sh registry
./okproxy.sh probe "https://$ALIAS/"     # 000 after some seconds: the server has no such name
```

- New requests for the alias get `404 Unknown tunnel domain` within 5 seconds.
  One second later the server also stops answering TLS for the name.
- The client, its own domains and its session are not touched.
- Requests and WebSockets that are already open on the alias run to their end.
  To cut them at once, restart the client.
- The certificate stays in `/var/lib/okproxy/acme/` and is not renewed. It is
  used again if the alias comes back. Delete its directory if you do not want
  that.
- Remove the alias from `LIVE_DOMAINS` and `LIVE_CHECKS` again, and the DNS
  record if the name should not point to the server.

To go back to a server **from before** aliases, remove the alias and publish
the registry first, then run `scripts/deploy/server-go.sh update --previous`. An
old server does not start with a registry that has an alias. `update
--previous` then fails its check and returns to the new server, as after any
update that fails.

## What the web app sees

A request for the alias arrives at the target like a request for the domain of
the client, with the alias as the public name:

| Header | Value |
|---|---|
| `X-Forwarded-Host` | the alias: lower case, no port, no dot at the end |
| `Host` | `HOST:PORT` of `--target`; with `--preserve-host` the alias |
| `X-Forwarded-Proto` | `https` with `--edge`; behind a proxy what that proxy says |
| `X-Forwarded-For` | as for every request, see [server.md](server.md#modes) |

A web app that should show only some pages under the alias has to look at
`X-Forwarded-Host` (or at `Host` with `--preserve-host`) and refuse the rest.
okproxy passes every path.

The value comes from the server, which took it from the host name of the
request. With `--edge` that name must also equal the name of the TLS
connection, or the answer is 421. `X-Forwarded-Host`, `X-Forwarded-Proto`,
`X-Forwarded-For` and `Forwarded` from a browser never arrive: the client
replaces the first three and drops the last. So a request for the domain of the
client cannot pretend to be for the alias, nor the other way round.

The web app can trust these headers only if nothing but the okproxy client can
reach its port. Let it listen on `127.0.0.1`.

As on every host name, `Origin` and `Referer` reach the target only for
WebSockets.

## Rules

- An alias is one exact DNS name. No wildcard, no IP address, no port.
- A client can have one alias.
- A name has one owner. The alias cannot be a domain or an alias of any client
  that is not revoked, and no other client can be issued with a domain that is
  an alias (`--replace` does not change that). Remove the alias first.
- Only a client that is neither revoked nor expired can get an alias. An
  expired client serves nothing, its alias included.
- `ca revoke` ends the alias with the client.
- `ca issue-client --replace` with the same `--name`, which is how an identity
  is renewed, moves the alias to the new identity. A client with another name
  that takes over the domain does not get it. The command says which of the two
  happened.
- **All or nothing.** A client has one target. If a client with several domains
  was started with `--domain` for only some of them, the server does not know
  whether that target is the right one for the alias, so it answers 502 for
  the alias and logs `alias not served` once when the client connects. Start
  the client without `--domain`, or with all its domains.
- Aliases are for Go clients. A Node client never serves a name that is an
  alias in the registry, also not with `--legacy-handover`.
- A registry without aliases is byte for byte what it was before. A registry
  with one has `"aliases": ["shop.example.net"]` in the entry of the client.
  Servers from before this feature refuse such a file: a running one keeps the
  last good registry and says so in its status, a starting one does not start.
