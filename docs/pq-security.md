# Post-quantum security of the tunnel

This describes the Go version of okproxy: the connection between
`okproxy client` and `okproxy server`, and the files behind it. The Node
version and `--legacy-dir` clients do not have these properties.

## What is protected

| Threat | Protection |
|---|---|
| Tunnel traffic recorded today, decrypted with a quantum computer later | The key exchange combines ML-KEM-1024 and P-384. Both must be broken |
| Someone in the middle who can break P-384 | ML-DSA-87 certificates on both sides |
| Someone in the middle who can break ML-DSA or finds a bug in it | A second proof with P-384 keys on both sides, tied to the same session |
| Downgrade to older algorithms | There is one protocol version, one key exchange and no fallback |
| A client that claims another client's domain | The registry gives each domain one owner. The server uses the registry, not the client's claim |
| Client certificates forged with a stolen CA key | The server accepts only keys listed in the registry |
| A stolen client file | Revoke it. Live sessions end within 5 seconds after the new registry is installed |

## What is not protected

- **Public HTTPS.** Browsers use normal public certificates (ECDSA or RSA),
  because public CAs do not issue post-quantum ones yet. The key exchange can
  be hybrid, so recorded traffic is safe with a current browser. An active
  attacker who can break the certificate's algorithm could still impersonate
  the website.
- **The server and the client themselves.** The server decrypts public traffic
  and passes it into the tunnel. Whoever controls the server sees everything.
  The client talks plain HTTP to its target.
- **Stolen identity files.** `*.okproxy` holds both private keys, unencrypted,
  because the service has to start on its own. Having two algorithms does not
  help here. Only file permissions and revocation do.
- **Server revocation.** Clients have no registry. They accept every
  certificate from their CA for the server's host name until it expires, at
  most 365 days. So revoking a server identity does not stop a thief. See
  "If something is stolen".
- **Metadata.** An observer sees addresses, times and sizes. A server learns
  the client's certificate, with its domains, during the handshake.

## Algorithms

| Purpose | Choice |
|---|---|
| Protocol | TLS 1.3 only, no session resumption, ALPN `okproxy-dual/1` |
| Key exchange | `SecP384r1MLKEM1024` only |
| First authentication | ML-DSA-87 certificates from an ML-DSA-87 CA, mutual, inside TLS |
| Second authentication | ECDSA P-384 with SHA-384, from a separate P-384 CA, mutual |
| CA file | PBKDF2-HMAC-SHA-512 with 1,000,000 rounds, then AES-256-GCM |

Everything comes from the Go standard library. The only protocol of our own is
the second authentication: each side signs a value that is unique to the TLS
session, its role, and both ML-DSA certificates. The code is in
`internal/dualauth`. It has not had an independent audit.

Go picks the TLS cipher and may choose AES-128-GCM. That is sound, but it
means that this is not strict CNSA 2.0, which asks for AES-256.

## Keys and files

| File | Where | Secret |
|---|---|---|
| `ca.sealed` | CA directory (`~/.okproxy-ca`) on an admin computer, plus one offline copy | Yes, encrypted with the passphrase |
| `registry.json` | CA directory; an exported copy on the server | No, but whoever can change the server's copy decides who gets in |
| `server.okproxy` | Tunnel server | **Yes** |
| `NAME.okproxy` | The client's computer | **Yes** |

- Keep the CA off the public server. Use a long random passphrase. Without the
  file and its passphrase nothing new can be issued.
- Identity files must have mode 0600 and belong to the user that runs okproxy.
  The program refuses them otherwise.
- Move an identity file over a trusted channel such as `scp`, then delete the
  original. It also tells the client which CA to trust, so compare the CA
  fingerprints with `okproxy ca inspect FILE`.
- The CA lasts 5 years, identities 365 days. Renewal is manual. `ca list`
  marks identities with less than 30 days left.

```
okproxy ca init
okproxy ca issue-server --host tunnel.example.com
okproxy ca issue-client --name mac --domain app.example.com --server tunnel.example.com:9443
okproxy ca export --install registry.json      # copy to the server, replace by rename
okproxy ca revoke mac                          # then export and install again
```

A change counts only after the exported registry is on the server. A running
server refuses a registry that is damaged or older than its own and keeps the
last good one. After a restart it cannot know that a file is old, so never
restore an old registry.

**Renewing a client.** Issue with `--replace`, which revokes the old identity in
the same registry. Bring the new file to the client first. Then install the
registry, which disconnects the old identity, and switch the client over. If
the client is reachable only through this tunnel, prepare that last step to run
on its own.

## If something is stolen

- **Client file:** `ca revoke`, export, install. Then issue a new one.
- **Server file:** make the stolen host name worthless. Issue a server identity
  for a **new host name** and new client identities with that `--server`, or
  start over with a new CA. A new client file for the same host name and CA
  does not help.
- **CA file and passphrase:** create a new CA and issue everything again. Until
  then the thief can impersonate the server to clients, but cannot connect to
  the server as a client.
