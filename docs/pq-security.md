# Post-quantum security

This describes the Go version of okproxy: the connection between
`okproxy client` and `okproxy server`, the files behind it, and the
[public HTTPS](#public-https-who-can-connect) of `--edge`. The Node version and
`--legacy-dir` clients do not have the properties of the tunnel. (Node clients
do need TLS 1.3 with `X25519MLKEM768`, but their certificates are RSA.)

## What is protected

| Threat | Protection |
|---|---|
| Tunnel traffic recorded today, decrypted with a quantum computer later | The key exchange combines ML-KEM-1024 and P-384. Both must be broken |
| Public HTTPS traffic of `--edge` recorded today, decrypted with a quantum computer later | Every connection uses a hybrid key exchange with ML-KEM. Clients without it are refused |
| Someone in the middle of the tunnel who can break P-384 | ML-DSA-87 certificates on both sides |
| Someone in the middle of the tunnel who can break ML-DSA or finds a bug in it | A second proof with P-384 keys on both sides, tied to the same session |
| Downgrade to older algorithms | There is one protocol version, one key exchange and no fallback |
| A client that claims another client's domain | The registry gives each domain one owner. The server uses the registry, not the client's claim |
| Client certificates forged with a stolen CA key | The server accepts only keys listed in the registry |
| Servers forged with a stolen CA key | A client accepts only the server keys that are pinned in its identity file |
| A stolen server file | Replace the server keys and give every client a new file. A client with the new file rejects the old server |
| A stolen client file | Revoke it. Live sessions end within 5 seconds after the new registry is installed |

## What is not protected

- **The certificates of public HTTPS.** They remain classical (ECDSA P-384 from
  the built-in ACME client, or what was imported from Caddy) until public CAs
  issue post-quantum ones. Recorded traffic is safe, because the key exchange is
  hybrid. An active attacker who can break the certificate's algorithm while a
  visitor connects could still impersonate the website.
- **HTTPS of a proxy in front.** With `--behind-proxy`, the other proxy (such as
  Caddy) decides about TLS versions and key exchange. okproxy cannot enforce
  anything there.
- **The connection to the certificate authority.** See
  [the exception](#the-exception-the-certificate-authority) below.
- **The server and the client themselves.** The server decrypts public traffic
  and passes it into the tunnel. Whoever controls the server sees everything.
  The client talks plain HTTP to its target.
- **Unencrypted CA files.** By default, `./okproxy.sh ca init` writes unencrypted CA
  private keys to `ca.key`, relying on file permissions (`0700` directory, `0600`
  file) and disk encryption. Use `./okproxy.sh ca init --passphrase` to encrypt the CA
  keys into `ca.sealed` instead.
- **Stolen identity files.** `*.okproxy` holds both private keys, unencrypted,
  because the service has to start on its own. Having two algorithms does not
  help here. Only file permissions and revocation do.
- **Clients that still have an old file.** Clients have no registry, so
  revoking a server identity does not reach them. What protects a client is
  its own file: until it gets a new one, it accepts the server keys that were
  valid when the file was issued. A thief with the old server file can use it
  against such a client until that certificate expires, at most 365 days, or
  longer with a stolen CA key as well. See "If something is stolen".
- **Metadata.** An observer sees addresses, times and sizes. A server learns
  the client's certificate, with its domains, during the handshake.

## Public HTTPS: who can connect

The HTTPS of `--edge` accepts **only TLS 1.3 with `X25519MLKEM768` or
`SecP384r1MLKEM1024`**. There is no classical fallback and no option to allow
one. Everything else is refused during the handshake, before any HTTP: TLS 1.2
and older, and TLS 1.3 clients that offer only X25519, P-256, P-384 or other
groups. Such a client reports a handshake or protocol version error, not an HTTP
status. Port 80 still redirects it to HTTPS, where it fails.

| Works | Stops working |
|---|---|
| Chrome and Edge 131 or newer, Firefox 132 or newer (145 on Android) | Older versions of them |
| Safari and other apps that use the system's TLS on iOS, iPadOS and macOS 26 or newer | Safari on older systems, and every browser on iOS 18 or older, because they all use the system's TLS |
| curl and other tools with OpenSSL 3.5 or newer | Tools with an older OpenSSL (such as 3.0 in Ubuntu 22.04 and 24.04, or 1.1.1), or another TLS library without ML-KEM, which may include the `curl` that comes with macOS |
| With default settings: programs built with Go 1.24 or newer, Node.js 24.5 or 22.20 or newer, Java 27 or newer | Older versions of them, and Python, PHP or Ruby with an OpenSSL before 3.5 |
| | Webhooks, search engine crawlers, link previews, uptime monitors, payment callbacks, feed readers and CDNs whose sender does not offer ML-KEM. You cannot change those: ask the provider, or test |
| | Browsers behind a company proxy or virus scanner that opens HTTPS and has no ML-KEM, and browsers in which an administrator switched it off |

A version number is only a hint. To test a client, connect with it. To see
whether the curl on a machine can do it:

```bash
curl --curves X25519MLKEM768 -sS -o /dev/null -w '%{http_code}\n' https://app.example.com/
```

`failed setting curves list` (exit code 59) means that this curl has no ML-KEM.
It says nothing about the website. `okproxy probe https://app.example.com/`
always can: it prints the status code, and exits with 0 if the whole answer
arrived. The deployment scripts use it for their website checks.

If a client that you need stops working, either update it, or put another proxy
in front that accepts it (`--behind-proxy`).

The versions come from
[Microsoft](https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/browsers-and-post-quantum-cryptography/4579454)
(browsers), [Apple](https://support.apple.com/en-us/122756) and
[Cloudflare](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/)
(libraries), as of December 2026.

### The exception: the certificate authority

`internal/acme` connects *out* to the certificate authority. It requires TLS 1.3
and offers hybrid key exchange, but also accepts classical groups, because
requiring hybrid would end the issuance and renewal of certificates from Let's
Encrypt. Tested on 2026-12-31 from one place, with a plain GET of the directory
and nothing else:

| Let's Encrypt | TLS 1.3 | Only `X25519MLKEM768` offered | Only `SecP384r1MLKEM1024` offered | Chosen from the defaults of Go |
|---|---|---|---|---|
| Production | accepted | refused | refused | P-384 |
| Staging | accepted | accepted | refused | `X25519MLKEM768` |

Other groups and other certificate authorities were not tested. One that you set
with `--acme-directory` needs TLS 1.3 too.

What someone could learn from a recording are the domain names, which are
published in certificate transparency logs anyway, and the contact address.
Private keys are never sent. This can be changed once production accepts a
hybrid group.

## Algorithms of the tunnel

| Purpose | Choice |
|---|---|
| Protocol | TLS 1.3 only, no session resumption, ALPN `okproxy-dual/1` |
| Key exchange | `SecP384r1MLKEM1024` only |
| First authentication | ML-DSA-87 certificates from an ML-DSA-87 CA, mutual, inside TLS |
| Second authentication | ECDSA P-384 with SHA-384, from a separate P-384 CA, mutual |
| CA file | Unencrypted PEM (`ca.key`) by default; with `--passphrase`, PBKDF2-HMAC-SHA-512 (1,000,000 rounds) + AES-256-GCM (`ca.sealed`) |

Everything comes from the Go standard library. The only protocol of our own is
the second authentication: each side signs a value that is unique to the TLS
session, its role, and both ML-DSA certificates. The code is in
`internal/dualauth`. It has not had an independent audit.

A client file also holds the SHA-384 hashes of the server's two public keys,
or of two such pairs during a planned key change. The client compares the
ML-DSA key before it sends its own certificate, and both keys together before
it uses the connection. This comes on top of the certificate checks.

Go picks the TLS 1.3 cipher suite automatically and may choose AES-128-GCM
(not configurable in the standard library). That is sound, but it means this is
not strict CNSA 2.0, which asks for AES-256 (and whose TLS profile draft
specifies pure post-quantum key exchange).

**No certification claim.** okproxy is not FIPS 140-3 validated, CNSA 2.0
compliant, or certified under any government or standards program. The
standards and agency documents listed below inform the design choices; they are
not binding on a self-hosted deployment and do not imply endorsement or
certification.

## Primary-source references

- **NIST FIPS 203** (Final, August 2024), ML-KEM:
  <https://csrc.nist.gov/pubs/fips/203/final>
- **NIST FIPS 204** (Final, August 2024), ML-DSA:
  <https://csrc.nist.gov/pubs/fips/204/final>
- **NIST IR 8547** (Final, October 2026), transition timelines (classical
  public-key algorithms deprecated after 2030 and disallowed after 2035; allows
  hybrid transition while noting added complexity):
  <https://csrc.nist.gov/pubs/ir/8547/final>
- **RFC 9881** (IETF Standards Track, October 2025), ML-DSA in X.509:
  <https://www.rfc-editor.org/rfc/rfc9881>
- **RFC 10024** (IETF Standards Track, August 2026), hybrid key exchange in
  TLS 1.3 (`SecP384r1MLKEM1024`):
  <https://www.rfc-editor.org/rfc/rfc10024>
- **RFC 9266** (IETF, July 2022), `tls-exporter` channel binding:
  <https://www.rfc-editor.org/rfc/rfc9266>
- **`draft-ietf-tls-mldsa`** (*Internet-Draft*, approved and in the RFC Editor
  queue as Informational — not yet a final RFC), ML-DSA in TLS 1.3:
  <https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/>
- **BSI TR-02102-1** (January 2026, German federal technical guideline),
  recommends hybrid key agreement and hybrid signatures, including two
  independent signatures that must both verify with dedicated keys:
  <https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf?__blob=publicationFile>
- **NSA advisory PP-26-4956** (v1.0, December 2026, US NSS guidance), advises
  TLS 1.3, P-384/P-521 over 256-bit curves during transition, standing up PQ
  CAs, and allows RFC 10024 hybrid key exchange where needed:
  <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>
  (compare **`draft-becker-cnsa2-tls-profile`**, *Internet-Draft*, not final,
  which specifies pure PQ and AES-256-GCM for CNSA 2.0:
  <https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/>)

## Keys and files

| File | Where | Secret |
|---|---|---|
| `ca.key` | CA directory (`~/.okproxy-ca`) on an admin computer, plus one offline copy | **Yes** (unencrypted; relies on file permissions and disk encryption) |
| `ca.sealed` | CA directory (`~/.okproxy-ca`) when created with `--passphrase`, plus one offline copy | Yes, encrypted with the passphrase |
| `registry.json` | CA directory; an exported copy on the server | No, but whoever can change the server's copy decides who gets in |
| `server.okproxy` | Tunnel server | **Yes** |
| `NAME.okproxy` | The client's computer | **Yes** |

- Keep the CA off the public server. By default, `./okproxy.sh ca init` creates an
  unencrypted `ca.key`, which relies on file permissions (`0700` directory, `0600`
  file) and disk encryption. Pass `--passphrase` (or `--passphrase-fd N`) to
  encrypt the CA in `ca.sealed` with a passphrase of at least 16 characters.
  Keep an offline copy of the CA directory if you will need to add or renew
  identities later: without the CA file (and its passphrase, if encrypted),
  nothing new can be issued.
- **Deleting the CA after setup.** As a supported alternative to keeping an
  offline copy, you may delete `ca.key` (or `ca.sealed`) once the server and
  every client are issued and working, so no new clients can ever be added.
  `registry.json` holds no secrets, so keeping it still lets `ca list`,
  `ca revoke`, and `ca export` work. Consequence: identities cannot be renewed
  without the CA keys, so they stop working when they expire (365 days), and
  replacing them requires creating a new CA and issuing new files for the server
  and every client.
- **Fresh server deployment.** When standing up a new Go server while leaving
  an older system untouched, create a new, independent CA (`./okproxy.sh ca init` in
  a fresh `--dir`), issue the new server identity first, then issue client
  identities against that new server host. Each client file embeds the new CA
  roots and pins the new server's ML-DSA-87 and P-384 public key hashes, so a
  fresh client will not trust or talk to an old server or old CA. Do not reuse
  or cross-sign an old RSA CA, and do not copy legacy credentials or point
  fresh clients at an old server host.
- Identity files must have mode 0600 and belong to the user that runs okproxy.
  The program refuses them otherwise.
- Move an identity file over a trusted channel such as `scp`, then delete the
  original. It also tells the client which CA and which server keys to trust,
  so compare them with `./okproxy.sh ca inspect FILE`.
- The CA lasts 5 years, identities 365 days. Renewal is manual. `ca list`
  marks identities with less than 30 days left.

```
./okproxy.sh ca init
./okproxy.sh ca issue-server --host tunnel.example.com
./okproxy.sh ca issue-client --name mac --domain app.example.com --server tunnel.example.com:9443
./okproxy.sh ca export --install registry.json      # copy to the server, replace by rename
./okproxy.sh ca revoke mac                          # then export and install again
```

A change counts only after the exported registry is on the server. A running
server refuses a registry that is damaged or older than its own and keeps the
last good one. After a restart it cannot know that a file is old, so never
restore an old registry.

**Renewing the server.** Clients pin its keys, not its certificates, so keep the
keys. Copy the current `server.okproxy` from the server to the CA computer, then:

```
./okproxy.sh ca issue-server --host tunnel.example.com --renew --current server.okproxy
```

Install `server-renewed.okproxy` as the server's file, restart the server and
delete the other copies. Clients need nothing. In `ca list` the previous
certificate is marked as revoked. That does not affect the keys.

**Changing the server keys as planned.**

1. `./okproxy.sh ca issue-server --host tunnel.example.com --replace --keep-old --out next.okproxy`.
   It lists the clients that need a new file.
2. Issue and install a new file for each of them. These files accept the current
   and the next server keys. `ca list` shows which clients still need one.
3. Install `next.okproxy` on the server and restart it. Delete the old file.
4. `./okproxy.sh ca revoke OLD-SERIAL`. Files issued from now on accept only the new
   keys. `ca list` marks the clients that still accept the old ones. If nobody
   else had the old file, that can wait until they are renewed anyway.

Do not use `--keep-old` if the old keys may be stolen.

**Renewing a client.** Issue with `--replace`, which revokes the old identity in
the same registry. Bring the new file to the client first. Then install the
registry, which disconnects the old identity, and switch the client over. If
the client is reachable only through this tunnel, prepare that last step to run
on its own.

## If something is stolen

- **Client file:** `ca revoke`, export, install. Then issue a new one.
- **Server file:** `ca issue-server --host HOST --replace`. This revokes the old
  keys, makes new ones and lists the clients that need a new file. Install the
  new server file, then issue every listed client again. The tunnel is down for
  a client until it has its new file, and only then is it safe from the thief.
- **CA file (`ca.key`, or `ca.sealed` and its passphrase):** the thief cannot connect as a client, because the
  registry does not list the forged keys, and cannot impersonate the server,
  because clients do not pin them. Still create a new CA and issue everything
  again: one of the two protections is gone on each side. If the server file
  was stolen too, treat it as urgent.
