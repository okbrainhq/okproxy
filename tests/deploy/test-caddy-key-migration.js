// Public certificate key migration (Caddy, ECDSA P-384).
//
// The Caddyfile sets `key_type p384`, but Caddy keeps serving certificates it
// already holds until renewal. migrate_caddy_cert_keys re-issues every
// registered domain whose stored key is not P-384 and restores the previous
// certificate when re-issuance fails.
//
// Caddy is simulated: its storage is a sandbox directory, `systemctl` and
// `curl` (the okproxy ask endpoint) are mocks, and caddy_served_cert is
// replaced by a function that "issues" a P-384 certificate into storage on the
// first handshake for an uncached name. Nothing on the host is touched.

const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert');
const { join } = require('node:path');
const {
  mkdirSync, writeFileSync, readFileSync, existsSync, readdirSync
} = require('node:fs');
const {
  createSandbox, cleanupSandbox, writeMock, sourceScript, opensslRun
} = require('./helpers');

const SERVER_SCRIPT = 'scripts/deploy/setup-server-remote.sh';
const SERVER_SOURCE = readFileSync(join(__dirname, '..', '..', SERVER_SCRIPT), 'utf8');
const ISSUER = 'acme-v02.api.letsencrypt.org-directory';

function issueCert(dir, domain, curve) {
  mkdirSync(dir, { recursive: true });
  opensslRun([
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', `ec_paramgen_curve:${curve}`, '-nodes',
    '-keyout', join(dir, `${domain}.key`), '-out', join(dir, `${domain}.crt`),
    '-days', '2', '-subj', `/CN=${domain}`, '-addext', `subjectAltName=DNS:${domain}`
  ]);
  writeFileSync(join(dir, `${domain}.json`), JSON.stringify({ sans: [domain] }));
}

function fingerprintOf(file) {
  const out = opensslRun(['x509', '-in', file, '-noout', '-fingerprint', '-sha256']).trim();
  return out.slice(out.indexOf('=') + 1);
}

function curveOf(file) {
  const text = opensslRun(['x509', '-in', file, '-noout', '-text']);
  const m = text.match(/ASN1 OID: (\S+)/);
  return m ? m[1] : 'none';
}

// Simulated Caddy handshake: serve the stored certificate, or obtain a new one
// with the configured key type (P-384) unless issuance is set to fail.
const SERVED_CERT_MOCK = `
caddy_served_cert() {
    local dir="$CADDY_DATA_DIR/certificates/${ISSUER}/$1"
    printf '%s\\n' "$1" >> "$MOCK_LOG/probes"
    case " $MOCK_UNREACHABLE " in *" $1 "*) return 1 ;; esac
    case " $MOCK_WRONG_CERT " in
        *" $1 "*)
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \\
                -keyout /dev/null -out /dev/stdout -days 2 -subj "/CN=$1" \\
                -addext "subjectAltName=DNS:$1" 2>/dev/null
            return
            ;;
    esac
    if [ ! -f "$dir/$1.crt" ]; then
        case " $MOCK_ISSUE_FAIL " in *" $1 "*) return 1 ;; esac
        mkdir -p "$dir"
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \\
            -keyout "$dir/$1.key" -out "$dir/$1.crt" -days 2 -subj "/CN=$1" \\
            -addext "subjectAltName=DNS:$1" >/dev/null 2>&1 || return 1
    fi
    cat "$dir/$1.crt"
}
`;

describe('Caddyfile rendering', () => {
  it('requests P-384 keys in cert-bound mode', () => {
    const res = sourceScript(SERVER_SCRIPT, [], 'render_caddyfile true example.com', { OKPROXY_AS_ROOT: '' });
    assert.strictEqual(res.status, 0, res.stderr);
    assert.match(res.stdout, /^\{\n {4}key_type p384\n {4}on_demand_tls \{/);
    assert.match(res.stdout, /tls \{\n {8}on_demand/);
  });

  it('requests P-384 keys in classic mode', () => {
    const res = sourceScript(SERVER_SCRIPT, [], 'render_caddyfile false d0.example.com', { OKPROXY_AS_ROOT: '' });
    assert.strictEqual(res.status, 0, res.stderr);
    assert.match(res.stdout, /^\{\n {4}key_type p384\n\}\n\nd0\.example\.com \{/);
  });
});

describe('migrate_caddy_cert_keys', () => {
  let sandbox;
  let data;
  let index;
  let log;

  beforeEach(() => {
    sandbox = createSandbox('okproxy-caddy-keys-');
    data = join(sandbox.root, 'caddy');
    log = sandbox.log;
    index = join(sandbox.root, 'issued-domains.json');
    mkdirSync(join(data, 'certificates', ISSUER), { recursive: true });
    writeFileSync(join(log, 'probes'), '');
    writeFileSync(join(log, 'systemctl'), '');
    // ask endpoint: 200 for MOCK_ALLOWED names, 404 otherwise, 000 if down.
    writeMock(sandbox.bin, 'curl', `
url="\${@: -1}"
domain="\${url##*domain=}"
if [ -n "$MOCK_ASK_DOWN" ]; then printf '000'; exit 7; fi
case " $MOCK_ALLOWED " in *" $domain "*) printf '200' ;; *) printf '404' ;; esac
`);
    writeMock(sandbox.bin, 'systemctl', `
printf '%s\\n' "$*" >> "${join(log, 'systemctl')}"
[ "$1" = restart ] || exit 0
[ -z "$MOCK_RESTART_FAIL" ] || exit 1
if [ -n "$MOCK_RESTART_FAIL_ONCE" ] && [ ! -e "$MOCK_RESTART_FAIL_ONCE" ]; then
  touch "$MOCK_RESTART_FAIL_ONCE"; exit 1
fi
`);
  });

  afterEach(() => cleanupSandbox(sandbox));

  function certDir(domain) {
    return join(data, 'certificates', ISSUER, domain);
  }

  function writeIndex(domains) {
    const entries = Object.fromEntries(domains.map((d) => [d, { serials: ['1'], status: 'valid' }]));
    writeFileSync(index, JSON.stringify({ version: 1, domains: entries }));
  }

  function run({
    certBound = true, hostname = 'proxy.example.com', allowed = '', fail = '', env = {},
    body = 'migrate_caddy_cert_keys "$TEST_CERT_BOUND" "$TEST_HOSTNAME" "$TEST_INDEX" || rc=$?'
  } = {}) {
    return sourceScript(SERVER_SCRIPT, [], `${SERVED_CERT_MOCK}
rc=0
${body}
printf 'RESULT:%s\\n' "$rc"
`, {
      OKPROXY_AS_ROOT: '',
      OKPROXY_CADDY_DATA_DIR: data,
      OKPROXY_CADDY_PROBE_ATTEMPTS: '2',
      OKPROXY_CADDY_PROBE_DELAY: '0',
      OKPROXY_CADDYFILE: join(sandbox.root, 'Caddyfile'),
      PATH: `${sandbox.bin}:${process.env.PATH}`,
      MOCK_LOG: log,
      MOCK_ALLOWED: allowed,
      MOCK_ISSUE_FAIL: fail,
      TEST_CERT_BOUND: String(certBound),
      TEST_HOSTNAME: hostname,
      TEST_INDEX: index,
      ...env
    });
  }

  function restarts() {
    return readFileSync(join(log, 'systemctl'), 'utf8').split('\n').filter((l) => l === 'restart caddy').length;
  }

  function backups() {
    const dir = join(data, 'okproxy-key-backups');
    return existsSync(dir) ? readdirSync(dir) : [];
  }

  it('re-issues dynamic P-256 domains, issues uncached ones and skips denied ones', () => {
    issueCert(certDir('d0.example.com'), 'd0.example.com', 'P-256');
    issueCert(certDir('p0.example.com'), 'p0.example.com', 'P-256');
    issueCert(certDir('old.example.com'), 'old.example.com', 'P-256');
    writeIndex(['d0.example.com', 'p0.example.com', 'n0.example.com', 'old.example.com']);

    const res = run({ allowed: 'd0.example.com p0.example.com n0.example.com' });
    assert.match(res.stdout, /RESULT:0/, res.stdout + res.stderr);
    for (const d of ['d0.example.com', 'p0.example.com', 'n0.example.com']) {
      assert.strictEqual(curveOf(join(certDir(d), `${d}.crt`)), 'secp384r1', d);
      assert.match(res.stdout, new RegExp(`✓ ${d.replace(/\./g, '\\.')} serves a P-384`));
    }
    // Denied (revoked/expired) names are neither probed nor moved.
    assert.strictEqual(curveOf(join(certDir('old.example.com'), 'old.example.com.crt')), 'prime256v1');
    assert.doesNotMatch(readFileSync(join(log, 'probes'), 'utf8'), /old\.example\.com/);
    assert.strictEqual(restarts(), 1);

    // The old P-256 bundles are kept in a root-only backup.
    const [backup] = backups();
    const backupDir = join(data, 'okproxy-key-backups', backup, ISSUER);
    for (const d of ['d0.example.com', 'p0.example.com']) {
      for (const ext of ['crt', 'key', 'json']) {
        assert.ok(existsSync(join(backupDir, d, `${d}.${ext}`)), `${d}.${ext}`);
      }
      assert.strictEqual(curveOf(join(backupDir, d, `${d}.crt`)), 'prime256v1');
    }

    // Second run is a no-op: no restart, no new backup.
    const again = run({ allowed: 'd0.example.com p0.example.com n0.example.com' });
    assert.match(again.stdout, /RESULT:0/, again.stdout + again.stderr);
    assert.strictEqual(restarts(), 1);
    assert.strictEqual(backups().length, 1);
  });

  it('restores the previous certificate when re-issuance fails', () => {
    issueCert(certDir('d0.example.com'), 'd0.example.com', 'P-256');
    issueCert(certDir('p0.example.com'), 'p0.example.com', 'P-256');
    const before = readFileSync(join(certDir('p0.example.com'), 'p0.example.com.crt'), 'utf8');
    writeIndex(['d0.example.com', 'p0.example.com']);

    const res = run({ allowed: 'd0.example.com p0.example.com', fail: 'p0.example.com' });
    assert.match(res.stdout, /RESULT:1/, res.stdout + res.stderr);
    assert.match(res.stdout, /re-issuance failed for: p0\.example\.com/);
    assert.match(res.stdout, /p0\.example\.com serves its previous certificate again/);
    assert.strictEqual(curveOf(join(certDir('d0.example.com'), 'd0.example.com.crt')), 'secp384r1');
    assert.strictEqual(readFileSync(join(certDir('p0.example.com'), 'p0.example.com.crt'), 'utf8'), before);
    assert.strictEqual(restarts(), 2);
  });

  it('reports failed recovery when Caddy stays down, keeping the backup', () => {
    issueCert(certDir('d0.example.com'), 'd0.example.com', 'P-256');
    const before = readFileSync(join(certDir('d0.example.com'), 'd0.example.com.crt'), 'utf8');
    writeIndex(['d0.example.com']);

    const res = run({ allowed: 'd0.example.com', env: { MOCK_RESTART_FAIL: '1' } });
    assert.match(res.stdout, /RESULT:2/, res.stdout + res.stderr);
    assert.match(res.stdout, /recovery incomplete; backups kept in /);
    // The live bundle is put back even though Caddy did not come up.
    assert.strictEqual(readFileSync(join(certDir('d0.example.com'), 'd0.example.com.crt'), 'utf8'), before);
  });

  it('restores the old bundle when only the first restart fails', () => {
    issueCert(certDir('d0.example.com'), 'd0.example.com', 'P-256');
    const before = readFileSync(join(certDir('d0.example.com'), 'd0.example.com.crt'), 'utf8');
    writeIndex(['d0.example.com']);
    const flag = join(log, 'restart-failed-once');

    const res = run({ allowed: 'd0.example.com', env: { MOCK_RESTART_FAIL_ONCE: flag } });
    assert.match(res.stdout, /RESULT:1/, res.stdout + res.stderr);
    assert.strictEqual(readFileSync(join(certDir('d0.example.com'), 'd0.example.com.crt'), 'utf8'), before);
    assert.strictEqual(restarts(), 2);
  });

  for (const [label, env] of [
    ['unreachable', { MOCK_UNREACHABLE: 'd0.example.com' }],
    ['serving the wrong certificate', { MOCK_WRONG_CERT: 'd0.example.com' }]
  ]) {
    it(`fails the deployment step when Caddy restarts but the domain is ${label}`, () => {
      issueCert(certDir('d0.example.com'), 'd0.example.com', 'P-256');
      writeIndex(['d0.example.com']);
      writeMock(sandbox.bin, 'caddy', 'exit 0');

      const res = run({
        allowed: 'd0.example.com',
        env: { MOCK_RESTART_FAIL_ONCE: join(log, 'restart-failed-once'), ...env },
        body: 'configure_caddy true proxy.example.com "$TEST_INDEX" || rc=$?'
      });
      assert.match(res.stdout, /RESULT:1/, res.stdout + res.stderr);
      assert.match(res.stdout, /previous certificate not served/);
      assert.match(res.stdout, /Caddy could not be restored/);
      assert.strictEqual(restarts(), 2);
    });
  }

  it('reports failed recovery when the restored certificate is not served', () => {
    issueCert(certDir('d0.example.com'), 'd0.example.com', 'P-256');
    writeIndex(['d0.example.com']);

    const res = run({ allowed: 'd0.example.com', env: { MOCK_UNREACHABLE: 'd0.example.com' } });
    assert.match(res.stdout, /RESULT:2/, res.stdout + res.stderr);
    assert.match(res.stdout, /previous certificate not served/);
    assert.match(res.stdout, /Caddy recovery failed; backups kept in /);
  });

  it('fails the deployment step when Caddy stays down', () => {
    issueCert(certDir('d0.example.com'), 'd0.example.com', 'P-256');
    writeIndex(['d0.example.com']);
    writeMock(sandbox.bin, 'caddy', 'exit 0');

    const res = run({
      allowed: 'd0.example.com',
      env: { MOCK_RESTART_FAIL: '1' },
      body: 'configure_caddy true proxy.example.com "$TEST_INDEX" || rc=$?'
    });
    assert.match(res.stdout, /RESULT:1/, res.stdout + res.stderr);
    assert.match(res.stdout, /Caddy could not be restored/);
    assert.match(readFileSync(join(sandbox.root, 'Caddyfile'), 'utf8'), /key_type p384/);
  });

  it('only warns from the deployment step when the fallback is verified', () => {
    issueCert(certDir('d0.example.com'), 'd0.example.com', 'P-256');
    writeIndex(['d0.example.com']);
    writeMock(sandbox.bin, 'caddy', 'exit 0');

    const res = run({
      allowed: 'd0.example.com',
      fail: 'd0.example.com',
      body: 'configure_caddy true proxy.example.com "$TEST_INDEX" || rc=$?'
    });
    assert.match(res.stdout, /RESULT:0/, res.stdout + res.stderr);
    assert.match(res.stdout, /serves its previous certificate again/);
    assert.match(res.stdout, /Warning: not every domain serves a P-384/);
  });

  it('keeps the active Caddyfile when validation fails', () => {
    writeFileSync(join(sandbox.root, 'Caddyfile'), 'old\n');
    writeMock(sandbox.bin, 'caddy', 'exit 1');

    const res = run({ body: 'configure_caddy true proxy.example.com "$TEST_INDEX" || rc=$?' });
    assert.match(res.stdout, /RESULT:1/, res.stdout + res.stderr);
    assert.strictEqual(readFileSync(join(sandbox.root, 'Caddyfile'), 'utf8'), 'old\n');
    assert.deepStrictEqual(readdirSync(sandbox.root).filter((f) => f.startsWith('Caddyfile.')), []);
  });

  it('rollback after an interrupted move leaves the live bundle alone', () => {
    issueCert(certDir('d0.example.com'), 'd0.example.com', 'P-256');
    const before = readFileSync(join(certDir('d0.example.com'), 'd0.example.com.crt'), 'utf8');
    const backup = join(data, 'okproxy-key-backups', 'interrupted');
    mkdirSync(backup, { recursive: true });

    // The move was recorded, then the deploy was interrupted before mv ran.
    const fp = fingerprintOf(join(certDir('d0.example.com'), 'd0.example.com.crt'));
    const res = run({
      body: `CADDY_KEY_BACKUP_DIR="${backup}"; CADDY_KEY_MOVED=" ${ISSUER}/d0.example.com"
CADDY_KEY_PREV_FP="d0.example.com ${fp}"
caddy_abort_key_migration || rc=$?
caddy_abort_key_migration || rc=$?`
    });
    assert.match(res.stdout, /RESULT:0/, res.stdout + res.stderr);
    assert.strictEqual(readFileSync(join(certDir('d0.example.com'), 'd0.example.com.crt'), 'utf8'), before);
    assert.match(res.stdout, /d0\.example\.com serves its previous certificate again/);
    assert.strictEqual(restarts(), 1); // the second call is a no-op
  });

  it('rollback after a partial restore finishes only the remaining bundles', () => {
    const backup = join(data, 'okproxy-key-backups', 'partial');
    // d0: still in the backup, a new P-384 bundle is live.
    issueCert(join(backup, ISSUER, 'd0.example.com'), 'd0.example.com', 'P-256');
    issueCert(certDir('d0.example.com'), 'd0.example.com', 'P-384');
    // p0: already restored before the interruption.
    issueCert(certDir('p0.example.com'), 'p0.example.com', 'P-256');
    const p0 = readFileSync(join(certDir('p0.example.com'), 'p0.example.com.crt'), 'utf8');
    const d0Fp = fingerprintOf(join(backup, ISSUER, 'd0.example.com', 'd0.example.com.crt'));
    const p0Fp = fingerprintOf(join(certDir('p0.example.com'), 'p0.example.com.crt'));

    const res = run({
      body: `CADDY_KEY_BACKUP_DIR="${backup}"; CADDY_KEY_MOVED=" ${ISSUER}/d0.example.com ${ISSUER}/p0.example.com"
CADDY_KEY_PREV_FP="d0.example.com ${d0Fp}
p0.example.com ${p0Fp}"
caddy_abort_key_migration || rc=$?
caddy_abort_key_migration || rc=$?`
    });
    assert.match(res.stdout, /RESULT:0/, res.stdout + res.stderr);
    assert.strictEqual(curveOf(join(certDir('d0.example.com'), 'd0.example.com.crt')), 'prime256v1');
    assert.strictEqual(readFileSync(join(certDir('p0.example.com'), 'p0.example.com.crt'), 'utf8'), p0);
    // The displaced P-384 bundle is kept, not deleted.
    assert.strictEqual(curveOf(join(backup, 'failed', ISSUER, 'd0.example.com.0', 'd0.example.com.crt')), 'secp384r1');
    assert.match(res.stdout, /p0\.example\.com serves its previous certificate again/);
    assert.strictEqual(restarts(), 1);
  });

  it('rollback without a recorded fingerprint is reported as failed recovery', () => {
    issueCert(certDir('d0.example.com'), 'd0.example.com', 'P-256');
    const backup = join(data, 'okproxy-key-backups', 'nofp');
    mkdirSync(backup, { recursive: true });

    const res = run({
      body: `CADDY_KEY_BACKUP_DIR="${backup}"; CADDY_KEY_MOVED=" ${ISSUER}/d0.example.com"
caddy_abort_key_migration || rc=$?
[ -n "$CADDY_KEY_BACKUP_DIR" ] && echo STATE_KEPT`
    });
    assert.match(res.stdout, /RESULT:1/, res.stdout + res.stderr);
    assert.match(res.stdout, /no recorded previous certificate/);
    assert.match(res.stdout, /STATE_KEPT/);
  });

  it('changes nothing when the ask endpoint is unavailable', () => {
    issueCert(certDir('d0.example.com'), 'd0.example.com', 'P-256');
    writeIndex(['d0.example.com']);

    const res = run({ allowed: 'd0.example.com', env: { MOCK_ASK_DOWN: '1' } });
    assert.match(res.stdout, /RESULT:1/, res.stdout + res.stderr);
    assert.match(res.stdout, /on-demand TLS check unavailable/);
    assert.strictEqual(curveOf(join(certDir('d0.example.com'), 'd0.example.com.crt')), 'prime256v1');
    assert.strictEqual(restarts(), 0);
    assert.deepStrictEqual(backups(), []);
  });

  it('changes nothing when the index is corrupt', () => {
    issueCert(certDir('d0.example.com'), 'd0.example.com', 'P-256');
    writeFileSync(index, '{ not json');

    const res = run({ allowed: 'd0.example.com' });
    assert.match(res.stdout, /RESULT:1/, res.stdout + res.stderr);
    assert.match(res.stdout, /unreadable/);
    assert.strictEqual(curveOf(join(certDir('d0.example.com'), 'd0.example.com.crt')), 'prime256v1');
  });

  it('migrates only the configured hostname in classic mode', () => {
    issueCert(certDir('proxy.example.com'), 'proxy.example.com', 'P-256');
    issueCert(certDir('other.example.com'), 'other.example.com', 'P-256');

    const res = run({ certBound: false, hostname: 'proxy.example.com' });
    assert.match(res.stdout, /RESULT:0/, res.stdout + res.stderr);
    assert.strictEqual(curveOf(join(certDir('proxy.example.com'), 'proxy.example.com.crt')), 'secp384r1');
    assert.strictEqual(curveOf(join(certDir('other.example.com'), 'other.example.com.crt')), 'prime256v1');
  });
});

describe('deployment wiring', () => {
  it('aborts (and rolls back) the deploy when configure_caddy fails', () => {
    assert.match(
      SERVER_SOURCE,
      /\n {4}if ! configure_caddy "\$CERT_BOUND_DOMAINS" "\$HOSTNAME" "\$ISSUED_DOMAIN_INDEX"; then\n {8}exit 1\n {4}fi\n/
    );
    // No second, unguarded Caddyfile writer remains in the main flow.
    assert.doesNotMatch(SERVER_SOURCE, /tee \/etc\/caddy\/Caddyfile/);
  });

  it('restores moved certificates during a server rollback', () => {
    const body = SERVER_SOURCE.slice(SERVER_SOURCE.indexOf('rollback_server_release() {'));
    assert.match(body.slice(0, body.indexOf('\n}\n')), /\n {4}caddy_abort_key_migration\n/);
  });
});
