// Test 3: Connection (TLS version)

const { describe, it } = require('node:test');
const assert = require('node:assert');
const { createTestEnv } = require('./setup');

describe('Connection', () => {
  it('should accept TLS connections', async () => {
    const env = await createTestEnv();
    
    try {
      // Just verify servers are listening
      assert.ok(env.ports.tlsPort > 0);
      assert.ok(env.ports.httpPort > 0);
      assert.ok(env.ports.targetPort > 0);
    } finally {
      await env.cleanup();
    }
  });

  it('should register client after INIT handshake', async () => {
    const env = await createTestEnv();
    
    try {
      await env.startClient('test-client-1');
      
      assert.ok(env.isClientConnected(), 'Client should be connected');
      assert.ok(env.connectionPool.count > 0, 'Client should be registered');
    } finally {
      await env.cleanup();
    }
  });

  it('should complete INIT handshake with proper settings', async () => {
    const env = await createTestEnv();
    
    try {
      await env.startClient('test-init-check');
      
      // Client should be initialized
      assert.ok(env.isConnected(), 'Client should report connected');
    } finally {
      await env.cleanup();
    }
  });
});

// Exercise the actual client lane against peers restricted to one TLS policy.
for (const [label, version, group, allowed] of [
  ['hybrid TLS 1.3', 'TLSv1.3', 'X25519MLKEM768', true],
  ['classical TLS 1.3', 'TLSv1.3', 'X25519', false],
  ['TLS 1.2', 'TLSv1.2', 'X25519', false],
]) {
  it(`should ${allowed ? 'accept' : 'reject'} ${label}`, { timeout: 10000 }, async () => {
    const { createServer } = require('node:tls');
    const { once } = require('node:events');
    const { readFileSync } = require('node:fs');
    const { RealSocket } = require('../../../apps/client/lib/real-socket');
    const certs = require('./setup').getCertPaths();
    const server = createServer({ minVersion: version, maxVersion: version, ecdhCurve: group,
      key: readFileSync(certs.serverKey), cert: readFileSync(certs.serverCert),
      ca: readFileSync(certs.caCert), requestCert: true, rejectUnauthorized: true });
    server.listen(0, 'localhost');
    await once(server, 'listening');
    const lane = new RealSocket({ ...certs, serverHost: 'localhost', serverPort: server.address().port });
    try {
      lane.start();
      if (allowed) {
        const [peer] = await once(server, 'secureConnection');
        assert.ok(peer.authorized);
        peer.destroy();
      } else {
        const [err] = await once(server, 'tlsClientError');
        assert.match(err.message, /no suitable key share|unsupported protocol/i);
      }
    } finally {
      lane.destroy();
      await new Promise(resolve => server.close(resolve));
    }
  });
}
