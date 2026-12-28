// Loads the real Node peers of this repository with TLS replaced by plain
// sockets, so that the Go tests compare against the code that is deployed and
// not against a copy of it.
const net = require('node:net');
const tls = require('node:tls');
const crypto = require('node:crypto');
const path = require('node:path');

const repo = path.resolve(__dirname, '../../..');

// The sources take these functions out of the modules when they are loaded, so
// everything must be replaced before that.
function load({ connect, createServer, nonce }) {
  tls.connect = connect;
  tls.createServer = createServer;
  if (nonce) crypto.randomBytes = n => Buffer.alloc(n, nonce);
  return {
    ...require(path.join(repo, 'packages/frame-protocol')),
    ...require(path.join(repo, 'packages/frame-protocol/transport-session')),
    ...require(path.join(repo, 'apps/client/lib/virtual-socket')),
    ...require(path.join(repo, 'apps/client/lib/real-socket')),
    ...require(path.join(repo, 'apps/server/lib/connection-pool')),
    ...require(path.join(repo, 'apps/server/lib/tls-server')),
  };
}

function plainConnect({ host, port }) {
  const socket = net.connect({ host, port, noDelay: true });
  socket.on('connect', () => socket.emit('secureConnect'));
  return socket;
}

function plainServer(options, handler) {
  return net.createServer({ noDelay: true }, socket => handler(authenticated(socket)));
}

function authenticated(socket) {
  socket.authorized = true;
  socket.getPeerCertificate = () => ({ serialNumber: '1' });
  return socket;
}

// The peers read key files at start. TLS is off, so any file will do.
const files = { clientKey: __filename, clientCert: __filename, caCert: __filename,
  serverKey: __filename, serverCert: __filename, caDir: path.join(__dirname, 'no-such-ca') };

module.exports = { load, plainConnect, plainServer, authenticated, files };
