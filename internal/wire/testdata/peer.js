// Runs a real Node peer against the Go implementation over plain loopback TCP.
//   node peer.js client PORT   the Node client; echoes every request
//   node peer.js server        the Node server; prints its port, runs requests
//                              against a Go client that echoes, prints results
const { createHash, randomBytes } = require('node:crypto');
const { load, plainConnect, plainServer, files } = require('./node');
const print = value => process.stdout.write(JSON.stringify(value) + '\n');
console.log = () => {};
process.stdin.on('end', () => process.exit(0)).resume(); // never outlive the test

const node = load({ connect: plainConnect, createServer: plainServer });
const { encodeFrame, FrameType: T } = node;

function runClient(port) {
  const vs = new node.VirtualSocket({ ...files, serverHost: '127.0.0.1', serverPort: port,
    parallelSockets: 2, pingInterval: 20, pongTimeout: 2000 });
  vs.on('sessionReset', ({ reason }) => print({ reset: reason }));
  vs.on('frame', ({ streamId: id, type, payload }) => {
    const send = (t, body) => {
      if (vs.write(encodeFrame(id, t, body)) || t !== T.DATA) return;
      vs.pauseStream(id);
      vs.onceDrainForStream(id, () => vs.resumeStream(id));
    };
    if (type === T.HEADERS || type === T.UPGRADE) {
      const request = JSON.parse(payload.toString());
      if (request.tunnelMode === 'single-flow') vs.setStreamMode(id, { singleFlow: true });
      send(type, JSON.stringify({ status: type === T.UPGRADE ? 101 : 200 }));
      if (request.path === '/abort') { send(T.DATA, 'part'); send(T.ERROR, 'Target response closed'); }
    } else if (type === T.DATA || type === T.FIN) send(type, payload);
    else print({ cancelled: id, message: payload.toString() });
  });
  vs.start();
}

function runServer() {
  const pool = new node.ConnectionPool();
  const server = node.createTLSServer(pool, { ...files, keepaliveInterval: 20, keepaliveTimeout: 2000 });
  const hash = chunks => createHash('sha256').update(Buffer.concat(chunks)).digest('hex');

  function request(path, singleFlow, body) {
    return new Promise(resolve => {
      const id = server.allocateStreamId(), received = [];
      const done = result => { pool.unregisterStream(id); server.releaseStreamId(id); resolve(result); };
      pool.registerStream(id, {
        frameHandler: f => {
          if (f.type === T.DATA) received.push(f.payload);
          if (f.type === T.FIN) done({ path, same: hash(received) === hash([body]) });
        },
        errorHandler: err => done({ path, error: err.message, received: Buffer.concat(received).length }),
      }, { singleFlow });
      pool.send(encodeFrame(id, T.HEADERS, JSON.stringify({ path, tunnelMode: singleFlow ? 'single-flow' : 'multipath' })));
      let at = 0;
      (function more() {
        while (at < body.length) {
          const writable = pool.send(encodeFrame(id, T.DATA, body.subarray(at, at += 65536)));
          if (!writable) return pool.onceDrainForStream(id, more);
        }
        pool.send(encodeFrame(id, T.FIN, ''));
      })();
    });
  }

  server.listen(0, '127.0.0.1', async () => {
    print({ port: server.address().port });
    while (pool.count < 2) await new Promise(r => setTimeout(r, 5));
    const body = randomBytes(3 * 1024 * 1024);
    const results = await Promise.all([
      request('/multipath', false, body), request('/single', true, body), request('/empty', false, Buffer.alloc(0)),
      request('/abort', false, Buffer.from('x')), ...Array.from({ length: 20 }, (_, i) => request('/small' + i, i % 2 === 0, body.subarray(0, i * 1000))),
    ]);
    print({ results, lanes: pool.count, bytes: pool.transport.bytes, streams: pool.transport.streams.size });
  });
}

if (process.argv[2] === 'client') runClient(Number(process.argv[3]));
else runServer();
