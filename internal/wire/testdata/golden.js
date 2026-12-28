// Prints golden.json: bytes produced by the Node peers of this repository.
// Regenerate with: node internal/wire/testdata/golden.js > internal/wire/testdata/golden.json
const { EventEmitter } = require('node:events');
const { createHash } = require('node:crypto');
const { load, authenticated, files } = require('./node');

function fakeSocket() {
  const socket = new EventEmitter();
  return Object.assign(socket, { destroyed: false, writableLength: 0, writableNeedDrain: false, out: [],
    write(b) { this.out.push(Buffer.from(b)); return true; },
    destroy() { this.destroyed = true; }, setKeepAlive() {} });
}
const take = socket => Buffer.concat(socket.out.splice(0)).toString('hex');

let clientSocket, serverHandler;
console.log = () => {}; // the peers log connections
const node = load({ nonce: 0xab,
  connect: () => (clientSocket = fakeSocket()),
  createServer: (options, handler) => { serverHandler = handler; return new EventEmitter(); } });
const { encodeFrame, FrameType: T } = node;

const frames = [];
function frame(name, stream, type, seq, payload) {
  frames.push({ name, stream, type, seq, payload: payload.toString('hex'), wire: encodeFrame(stream, type, payload, seq).toString('hex') });
}
const text = s => Buffer.from(s);
for (const [name, type] of Object.entries(T)) frame(name, type >= T.INIT && type <= T.PONG ? 0 : 1, type, 0, Buffer.alloc(0));
frame('unicode headers', 1, T.HEADERS, 1, text('{"path":"/ü?a=b%20c"}'));
frame('binary data', 0x01020304, T.DATA, 0x05060708, Buffer.from(Array.from({ length: 300 }, (_, i) => i % 256)));
frame('last sequence and stream', 0x7fffffff, T.DATA, 0xffffff0f, text('x'));
frame('all bits', 0xffffffff, 0xff, 0xffffffff, text('\0'));

const large = Buffer.from(Array.from({ length: node.MAX_FRAME_SIZE }, (_, i) => i % 251));
const largeSha256 = createHash('sha256').update(encodeFrame(1, T.DATA, large, 2)).digest('hex');

// Handshake: each side gets the bytes the other one really wrote.
const lane = new node.RealSocket({ ...files, interfaceName: 'default#1', domains: ['a.example.com', 'b.example.com'] });
lane.start();
clientSocket.emit('secureConnect');
const clientInit = take(clientSocket);
const pool = new node.ConnectionPool();
node.createTLSServer(pool, files);
const accepted = authenticated(fakeSocket());
serverHandler(accepted);
accepted.emit('data', Buffer.from(clientInit, 'hex'));
const serverInit = take(accepted);
clientSocket.emit('data', Buffer.from(serverInit, 'hex'));
if (!lane.isConnected()) throw new Error('Node client refused the Node server');

// Control frames.
clientSocket.emit('data', encodeFrame(0, T.PING, Buffer.alloc(0)));
const pong = take(clientSocket);

// Streams with the sequence numbers the peers assign.
for (const [id, type, body] of [[1, T.HEADERS, '{"method":"GET"}'], [1, T.DATA, 'one'], [1, T.DATA, 'two'], [1, T.FIN, ''],
  [2, T.UPGRADE, '{"protocol":"websocket"}'], [2, T.DATA, 'ws'], [2, T.ERROR, 'Public client closed connection']]) pool.send(encodeFrame(id, type, body));
const serverStream = take(accepted);

const vs = new node.VirtualSocket({ ...files });
const out = fakeSocket();
vs.serverSession = 'cd'.repeat(32); vs._sessionActive = true;
const real = { socket: out, clientSession: vs.clientSession, serverSession: vs.serverSession, isConnected: () => true, write: b => out.write(b), destroy() {} };
vs.realSockets.set('default', real);
for (const f of [{ streamId: 1, type: T.HEADERS, seqNo: 1 }, { streamId: 1, type: T.FIN, seqNo: 2 }, { streamId: 2, type: T.UPGRADE, seqNo: 1 }]) {
  vs._onFrame({ ...f, payload: Buffer.alloc(0) }, real);
}
for (const [id, type, body] of [[1, T.HEADERS, '{"status":200}'], [1, T.DATA, 'answer'], [1, T.FIN, ''],
  [2, T.UPGRADE, '{"status":101}'], [2, T.ERROR, 'Target error: ECONNRESET']]) vs.write(encodeFrame(id, type, body));
const clientStream = take(out);

process.stdout.write(JSON.stringify({ frames, largeSha256, clientInit, serverInit, pong, serverStream, clientStream }, null, 1) + '\n');
process.exit(0);
