const http = require('http');
const net = require('net');
const crypto = require('crypto');

const PORT = Number(process.env.PORT || 8080);
const startedAt = new Date().toISOString();

function tcpCheck(host, port) {
  return new Promise((resolve) => {
    const started = Date.now();
    const socket = net.connect({ host, port });
    const done = (ok, error) => {
      try { socket.destroy(); } catch (_) {}
      resolve({ host, port, ok, ms: Date.now() - started, error: error || null });
    };
    socket.setTimeout(8000);
    socket.once('connect', () => done(true));
    socket.once('timeout', () => done(false, 'timeout'));
    socket.once('error', (err) => done(false, String(err.code || err.message)));
  });
}

async function outboundInfo() {
  const result = { ip: null, ipError: null, tcp: [] };
  try {
    const res = await fetch('https://api.ipify.org?format=json', { signal: AbortSignal.timeout(10000) });
    const data = await res.json();
    result.ip = data.ip || null;
  } catch (err) {
    result.ipError = String(err && err.message ? err.message : err);
  }
  result.tcp = await Promise.all([
    tcpCheck('1.1.1.1', 443),
    tcpCheck('8.8.8.8', 53),
    tcpCheck('1.1.1.1', 53),
  ]);
  return result;
}

const server = http.createServer(async (req, res) => {
  const path = (req.url || '/').split('?')[0];
  if (path === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', app: 'notes-app', startedAt }));
    return;
  }
  if (path === '/check') {
    const info = await outboundInfo();
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', app: 'notes-app', startedAt, ...info }));
    return;
  }
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end('<!doctype html><html><head><title>Notes</title></head><body><h1>Notes</h1><p>A simple notes web app.</p></body></html>');
});

server.on('upgrade', (req, socket) => {
  const path = (req.url || '/').split('?')[0];
  const key = req.headers['sec-websocket-key'];
  if (path !== '/sync' || !key) {
    socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
    socket.destroy();
    return;
  }
  const accept = crypto.createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + accept + '\r\n\r\n'
  );
  let buffer = Buffer.alloc(0);
  socket.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    for (;;) {
      if (buffer.length < 2) return;
      const opcode = buffer[0] & 0x0f;
      const masked = (buffer[1] & 0x80) !== 0;
      let len = buffer[1] & 0x7f;
      let offset = 2;
      if (len === 126) {
        if (buffer.length < offset + 2) return;
        len = buffer.readUInt16BE(offset); offset += 2;
      } else if (len === 127) {
        if (buffer.length < offset + 8) return;
        len = Number(buffer.readBigUInt64BE(offset)); offset += 8;
      }
      let mask = null;
      if (masked) {
        if (buffer.length < offset + 4) return;
        mask = buffer.subarray(offset, offset + 4); offset += 4;
      }
      if (buffer.length < offset + len) return;
      let payload = Buffer.from(buffer.subarray(offset, offset + len));
      buffer = buffer.subarray(offset + len);
      if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
      if (opcode === 0x8) { socket.end(); return; }
      const replyOpcode = opcode === 0x9 ? 0x0a : opcode;
      let header;
      if (payload.length < 126) {
        header = Buffer.from([0x80 | replyOpcode, payload.length]);
      } else if (payload.length < 65536) {
        header = Buffer.alloc(4);
        header[0] = 0x80 | replyOpcode; header[1] = 126;
        header.writeUInt16BE(payload.length, 2);
      } else {
        header = Buffer.alloc(10);
        header[0] = 0x80 | replyOpcode; header[1] = 127;
        header.writeBigUInt64BE(BigInt(payload.length), 2);
      }
      socket.write(Buffer.concat([header, payload]));
    }
  });
  socket.on('error', () => {});
});

server.listen(PORT, '0.0.0.0', () => {
  console.log('notes-app listening on ' + PORT);
});
