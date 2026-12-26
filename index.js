/**
 * DEEP relay.
 *
 * A closed two-person relay. It exists to move ciphertext between exactly two
 * devices and to tell each of them whether the other is connected.
 *
 * What this server can see:
 *   - the two device ids and their public keys (public by design)
 *   - that the two of you are in the same room
 *   - when each device connects and disconnects (this is what powers presence
 *     and last-seen; it cannot be done without the server knowing)
 *   - the size and timing of each encrypted packet, and your IP address
 *
 * What it cannot see:
 *   - message text, photos, voice notes, stickers, GIFs
 *   - typing, read receipts and call setup: those travel as encrypted
 *     envelopes like any other message
 *   - either device's private key. No key material ever reaches this process.
 *
 * There is no sign-up. A room is created once and sealed at two devices.
 */
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { WebSocketServer } from 'ws';

const PORT = Number(process.env.PORT || 8787);
const DATA_DIR = process.env.DATA_DIR || path.join(process.cwd(), 'data');
const MAX_QUEUE = 300;
const MAX_BODY = 6 * 1024 * 1024;

fs.mkdirSync(DATA_DIR, { recursive: true });
const STORE = path.join(DATA_DIR, 'relay.json');

let db = { rooms: {}, devices: {} };
try {
  if (fs.existsSync(STORE)) db = JSON.parse(fs.readFileSync(STORE, 'utf8'));
} catch {
  console.error('deep: store unreadable, starting empty');
}
if (!db.rooms) db.rooms = {};
if (!db.devices) db.devices = {};

let dirty = false;
setInterval(() => {
  if (!dirty) return;
  dirty = false;
  try {
    fs.writeFileSync(STORE + '.tmp', JSON.stringify(db));
    fs.renameSync(STORE + '.tmp', STORE);
  } catch (e) {
    console.error('deep: save failed', e.message);
  }
}, 1500).unref();

const sha = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const rid = (n = 16) => crypto.randomBytes(n).toString('hex');
// Unambiguous alphabet: no 0/O, 1/I/L.
const CODE_ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';
function joinCode() {
  const b = crypto.randomBytes(8);
  let s = '';
  for (let i = 0; i < 8; i++) s += CODE_ALPHABET[b[i] % CODE_ALPHABET.length];
  return `${s.slice(0, 4)}-${s.slice(4)}`;
}

function json(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(body),
    'access-control-allow-origin': '*',
    'access-control-allow-headers': 'content-type,authorization',
    'access-control-allow-methods': 'GET,POST,OPTIONS',
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) return reject(new Error('too_large'));
      chunks.push(c);
    });
    req.on('end', () => {
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {});
      } catch {
        reject(new Error('bad_json'));
      }
    });
    req.on('error', reject);
  });
}

function deviceForToken(token) {
  if (!token) return null;
  const hash = sha(token);
  for (const [id, d] of Object.entries(db.devices)) {
    if (d.tokenHash && d.tokenHash === hash) return id;
  }
  return null;
}

function authDevice(req) {
  const h = req.headers.authorization || '';
  return deviceForToken(h.startsWith('Bearer ') ? h.slice(7) : '');
}

const sockets = new Map();

function send(deviceId, payload) {
  const ws = sockets.get(deviceId);
  if (ws && ws.readyState === 1) {
    ws.send(JSON.stringify(payload));
    return true;
  }
  return false;
}

function roomOf(deviceId) {
  const d = db.devices[deviceId];
  return d ? db.rooms[d.roomId] : null;
}

function peerOf(deviceId) {
  const room = roomOf(deviceId);
  if (!room) return null;
  return room.devices.find((x) => x !== deviceId) || null;
}

function touch(deviceId) {
  const d = db.devices[deviceId];
  if (d) {
    d.lastSeen = Date.now();
    dirty = true;
  }
}

function presenceTo(deviceId) {
  const peer = peerOf(deviceId);
  if (!peer) return;
  const pd = db.devices[peer];
  send(deviceId, {
    t: 'presence',
    online: Boolean(sockets.get(peer)),
    lastSeen: pd ? pd.lastSeen || null : null,
  });
}

function queue(deviceId, env) {
  const list = (db.pending && db.pending[deviceId]) || [];
  if (list.some((e) => e.id === env.id)) return;
  list.push(env);
  if (list.length > MAX_QUEUE) list.splice(0, list.length - MAX_QUEUE);
  db.pending = db.pending || {};
  db.pending[deviceId] = list;
  dirty = true;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  if (req.method === 'OPTIONS') return json(res, 204, {});

  if (url.pathname === '/health') {
    return json(res, 200, {
      ok: true,
      protocol: 'deep/v1',
      rooms: Object.keys(db.rooms).length,
      uptime: Math.round(process.uptime()),
    });
  }

  // Create a room. This is the only way in, and only once per room.
  if (url.pathname === '/v1/room' && req.method === 'POST') {
    let body;
    try {
      body = await readBody(req);
    } catch {
      return json(res, 400, { error: 'bad_request' });
    }
    const card = body.card;
    if (!card || !card.deviceId || !card.publicKey || card.protocol !== 'deep/v1') {
      return json(res, 400, { error: 'invalid_card' });
    }
    const roomId = rid(8);
    const code = joinCode();
    const token = rid(32);
    db.rooms[roomId] = {
      id: roomId,
      joinCodeHash: sha(code.toUpperCase()),
      devices: [card.deviceId],
      sealed: false,
      createdAt: Date.now(),
    };
    db.devices[card.deviceId] = {
      deviceId: card.deviceId,
      card,
      roomId,
      tokenHash: sha(token),
      lastSeen: Date.now(),
    };
    dirty = true;
    return json(res, 200, { roomId, joinCode: code, deviceId: card.deviceId, token });
  }

  // Join an existing room with the code the first person shared privately.
  if (url.pathname === '/v1/join' && req.method === 'POST') {
    let body;
    try {
      body = await readBody(req);
    } catch {
      return json(res, 400, { error: 'bad_request' });
    }
    const card = body.card;
    const code = String(body.joinCode || '').trim().toUpperCase();
    if (!card || !card.deviceId || !card.publicKey || card.protocol !== 'deep/v1') {
      return json(res, 400, { error: 'invalid_card' });
    }
    const room = Object.values(db.rooms).find((r) => r.joinCodeHash === sha(code));
    if (!room) return json(res, 404, { error: 'no_such_room' });
    if (room.sealed || room.devices.length >= 2) {
      return json(res, 403, { error: 'room_full' });
    }
    const token = rid(32);
    room.devices.push(card.deviceId);
    room.sealed = true;
    db.devices[card.deviceId] = {
      deviceId: card.deviceId,
      card,
      roomId: room.id,
      tokenHash: sha(token),
      lastSeen: Date.now(),
    };
    dirty = true;

    // Tell the first device its partner arrived.
    const first = room.devices[0];
    send(first, { t: 'peer-joined' });
    presenceTo(first);
    presenceTo(card.deviceId);

    return json(res, 200, {
      roomId: room.id,
      deviceId: card.deviceId,
      token,
      peer: db.devices[first] ? db.devices[first].card : null,
    });
  }

  // Who am I paired with, and are they around?
  if (url.pathname === '/v1/me' && req.method === 'GET') {
    const me = authDevice(req);
    if (!me) return json(res, 401, { error: 'unauthorized' });
    const peer = peerOf(me);
    if (!peer) return json(res, 200, { paired: false });
    const pd = db.devices[peer];
    return json(res, 200, {
      paired: true,
      peer: pd ? pd.card : null,
      online: Boolean(sockets.get(peer)),
      lastSeen: pd ? pd.lastSeen || null : null,
    });
  }

  return json(res, 404, { error: 'not_found' });
});

const wss = new WebSocketServer({ server, path: '/v1/stream', maxPayload: MAX_BODY });

wss.on('connection', (ws, req) => {
  const url = new URL(req.url, 'http://x');
  const deviceId = deviceForToken(url.searchParams.get('token') || '');
  if (!deviceId) {
    ws.send(JSON.stringify({ t: 'error', error: 'unauthorized' }));
    ws.close();
    return;
  }

  sockets.set(deviceId, ws);
  touch(deviceId);

  const peer = peerOf(deviceId);
  const pd = peer ? db.devices[peer] : null;
  ws.send(
    JSON.stringify({
      t: 'ready',
      deviceId,
      paired: Boolean(peer),
      online: peer ? Boolean(sockets.get(peer)) : false,
      lastSeen: pd ? pd.lastSeen || null : null,
    }),
  );

  // Flush anything that arrived while this phone was away.
  const pending = (db.pending && db.pending[deviceId]) || [];
  for (const env of pending) ws.send(JSON.stringify({ t: 'msg', env }));
  if (pending.length) {
    db.pending[deviceId] = [];
    dirty = true;
  }

  presenceTo(deviceId);

  ws.on('message', (raw) => {
    let m;
    try {
      m = JSON.parse(raw.toString());
    } catch {
      return;
    }

    if (m.t === 'send' && m.env && typeof m.env === 'object') {
      const env = m.env;
      if (env.from !== deviceId) return;
      const to = peerOf(deviceId);
      if (!to) {
        ws.send(JSON.stringify({ t: 'error', error: 'not_paired' }));
        return;
      }
      touch(deviceId);
      if (!send(to, { t: 'msg', env })) queue(to, env);
      ws.send(JSON.stringify({ t: 'sent', id: env.id, at: Date.now() }));
      return;
    }

    if (m.t === 'ack' && m.id) {
      const list = (db.pending && db.pending[deviceId]) || [];
      const next = list.filter((e) => e.id !== m.id);
      if (next.length !== list.length) {
        db.pending[deviceId] = next;
        dirty = true;
      }
      const peerId = peerOf(deviceId);
      if (peerId) send(peerId, { t: 'delivered', id: m.id });
      return;
    }

    if (m.t === 'ping') {
      touch(deviceId);
      ws.send(JSON.stringify({ t: 'pong', at: Date.now() }));
    }
  });

  ws.on('close', () => {
    if (sockets.get(deviceId) === ws) {
      sockets.delete(deviceId);
      touch(deviceId);
      const peerId = peerOf(deviceId);
      if (peerId) presenceTo(peerId);
    }
  });
  ws.on('error', () => {});
});

server.listen(PORT, () => {
  console.log(`deep relay listening on :${PORT}`);
});
