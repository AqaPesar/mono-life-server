'use strict';

const express = require('express');
const http = require('http');
const { WebSocketServer, WebSocket } = require('ws');
const crypto = require('crypto');
const admin = require('firebase-admin');
const fs = require('fs');

const PORT = Number(process.env.PORT) || 3000;
const MAX_PLAYERS = 8;
const FIREBASE_WEB_API_KEY = process.env.FIREBASE_WEB_API_KEY || '';
const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '32kb' }));

let db = null;
let firebaseReady = false;
try {
  const serviceAccountPath = '/etc/secrets/firebase-service-account.json';
  const serviceAccount = JSON.parse(fs.readFileSync(serviceAccountPath, 'utf8'));
  if (!admin.apps.length) {
    admin.initializeApp({ credential: admin.credential.cert(serviceAccount) });
  }
  db = admin.firestore();
  firebaseReady = true;
  console.log('Firebase Admin initialized.');
} catch (error) {
  console.error('Firebase initialization failed:', error.message);
}

app.use((req, res, next) => {
  const origin = process.env.APP_ORIGIN || '*';
  res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

const rateBuckets = new Map();

function rateLimit({ windowMs = 15 * 60 * 1000, max = 12 } = {}) {
  return (req, res, next) => {
    const key = `${req.ip || req.socket.remoteAddress || 'unknown'}:${req.path}`;
    const now = Date.now();
    let entry = rateBuckets.get(key);
    if (!entry || now >= entry.resetAt) entry = { count: 0, resetAt: now + windowMs };
    entry.count += 1;
    rateBuckets.set(key, entry);
    res.setHeader('RateLimit-Limit', String(max));
    res.setHeader('RateLimit-Remaining', String(Math.max(0, max - entry.count)));
    if (entry.count > max) return res.status(429).json({ error: 'Too many attempts. Please try again later.' });
    next();
  };
}

setInterval(() => {
  const now = Date.now();
  for (const [key, value] of rateBuckets) {
    if (now >= value.resetAt) rateBuckets.delete(key);
  }
}, 10 * 60 * 1000).unref();

function normalizeUsername(value) {
  if (typeof value !== 'string') return null;
  const username = value.trim();
  if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) return null;
  return { username, key: username.toLowerCase() };
}

function getBearerToken(req) {
  const header = req.headers.authorization || '';
  const match = header.match(/^Bearer\s+(.+)$/i);
  return match ? match[1] : null;
}

async function requireFirebase(req, res, next) {
  if (!firebaseReady || !db) {
    return res.status(503).json({ error: 'Authentication service is unavailable.' });
  }

  const token = getBearerToken(req);
  if (!token) {
    return res.status(401).json({ error: 'Authentication required.' });
  }

  try {
    req.authUser = await admin.auth().verifyIdToken(token, true);
    next();
  } catch (_error) {
    return res.status(401).json({ error: 'Your session expired. Please sign in again.' });
  }
}

app.get('/', (_req, res) => {
  res.status(200).send('MONO LIFE server is running.');
});

app.get('/health', async (_req, res) => {
  let firestore = false;

  if (firebaseReady && db) {
    try {
      await db.collection('_health_check').limit(1).get();
      firestore = true;
    } catch (error) {
      console.error('Firestore health check failed:', error.message);
    }
  }

  res.json({
    ok: true,
    game: 'MONO LIFE',
    firebase: firebaseReady,
    firestore
  });
});

// Creates a username profile after email/password signup.
// Phone verification is optional and not used.
app.post('/api/auth/register-profile', rateLimit({ max: 10 }), requireFirebase, async (req, res) => {
  try {
    const parsed = normalizeUsername(req.body && req.body.username);

    if (!parsed) {
      return res.status(400).json({
        error: 'Username must be 3–20 characters using English letters, numbers, or underscore.'
      });
    }

    const userRecord = await admin.auth().getUser(req.authUser.uid);

    if (!userRecord.email) {
      return res.status(400).json({ error: 'A valid email address is required.' });
    }

    const usernameRef = db.collection('usernames').doc(parsed.key);
    const userRef = db.collection('users').doc(req.authUser.uid);

    await db.runTransaction(async transaction => {
      const [usernameSnap, userSnap] = await Promise.all([
        transaction.get(usernameRef),
        transaction.get(userRef)
      ]);

      if (usernameSnap.exists && usernameSnap.data().uid !== req.authUser.uid) {
        const error = new Error('USERNAME_TAKEN');
        error.code = 'USERNAME_TAKEN';
        throw error;
      }

      if (userSnap.exists && userSnap.data().usernameKey !== parsed.key) {
        const error = new Error('ACCOUNT_ALREADY_REGISTERED');
        error.code = 'ACCOUNT_ALREADY_REGISTERED';
        throw error;
      }

      transaction.set(usernameRef, {
        uid: req.authUser.uid,
        email: userRecord.email,
        username: parsed.username,
        createdAt: admin.firestore.FieldValue.serverTimestamp()
      });

      transaction.set(userRef, {
        uid: req.authUser.uid,
        username: parsed.username,
        usernameKey: parsed.key,
        email: userRecord.email,
        phoneNumber: userRecord.phoneNumber || null,
        emailVerified: !!userRecord.emailVerified,
        createdAt: userSnap.exists
          ? (userSnap.data().createdAt || admin.firestore.FieldValue.serverTimestamp())
          : admin.firestore.FieldValue.serverTimestamp()
      }, { merge: true });
    });

    return res.json({ ok: true, username: parsed.username });

  } catch (error) {
    if (error.code === 'USERNAME_TAKEN') {
      return res.status(409).json({
        error: 'That username is already taken. Choose another one.'
      });
    }

    if (error.code === 'ACCOUNT_ALREADY_REGISTERED') {
      return res.status(409).json({
        error: 'This account already has a different username.'
      });
    }

    console.error('Profile registration failed:', error.message);

    return res.status(500).json({
      error: 'Could not finish creating your profile. Please try again.'
    });
  }
});

// Username login with Firebase Authentication.
app.post('/api/auth/login', rateLimit({ max: 8 }), async (req, res) => {
  if (!firebaseReady || !db || !FIREBASE_WEB_API_KEY) {
    return res.status(503).json({
      error: 'Login service is not configured on the server.'
    });
  }

  const parsed = normalizeUsername(req.body && req.body.username);
  const password = typeof req.body?.password === 'string'
    ? req.body.password
    : '';

  if (!parsed || !password || password.length > 256) {
    return res.status(400).json({
      error: 'Invalid username or password.'
    });
  }

  try {
    // Find username profile.
    const usernameSnap = await db
      .collection('usernames')
      .doc(parsed.key)
      .get();

    if (!usernameSnap.exists) {
      return res.status(401).json({
        error: 'Invalid username or password.'
      });
    }

    const profile = usernameSnap.data();

    if (!profile.email || !profile.uid) {
      console.error('Login failed: User profile is incomplete.');

      return res.status(500).json({
        error: 'Login could not be completed. Please try again.'
      });
    }

    // Verify email and password with Firebase.
    const response = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${encodeURIComponent(FIREBASE_WEB_API_KEY)}`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          email: profile.email,
          password,
          returnSecureToken: true
        })
      }
    );

    const result = await response.json();

    if (!response.ok) {
      console.error(
        'Firebase login rejected:',
        response.status,
        result.error?.message || 'Unknown error'
      );

      return res.status(401).json({
        error: 'Invalid username or password.'
      });
    }

    // Verify Firebase identity.
    const decoded = await admin.auth().verifyIdToken(result.idToken);

    if (decoded.uid !== profile.uid) {
      console.error('Login failed: UID mismatch.');

      return res.status(401).json({
        error: 'Invalid username or password.'
      });
    }

    // Require verified email.
    if (decoded.email_verified !== true) {
      return res.status(403).json({
        error: 'EMAIL_NOT_VERIFIED',
        code: 'EMAIL_NOT_VERIFIED'
      });
    }

    // Create Firebase custom token for the game client.
    const customToken = await admin.auth().createCustomToken(profile.uid);

    console.log('Username login successful:', profile.username);

    return res.json({
      ok: true,
      customToken,
      username: profile.username,
      emailVerified: true
    });

  } catch (error) {
    console.error('Username login failed:', error.message);

    return res.status(500).json({
      error: 'Login could not be completed. Please try again.'
    });
  }
});

// Password reset with Firebase response validation.
app.post('/api/auth/forgot-password', rateLimit({ max: 5 }), async (req, res) => {
  const generic = {
    ok: true,
    message: 'If that account exists, a password reset email has been sent to its registered email address.'
  };

  if (!firebaseReady || !db || !FIREBASE_WEB_API_KEY) {
    console.error('Password reset unavailable: Firebase is not configured.');
    return res.json(generic);
  }

  const parsed = normalizeUsername(req.body && req.body.username);
  if (!parsed) return res.json(generic);

  try {
    const snap = await db.collection('usernames').doc(parsed.key).get();

    if (!snap.exists) return res.json(generic);

    const email = snap.data().email;
    if (!email) {
      console.error('Password reset failed: email field is missing.');
      return res.json(generic);
    }

    const response = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key=${encodeURIComponent(FIREBASE_WEB_API_KEY)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          requestType: 'PASSWORD_RESET',
          email
        })
      }
    );

    const result = await response.json();

    if (!response.ok) {
      console.error(
        'Password reset rejected by Firebase:',
        response.status,
        result.error?.message || 'Unknown error'
      );
    } else {
      console.log('Password reset email accepted by Firebase.');
    }

  } catch (error) {
    console.error('Password reset request failed:', error.message);
  }

  return res.json(generic);
});


// Password reset uses a generic response to avoid revealing usernames.
app.post('/api/auth/forgot-password', rateLimit({ max: 5 }), async (req, res) => {
  const generic = {
    ok: true,
    message: 'If that account exists, a password reset email has been sent to its registered email address.'
  };

  if (!firebaseReady || !db || !FIREBASE_WEB_API_KEY) {
    return res.json(generic);
  }

  const parsed = normalizeUsername(req.body && req.body.username);
  if (!parsed) return res.json(generic);

  try {
    const snap = await db.collection('usernames').doc(parsed.key).get();

    if (snap.exists) {
      await fetch(
        `https://identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key=${encodeURIComponent(FIREBASE_WEB_API_KEY)}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            requestType: 'PASSWORD_RESET',
            email: snap.data().email
          })
        }
      );
    }
  } catch (error) {
    console.error('Password reset request failed:', error.message);
  }

  return res.json(generic);
});

const server = http.createServer(app);
const wss = new WebSocketServer({
  server,
  path: '/ws',
  maxPayload: 16 * 1024
});

const rooms = new Map();
const clients = new Map();

function makeCode() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code;

  do {
    code = Array.from(
      { length: 6 },
      () => alphabet[crypto.randomInt(alphabet.length)]
    ).join('');
  } while (rooms.has(code));

  return code;
}

function safeName(value) {
  if (typeof value !== 'string') return 'Player';
  const name = value.trim().replace(/[<>]/g, '').slice(0, 20);
  return name || 'Player';
}

function safeRoomName(value, visibility) {
  const name = typeof value === 'string'
    ? Array.from(value.trim().replace(/[<>\u0000-\u001f]/g, '')).slice(0, 12).join('')
    : '';

  return name || (visibility === 'public' ? 'Public Room' : 'Private Room');
}

function send(ws, data) {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(data));
  }
}

function publicPlayers(room) {
  return [...room.players.values()].map(p => ({
    id: p.id,
    roomPlayerId: p.roomPlayerId,
    name: p.name,
    x: p.x,
    y: p.y,
    z: p.z,
    rotation: p.rotation,
    vehicleId: p.vehicleId || null,
    seat: p.seat || 0
  }));
}

function publicVehicle(v) {
  return {
    id: v.id,
    ownerId: v.ownerId,
    ownerName: v.ownerName,
    locked: !!v.locked,
    x: v.x,
    y: v.y,
    z: v.z,
    rotation: v.rotation,
    qx: v.qx || 0,
    qy: v.qy || 0,
    qz: v.qz || 0,
    qw: Number.isFinite(v.qw) ? v.qw : 1,
    speed: v.speed,
    seats: [...v.seats.entries()].map(([seat, playerId]) => ({
      seat,
      playerId
    }))
  };
}

function systemMessage(room, message, color = '#38d66b') {
  broadcast(room, {
    type: 'system_chat',
    text: message,
    color,
    at: Date.now()
  });
}

function vehicleForOwner(room, ownerId) {
  return room.vehicles.get(ownerId) || null;
}

function playerByRoomId(room, roomPlayerId) {
  return [...room.players.values()].find(
    p => p.roomPlayerId === roomPlayerId
  ) || null;
}

function ejectPlayer(room, vehicle, target, notify = true) {
  if (!target || target.vehicleId !== vehicle.id) return false;

  const seat = target.seat;
  vehicle.seats.delete(seat);
  target.vehicleId = null;
  target.seat = 0;

  if (notify) {
    send(target.ws, {
      type: 'vehicle_exited',
      vehicleId: vehicle.id,
      seat,
      reason: 'kicked'
    });
  }

  broadcastVehicle(room, vehicle);
  return true;
}

function broadcastVehicle(room, v) {
  broadcast(room, {
    type: 'vehicle_state',
    vehicle: publicVehicle(v)
  });
}

function releaseVehicleSeat(room, player, notify = true) {
  if (!player || !player.vehicleId) return;

  const oldId = player.vehicleId;
  const oldSeat = player.seat;
  const v = room.vehicles && room.vehicles.get(oldId);

  if (v) {
    v.seats.delete(oldSeat);

    if (player.id === v.ownerId && notify === false) {
      for (const [, pid] of v.seats) {
        const occupant = room.players.get(pid);

        if (occupant) {
          occupant.vehicleId = null;
          occupant.seat = 0;

          send(occupant.ws, {
            type: 'vehicle_forced_exit',
            vehicleId: v.id,
            reason: 'owner_left'
          });
        }
      }

      room.vehicles.delete(v.id);

      broadcast(room, {
        type: 'vehicle_removed',
        vehicleId: v.id
      });

    } else {
      broadcastVehicle(room, v);
    }
  }

  player.vehicleId = null;
  player.seat = 0;

  if (notify) {
    send(player.ws, {
      type: 'vehicle_exited',
      vehicleId: oldId,
      seat: oldSeat
    });
  }
}

function publicRoomList() {
  return [...rooms.values()]
    .filter(room => room.visibility === 'public' && room.players.size > 0)
    .map(room => ({
      code: room.code,
      name: room.name,
      players: room.players.size,
      maxPlayers: MAX_PLAYERS
    }));
}

function sendPublicRoomList(ws) {
  send(ws, {
    type: 'public_rooms',
    rooms: publicRoomList()
  });
}

function notifyPublicRoomList() {
  const payload = { type: 'room_list_changed' };

  for (const [ws, client] of clients) {
    if (client.authenticated) send(ws, payload);
  }
}

function broadcast(room, data, exceptId = null) {
  for (const [id, player] of room.players) {
    if (id !== exceptId) send(player.ws, data);
  }
}

function leaveRoom(ws) {
  const client = clients.get(ws);
  if (!client || !client.roomCode) return;

  const room = rooms.get(client.roomCode);

  if (room) {
    const leaving = room.players.get(client.id);

    if (leaving) releaseVehicleSeat(room, leaving, false);

    for (const [vehicleId, v] of [...room.vehicles]) {
      if (v.ownerId === client.id) {
        for (const pid of v.seats.values()) {
          const occupant = room.players.get(pid);

          if (occupant) {
            occupant.vehicleId = null;
            occupant.seat = 0;

            send(occupant.ws, {
              type: 'vehicle_forced_exit',
              vehicleId: v.id,
              reason: 'owner_left'
            });
          }
        }

        room.vehicles.delete(vehicleId);

        broadcast(room, {
          type: 'vehicle_removed',
          vehicleId
        });
      }
    }

    room.players.delete(client.id);

    broadcast(room, {
      type: 'player_left',
      playerId: client.id
    });

    if (room.players.size === 0) rooms.delete(room.code);

    if (room.visibility === 'public') notifyPublicRoomList();
  }

  client.roomCode = null;
}

function enterRoom(ws, code) {
  const client = clients.get(ws);

  if (!client || !client.authenticated) {
    return send(ws, {
      type: 'error',
      message: 'Please authenticate first.'
    });
  }

  const room = rooms.get(code);

  if (!room) {
    return send(ws, {
      type: 'error',
      message: 'Room not found.'
    });
  }

  if (room.players.size >= MAX_PLAYERS) {
    return send(ws, {
      type: 'error',
      message: 'Room is full (8 players maximum).'
    });
  }

  leaveRoom(ws);

  const player = {
    id: client.id,
    roomPlayerId: room.nextPlayerNumber++,
    name: safeName(client.username),
    ws,
    x: 0,
    y: 0,
    z: 0,
    rotation: 0,
    vehicleId: null,
    seat: 0
  };

  room.players.set(client.id, player);
  client.roomCode = code;

  send(ws, {
    type: 'joined',
    roomCode: code,
    roomName: room.name,
    visibility: room.visibility,
    playerId: client.id,
    roomPlayerId: player.roomPlayerId,
    players: publicPlayers(room)
  });

  broadcast(room, {
    type: 'player_joined',
    player: {
      id: player.id,
      roomPlayerId: player.roomPlayerId,
      name: player.name,
      x: 0,
      y: 0,
      z: 0,
      rotation: 0
    }
  }, client.id);

  if (room.visibility === 'public') notifyPublicRoomList();
}

wss.on('connection', ws => {
  const id = crypto.randomUUID();

  clients.set(ws, {
    id,
    roomCode: null,
    isAlive: true,
    authenticated: false,
    uid: null,
    username: null
  });

  send(ws, {
    type: 'connected',
    playerId: id,
    authRequired: true
  });

  const authTimeout = setTimeout(() => {
    const client = clients.get(ws);

    if (client && !client.authenticated) {
      ws.close(4401, 'Authentication required');
    }
  }, 12000);

  ws.on('pong', () => {
    const client = clients.get(ws);
    if (client) client.isAlive = true;
  });

  ws.on('message', async raw => {
    let msg;

    try {
      msg = JSON.parse(raw.toString());
    } catch {
      return send(ws, {
        type: 'error',
        message: 'Invalid JSON.'
      });
    }

    if (!msg || typeof msg.type !== 'string') {
      return send(ws, {
        type: 'error',
        message: 'Message type is required.'
      });
    }

    const client = clients.get(ws);

    if (msg.type === 'authenticate') {
      if (!client || client.authenticated) {
        return send(ws, {
          type: 'error',
          message: 'Authentication already completed or unavailable.'
        });
      }

                      try {
          const decoded = await admin.auth().verifyIdToken(
            String(msg.idToken || ''),
            true
          );

          if (decoded.email_verified !== true) {
            return send(ws, {
              type: 'error',
              message: 'Please verify your email before connecting.'
            });
          }

          const userSnap = await db.collection('users').doc(decoded.uid).get();

          if (!userSnap.exists) throw new Error('Profile missing');

          client.authenticated = true;
          client.uid = decoded.uid;
          client.username = userSnap.data().username;

        client.authenticated = true;
        client.uid = decoded.uid;
        client.username = userSnap.data().username;

        clearTimeout(authTimeout);

        return send(ws, {
          type: 'authenticated',
          username: client.username
        });

      } catch (_error) {
        return send(ws, {
          type: 'error',
          message: 'Authentication failed.'
        });
      }
    }

    if (!client || !client.authenticated) {
      return send(ws, {
        type: 'error',
        message: 'Please authenticate first.'
      });
    }

    if (msg.type === 'create_room') {
      leaveRoom(ws);

      const visibility = msg.visibility === 'public'
        ? 'public'
        : 'private';

      const code = makeCode();

      rooms.set(code, {
        code,
        visibility,
        name: safeRoomName(msg.name, visibility),
        creatorId: client.id,
        nextPlayerNumber: 1,
        players: new Map(),
        vehicles: new Map()
      });

      enterRoom(ws, code);
      return;
    }

    if (msg.type === 'list_public_rooms') {
      sendPublicRoomList(ws);
      return;
    }

    if (msg.type === 'join_room') {
      const code = typeof msg.code === 'string'
        ? msg.code.trim().toUpperCase()
        : '';

      if (!/^[A-HJ-NP-Z2-9]{6}$/.test(code)) {
        return send(ws, {
          type: 'error',
          message: 'Room code must be 6 characters.'
        });
      }

      return enterRoom(ws, code);
    }

    if (msg.type === 'leave_room') {
      leaveRoom(ws);
      return send(ws, { type: 'left_room' });
    }

    if (msg.type === 'move') {
      const now = Date.now();

      if (client.lastMoveAt && now - client.lastMoveAt < 35) return;
      client.lastMoveAt = now;

      const room = client.roomCode && rooms.get(client.roomCode);
      const player = room && room.players.get(client.id);

      if (!player) return;

      const n = value => Number.isFinite(value)
        ? Math.max(-10000, Math.min(10000, value))
        : 0;

      if (!player.vehicleId) {
        player.x = n(msg.x);
        player.y = n(msg.y);
        player.z = n(msg.z);
        player.rotation = n(msg.rotation);
      }

      broadcast(room, {
        type: 'player_moved',
        player: {
          id: player.id,
          roomPlayerId: player.roomPlayerId,
          name: player.name,
          x: player.x,
          y: player.y,
          z: player.z,
          rotation: player.rotation,
          vehicleId: player.vehicleId || null,
          seat: player.seat || 0
        }
      }, client.id);

      return;
    }

    if (msg.type === 'vehicle_enter') {
      const room = client.roomCode && rooms.get(client.roomCode);
      const player = room && room.players.get(client.id);

      if (!player) {
        return send(ws, {
          type: 'error',
          message: 'Join a room first.'
        });
      }

      if (player.vehicleId) {
        return send(ws, {
          type: 'error',
          message: 'You are already seated.'
        });
      }

      const vehicleId = typeof msg.vehicleId === 'string'
        ? msg.vehicleId
        : '';

      const v = room.vehicles.get(vehicleId);

      if (!v) {
        return send(ws, {
          type: 'error',
          message: 'Vehicle not found.'
        });
      }

      if (v.locked) {
        return send(ws, {
          type: 'error',
          message: 'This 206 is locked.'
        });
      }

      const distance = Math.hypot(player.x - v.x, player.z - v.z);

      if (distance > 8) {
        return send(ws, {
          type: 'error',
          message: 'Move closer to the vehicle first.'
        });
      }

      let seat = v.seats.size === 0
        ? 1
        : Math.floor(Number(msg.seat));

      if (![1, 2, 3, 4].includes(seat)) {
        return send(ws, {
          type: 'error',
          message: 'Choose an available seat.'
        });
      }

      if (v.seats.has(seat)) {
        return send(ws, {
          type: 'error',
          message: 'That seat is occupied.'
        });
      }

      if (v.seats.size >= 4) {
        return send(ws, {
          type: 'error',
          message: 'This 206 is full.'
        });
      }

      v.seats.set(seat, player.id);
      player.vehicleId = v.id;
      player.seat = seat;

      const packet = {
        type: seat === 1 ? 'vehicle_driver_seated' : 'vehicle_seated',
        vehicle: publicVehicle(v),
        seat
      };

      send(ws, packet);
      broadcastVehicle(room, v);
      return;
    }

    if (msg.type === 'vehicle_exit') {
      const room = client.roomCode && rooms.get(client.roomCode);
      const player = room && room.players.get(client.id);

      if (player) releaseVehicleSeat(room, player, true);
      return;
    }

    if (msg.type === 'vehicle_take_driver') {
      const room = client.roomCode && rooms.get(client.roomCode);
      const player = room && room.players.get(client.id);

      if (!room || !player || !player.vehicleId) {
        return send(ws, {
          type: 'error',
          message: 'You are not a passenger in a 206.'
        });
      }

      const vehicle = room.vehicles.get(player.vehicleId);

      if (!vehicle) {
        return send(ws, {
          type: 'error',
          message: 'Vehicle not found.'
        });
      }

      if (player.seat !== 2) {
        return send(ws, {
          type: 'error',
          message: 'Only the front passenger can take the driver seat.'
        });
      }

      if (vehicle.seats.has(1)) {
        return send(ws, {
          type: 'error',
          message: 'The driver seat is occupied.'
        });
      }

      if (vehicle.seats.get(2) !== player.id) {
        return send(ws, {
          type: 'error',
          message: 'You are no longer in the front passenger seat.'
        });
      }

      vehicle.seats.delete(2);
      vehicle.seats.set(1, player.id);
      player.seat = 1;

      broadcastVehicle(room, vehicle);
      return;
    }

    if (msg.type === 'vehicle_state') {
      const room = client.roomCode && rooms.get(client.roomCode);
      const player = room && room.players.get(client.id);

      if (!room || !player || !player.vehicleId || player.seat !== 1) return;

      const vehicle = room.vehicles.get(player.vehicleId);
      if (!vehicle) return;

      const n = (v, limit = 10000) => Number.isFinite(v)
        ? Math.max(-limit, Math.min(limit, v))
        : 0;

      vehicle.x = n(msg.x);
      vehicle.y = n(msg.y);
      vehicle.z = n(msg.z);
      vehicle.rotation = n(msg.rotation, Math.PI * 100);
      vehicle.qx = n(msg.qx, 1);
      vehicle.qy = n(msg.qy, 1);
      vehicle.qz = n(msg.qz, 1);
      vehicle.qw = n(msg.qw, 1);
      vehicle.speed = n(msg.speed, 300);

      broadcastVehicle(room, vehicle);
      return;
    }

    if (msg.type === 'vehicle_command') {
      const room = client.roomCode && rooms.get(client.roomCode);
      const actor = room && room.players.get(client.id);

      if (!room || !actor) return;

      const command = String(msg.command || '').trim().split(/\s+/);
      const cmd = (command[0] || '').toLowerCase();

      if (cmd === '/spn') {
        if (command.length === 2 && command[1] === '206') {
          if (room.creatorId !== client.id) {
            return send(ws, {
              type: 'error',
              message: 'Only the room creator can use this command.'
            });
          }

          return send(ws, {
            type: 'system_chat',
            text: "Who's car is for?",
            color: '#e7bd42',
            at: Date.now()
          });
        }

        if (
          command.length !== 3 ||
          command[1] !== '206' ||
          !/^\d+$/.test(command[2])
        ) {
          return send(ws, {
            type: 'error',
            message: 'Usage: /spn 206 (id)'
          });
        }

        if (room.creatorId !== client.id) {
          return send(ws, {
            type: 'error',
            message: 'Only the room creator can create vehicles.'
          });
        }

        const target = playerByRoomId(room, Number(command[2]));

        if (!target) {
          return send(ws, {
            type: 'error',
            message: 'Player ID not found.'
          });
        }

        if (room.vehicles.has(target.id)) {
          return send(ws, {
            type: 'error',
            message: 'This player already owns a 206.'
          });
        }

        const vehicle = {
          id: target.id,
          ownerId: target.id,
          ownerName: target.name,
          locked: false,
          seats: new Map(),
          x: target.x + 1.8,
          y: target.y,
          z: target.z + 1.8,
          rotation: target.rotation || 0,
          qx: 0,
          qy: Math.sin(((target.rotation || 0) - Math.PI) / 2),
          qz: 0,
          qw: Math.cos(((target.rotation || 0) - Math.PI) / 2),
          speed: 0
        };

        room.vehicles.set(vehicle.id, vehicle);
        broadcastVehicle(room, vehicle);

        systemMessage(
          room,
          'You created a 206 for ' + target.name,
          '#38d66b'
        );

        return;
      }

      if (cmd === '/dt') {
        if (command.length === 2 && command[1] === '206') {
          if (room.creatorId !== client.id) {
            return send(ws, {
              type: 'error',
              message: 'Only the room creator can use this command.'
            });
          }

          return send(ws, {
            type: 'system_chat',
            text: 'What car you want to delete?',
            color: '#e7bd42',
            at: Date.now()
          });
        }

        if (
          command.length !== 3 ||
          command[1] !== '206' ||
          !/^\d+$/.test(command[2])
        ) {
          return send(ws, {
            type: 'error',
            message: 'Usage: /dt 206 (id)'
          });
        }

        if (room.creatorId !== client.id) {
          return send(ws, {
            type: 'error',
            message: 'Only the room creator can delete vehicles.'
          });
        }

        const target = playerByRoomId(room, Number(command[2]));

        if (!target) {
          return send(ws, {
            type: 'error',
            message: 'Player ID not found.'
          });
        }

        const v = vehicleForOwner(room, target.id);

        if (!v) {
          return send(ws, {
            type: 'error',
            message: 'This player has no 206.'
          });
        }

        for (const pid of v.seats.values()) {
          const occupant = room.players.get(pid);

          if (occupant) {
            const seat = occupant.seat;
            occupant.vehicleId = null;
            occupant.seat = 0;

            send(occupant.ws, {
              type: 'vehicle_forced_exit',
              vehicleId: v.id,
              seat,
              reason: 'vehicle_deleted'
            });
          }
        }

        room.vehicles.delete(v.id);

        broadcast(room, {
          type: 'vehicle_removed',
          vehicleId: v.id
        });

        systemMessage(
          room,
          'You removed ' + target.name + ' 206',
          '#38d66b'
        );

        return;
      }

      if (cmd === '/lk' || cmd === '/unlk') {
        if (command.length !== 2 || command[1] !== '206') {
          return send(ws, {
            type: 'error',
            message: 'Usage: /Lk 206 or /Unlk 206'
          });
        }

        const v = vehicleForOwner(room, client.id);

        if (!v) {
          return send(ws, {
            type: 'error',
            message: 'You do not own a 206.'
          });
        }

        v.locked = cmd === '/lk';
        broadcastVehicle(room, v);

        systemMessage(
          room,
          cmd === '/lk' ? 'You locked your 206' : 'You Unlocked your 206',
          '#38d66b'
        );

        return;
      }

      if (cmd === '/ejt') {
        if (command.length !== 2 || !/^\d+$/.test(command[1])) {
          return send(ws, {
            type: 'error',
            message: 'Usage: /Ejt (id)'
          });
        }

        const v = vehicleForOwner(room, client.id);

        if (!v) {
          return send(ws, {
            type: 'error',
            message: 'You do not own a 206.'
          });
        }

        const target = playerByRoomId(room, Number(command[1]));

        if (!target || target.vehicleId !== v.id) {
          return send(ws, {
            type: 'error',
            message: 'That player is not in your 206.'
          });
        }

        if (!ejectPlayer(room, v, target, true)) {
          return send(ws, {
            type: 'error',
            message: 'Could not eject that player.'
          });
        }

        systemMessage(
          room,
          'You kicked out ' + target.name + ' of your 206',
          '#38d66b'
        );

        return;
      }

      return send(ws, {
        type: 'error',
        message: 'Unknown vehicle command.'
      });
    }

    if (msg.type === 'chat') {
      const room = client.roomCode && rooms.get(client.roomCode);
      const player = room && room.players.get(client.id);

      if (!player) return;

      const text = typeof msg.text === 'string'
        ? msg.text.trim().slice(0, 240)
        : '';

      if (text) {
        broadcast(room, {
          type: 'chat',
          playerId: player.id,
          name: player.name,
          text,
          at: Date.now()
        });
      }

      return;
    }

    send(ws, {
      type: 'error',
      message: 'Unknown message type.'
    });
  });

  ws.on('close', () => {
    clearTimeout(authTimeout);
    leaveRoom(ws);
    clients.delete(ws);
  });

  ws.on('error', () => {
    clearTimeout(authTimeout);
    leaveRoom(ws);
    clients.delete(ws);
  });
});

const heartbeat = setInterval(() => {
  for (const ws of wss.clients) {
    const client = clients.get(ws);

    if (!client || client.isAlive === false) {
      ws.terminate();
      continue;
    }

    client.isAlive = false;
    ws.ping();
  }
}, 30000);

server.listen(PORT, '0.0.0.0', () => {
  console.log(`MONO LIFE server listening on port ${PORT}`);
});

process.on('SIGTERM', () => {
  clearInterval(heartbeat);
  server.close(() => process.exit(0));
});
