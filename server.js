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

  const serviceAccount = JSON.parse(
    fs.readFileSync(serviceAccountPath, 'utf8')
  );

  if (!admin.apps.length) {
    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount)
    });
  }

  db = admin.firestore();
  firebaseReady = true;

  console.log('Firebase Admin initialized.');

} catch (error) {
  console.error('Firebase initialization failed:', error.message);
}

// CORS
app.use((req, res, next) => {
  const origin = process.env.APP_ORIGIN || '*';

  res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Vary', 'Origin');
  res.setHeader(
    'Access-Control-Allow-Headers',
    'Content-Type, Authorization'
  );
  res.setHeader(
    'Access-Control-Allow-Methods',
    'GET, POST, OPTIONS'
  );

  if (req.method === 'OPTIONS') {
    return res.sendStatus(204);
  }

  next();
});

// Rate limiting
const rateBuckets = new Map();

function rateLimit({
  windowMs = 15 * 60 * 1000,
  max = 12
} = {}) {
  return (req, res, next) => {
    const key =
      `${req.ip || req.socket.remoteAddress || 'unknown'}:${req.path}`;

    const now = Date.now();

    let entry = rateBuckets.get(key);

    if (!entry || now >= entry.resetAt) {
      entry = {
        count: 0,
        resetAt: now + windowMs
      };
    }

    entry.count += 1;
    rateBuckets.set(key, entry);

    res.setHeader('RateLimit-Limit', String(max));
    res.setHeader(
      'RateLimit-Remaining',
      String(Math.max(0, max - entry.count))
    );

    if (entry.count > max) {
      return res.status(429).json({
        error: 'Too many attempts. Please try again later.'
      });
    }

    next();
  };
}

setInterval(() => {
  const now = Date.now();

  for (const [key, value] of rateBuckets) {
    if (now >= value.resetAt) {
      rateBuckets.delete(key);
    }
  }
}, 10 * 60 * 1000).unref();

// Username validation
function normalizeUsername(value) {
  if (typeof value !== 'string') return null;

  const username = value.trim();

  if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) {
    return null;
  }

  return {
    username,
    key: username.toLowerCase()
  };
}

// Bearer token
function getBearerToken(req) {
  const header = req.headers.authorization || '';

  const match = header.match(/^Bearer\s+(.+)$/i);

  return match ? match[1] : null;
}

// Firebase authentication middleware
async function requireFirebase(req, res, next) {
  if (!firebaseReady || !db) {
    return res.status(503).json({
      error: 'Authentication service is unavailable.'
    });
  }

  const token = getBearerToken(req);

  if (!token) {
    return res.status(401).json({
      error: 'Authentication required.'
    });
  }

  try {
    req.authUser = await admin.auth().verifyIdToken(token, true);
    next();

  } catch (_error) {
    return res.status(401).json({
      error: 'Your session expired. Please sign in again.'
    });
  }
}

// Main routes
app.get('/', (_req, res) => {
  res.status(200).send('MONO LIFE server is running.');
});

// Health check
app.get('/health', async (_req, res) => {
  let firestore = false;

  if (firebaseReady && db) {
    try {
      await db.collection('_health_check').limit(1).get();
      firestore = true;

    } catch (error) {
      console.error(
        'Firestore health check failed:',
        error.message
      );
    }
  }

  res.json({
    ok: true,
    game: 'MONO LIFE',
    firebase: firebaseReady,
    firestore
  });
});

// Register profile
app.post(
  '/api/auth/register-profile',
  rateLimit({ max: 10 }),
  requireFirebase,
  async (req, res) => {
    try {
      const parsed = normalizeUsername(
        req.body && req.body.username
      );

      const phoneNumber =
        typeof req.body?.phoneNumber === 'string'
          ? req.body.phoneNumber.trim()
          : '';

      if (!parsed) {
        return res.status(400).json({
          error: 'Username must be 3–20 characters using English letters, numbers, or underscore.'
        });
      }

      if (!/^\+[1-9]\d{7,14}$/.test(phoneNumber)) {
        return res.status(400).json({
          error: 'Use an international phone number, for example +491234567890.'
        });
      }

      const userRecord = await admin.auth().getUser(
        req.authUser.uid
      );

      if (!userRecord.email || !userRecord.emailVerified) {
        // Email verification is not required in this version.
      }

      if (
        !userRecord.phoneNumber ||
        userRecord.phoneNumber !== phoneNumber
      ) {
        return res.status(400).json({
          error: 'Verify and link your phone number before finishing registration.'
        });
      }

      const usernameRef = db
        .collection('usernames')
        .doc(parsed.key);

      const userRef = db
        .collection('users')
        .doc(req.authUser.uid);

      await db.runTransaction(async transaction => {
        const [usernameSnap, userSnap] = await Promise.all([
          transaction.get(usernameRef),
          transaction.get(userRef)
        ]);

        if (
          usernameSnap.exists &&
          usernameSnap.data().uid !== req.authUser.uid
        ) {
          const error = new Error('USERNAME_TAKEN');
          error.code = 'USERNAME_TAKEN';
          throw error;
        }

        if (
          userSnap.exists &&
          userSnap.data().usernameKey !== parsed.key
        ) {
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

        transaction.set(
          userRef,
          {
            uid: req.authUser.uid,
            username: parsed.username,
            usernameKey: parsed.key,
            email: userRecord.email,
            phoneNumber: userRecord.phoneNumber,

            createdAt: userSnap.exists
              ? (
                  userSnap.data().createdAt ||
                  admin.firestore.FieldValue.serverTimestamp()
                )
              : admin.firestore.FieldValue.serverTimestamp()

          },
          { merge: true }
        );
      });

      return res.json({
        ok: true,
        username: parsed.username
      });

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

      console.error(
        'Profile registration failed:',
        error.message
      );

      return res.status(500).json({
        error: 'Could not finish creating your profile. Please try again.'
      });
    }
  }
);

// Username login
app.post(
  '/api/auth/login',
  rateLimit({ max: 8 }),
  async (req, res) => {
    if (!firebaseReady || !db || !FIREBASE_WEB_API_KEY) {
      return res.status(503).json({
        error: 'Login service is not configured on the server.'
      });
    }

    const parsed = normalizeUsername(
      req.body && req.body.username
    );

    const password =
      typeof req.body?.password === 'string'
        ? req.body.password
        : '';

    if (
      !parsed ||
      !password ||
      password.length > 256
    ) {
      return res.status(400).json({
        error: 'Invalid username or password.'
      });
    }

    try {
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

      if (!response.ok) {
        return res.status(401).json({
          error: 'Invalid username or password.'
        });
      }

      const result = await response.json();

      const decoded = await admin.auth().verifyIdToken(
        result.idToken
      );

      if (decoded.uid !== profile.uid) {
        return res.status(401).json({
          error: 'Invalid username or password.'
        });
      }

      const customToken = await admin.auth().createCustomToken(
        profile.uid
      );

      return res.json({
        ok: true,
        customToken,
        username: profile.username
      });

    } catch (error) {
      console.error(
        'Username login failed:',
        error.message
      );

      return res.status(500).json({
        error: 'Login could not be completed. Please try again.'
      });
    }
  }
);

// Forgot password
app.post(
  '/api/auth/forgot-password',
  rateLimit({ max: 5 }),
  async (req, res) => {
    const generic = {
      ok: true,
      message: 'If that account exists, a password reset email has been sent to its registered email address.'
    };

    if (!firebaseReady || !db || !FIREBASE_WEB_API_KEY) {
      return res.json(generic);
    }

    const parsed = normalizeUsername(
      req.body && req.body.username
    );

    if (!parsed) {
      return res.json(generic);
    }

    try {
      const snap = await db
        .collection('usernames')
        .doc(parsed.key)
        .get();

      if (snap.exists) {
        await fetch(
          `https://identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key=${encodeURIComponent(FIREBASE_WEB_API_KEY)}`,
          {
            method: 'POST',

            headers: {
              'Content-Type': 'application/json'
            },

            body: JSON.stringify({
              requestType: 'PASSWORD_RESET',
              email: snap.data().email
            })
          }
        );
      }

    } catch (error) {
      console.error(
        'Password reset request failed:',
        error.message
      );
    }

    return res.json(generic);
  }
);
// HTTP server
const server = http.createServer(app);

const wss = new WebSocketServer({
  server,
  path: '/ws',
  maxPayload: 16 * 1024
});

const rooms = new Map();
const clients = new Map();

// Generate room code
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

// Safe player name
function safeName(value) {
  if (typeof value !== 'string') return 'Player';

  const name = value
    .trim()
    .replace(/[<>]/g, '')
    .slice(0, 18);

  return name || 'Player';
}

// Send WebSocket message
function send(ws, data) {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(data));
  }
}

// Public players
function publicPlayers(room) {
  return [...room.players.values()].map(p => ({
    id: p.id,
    name: p.name,
    x: p.x,
    y: p.y,
    z: p.z,
    rotation: p.rotation
  }));
}

// Broadcast message
function broadcast(room, data, exceptId = null) {
  for (const [id, player] of room.players) {
    if (id !== exceptId) {
      send(player.ws, data);
    }
  }
}

// Leave room
function leaveRoom(ws) {
  const client = clients.get(ws);

  if (!client || !client.roomCode) return;

  const room = rooms.get(client.roomCode);

  if (room) {
    room.players.delete(client.id);

    broadcast(room, {
      type: 'player_left',
      playerId: client.id
    });

    if (room.players.size === 0) {
      rooms.delete(room.code);
    }
  }

  client.roomCode = null;
}

// Enter room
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
    name: safeName(client.username),
    ws,
    x: 0,
    y: 0,
    z: 0,
    rotation: 0
  };

  room.players.set(client.id, player);
  client.roomCode = code;

  send(ws, {
    type: 'joined',
    roomCode: code,
    playerId: client.id,
    players: publicPlayers(room)
  });

  broadcast(
    room,
    {
      type: 'player_joined',
      player: {
        id: player.id,
        name: player.name,
        x: 0,
        y: 0,
        z: 0,
        rotation: 0
      }
    },
    client.id
  );
}

// WebSocket connection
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

    if (client) {
      client.isAlive = true;
    }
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

    // Authenticate WebSocket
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

        const userSnap = await db
          .collection('users')
          .doc(decoded.uid)
          .get();

        if (!userSnap.exists) {
          throw new Error('Profile missing');
        }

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

    // Require authentication
    if (!client || !client.authenticated) {
      return send(ws, {
        type: 'error',
        message: 'Please authenticate first.'
      });
    }

    // Create room
    if (msg.type === 'create_room') {
      leaveRoom(ws);

      const code = makeCode();

      rooms.set(code, {
        code,
        players: new Map()
      });

      enterRoom(ws, code);

      return;
    }

    // Join room
    if (msg.type === 'join_room') {
      const code =
        typeof msg.code === 'string'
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

    // Leave room
    if (msg.type === 'leave_room') {
      leaveRoom(ws);

      return send(ws, {
        type: 'left_room'
      });
    }

    // Player movement
    if (msg.type === 'move') {
      const room =
        client.roomCode && rooms.get(client.roomCode);

      const player =
        room && room.players.get(client.id);

      if (!player) return;

      const n = value =>
        Number.isFinite(value)
          ? Math.max(-10000, Math.min(10000, value))
          : 0;

      player.x = n(msg.x);
      player.y = n(msg.y);
      player.z = n(msg.z);
      player.rotation = n(msg.rotation);

      broadcast(
        room,
        {
          type: 'player_moved',
          player: {
            id: player.id,
            x: player.x,
            y: player.y,
            z: player.z,
            rotation: player.rotation
          }
        },
        client.id
      );

      return;
    }

    // Chat
    if (msg.type === 'chat') {
      const room =
        client.roomCode && rooms.get(client.roomCode);

      const player =
        room && room.players.get(client.id);

      if (!player) return;

      const text =
        typeof msg.text === 'string'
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

// Heartbeat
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

// Start server
server.listen(PORT, '0.0.0.0', () => {
  console.log(
    `MONO LIFE server listening on port ${PORT}`
  );
});

// Shutdown
process.on('SIGTERM', () => {
  clearInterval(heartbeat);

  server.close(() => {
    process.exit(0);
  });
});
