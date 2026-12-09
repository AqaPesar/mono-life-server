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
// Resolve the administrator by the canonical Firebase username record. The UID
// is never trusted from the browser and does not depend on a display name.
async function isAdmin(client) {
  if (!client || !client.uid || !db) return false;
  try {
    const snap = await db.collection('usernames').doc('aqapesar').get();
    return !!snap.exists && snap.data().uid === client.uid;
  } catch (error) {
    console.error('Admin identity lookup failed:', error.message);
    return false;
  }
}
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

// This API uses bearer tokens, not cookies, so wildcard CORS is safe for the
// static game client. Restrict this to APP_ORIGIN once the game's final domain is known.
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
  for (const [key, value] of rateBuckets) if (now >= value.resetAt) rateBuckets.delete(key);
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
  if (!firebaseReady || !db) return res.status(503).json({ error: 'Authentication service is unavailable.' });
  const token = getBearerToken(req);
  if (!token) return res.status(401).json({ error: 'Authentication required.' });
  try {
    req.authUser = await admin.auth().verifyIdToken(token, true);
    next();
  } catch (_error) {
    return res.status(401).json({ error: 'Your session expired. Please sign in again.' });
  }
}

app.get('/', (_req, res) => res.status(200).send('MONO LIFE server is running.'));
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
  res.json({ ok: true, game: 'MONO LIFE', firebase: firebaseReady, firestore });
});

// Creates the username profile using the email from the trusted Firebase user record.
// Email verification is completed after registration and enforced at login and WebSocket authentication.
app.post('/api/auth/register-profile', rateLimit({ max: 10 }), requireFirebase, async (req, res) => {
  try {
    const parsed = normalizeUsername(req.body && req.body.username);
    if (!parsed) return res.status(400).json({ error: 'Username must be 3–20 characters using English letters, numbers, or underscore.' });

    const userRecord = await admin.auth().getUser(req.authUser.uid);
    if (!userRecord.email) {
      return res.status(400).json({ error: 'A valid email address is required to finish registration.' });
    }

    const usernameRef = db.collection('usernames').doc(parsed.key);
    const userRef = db.collection('users').doc(req.authUser.uid);
    await db.runTransaction(async transaction => {
      const [usernameSnap, userSnap] = await Promise.all([
        transaction.get(usernameRef), transaction.get(userRef)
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
      const createdAt = userSnap.exists
        ? (userSnap.data().createdAt || admin.firestore.FieldValue.serverTimestamp())
        : admin.firestore.FieldValue.serverTimestamp();
      transaction.set(usernameRef, {
        uid: req.authUser.uid,
        email: userRecord.email,
        emailVerified: !!userRecord.emailVerified,
        username: parsed.username,
        createdAt
      });
      transaction.set(userRef, {
        uid: req.authUser.uid,
        username: parsed.username,
        usernameKey: parsed.key,
        email: userRecord.email,
        emailVerified: !!userRecord.emailVerified,
        createdAt
      }, { merge: true });
    });
    return res.json({ ok: true, username: parsed.username });
  } catch (error) {
    if (error.code === 'USERNAME_TAKEN') return res.status(409).json({ error: 'That username is already taken. Choose another one.' });
    if (error.code === 'ACCOUNT_ALREADY_REGISTERED') return res.status(409).json({ error: 'This account already has a different username.' });
    console.error('Profile registration failed:', error.message);
    return res.status(500).json({ error: 'Could not finish creating your profile. Please try again.' });
  }
});

// Username login is resolved and verified on the server. The email address is
// never returned to the browser. A Firebase custom token establishes the client session.
app.post('/api/auth/login', rateLimit({ max: 8 }), async (req, res) => {
  if (!firebaseReady || !db || !FIREBASE_WEB_API_KEY) {
    return res.status(503).json({ error: 'Login service is not configured on the server.' });
  }
  const parsed = normalizeUsername(req.body && req.body.username);
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  if (!parsed || !password || password.length > 256) return res.status(400).json({ error: 'Invalid username or password.' });
  try {
    const usernameSnap = await db.collection('usernames').doc(parsed.key).get();
    if (!usernameSnap.exists) return res.status(401).json({ error: 'Invalid username or password.' });
    const profile = usernameSnap.data();
    const response = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${encodeURIComponent(FIREBASE_WEB_API_KEY)}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: profile.email, password, returnSecureToken: true })
    });
    if (!response.ok) return res.status(401).json({ error: 'Invalid username or password.' });
    const result = await response.json();
    const decoded = await admin.auth().verifyIdToken(result.idToken, true);
    if (decoded.uid !== profile.uid) return res.status(401).json({ error: 'Invalid username or password.' });
    if (decoded.email_verified !== true) {
      return res.status(403).json({
        error: 'Please verify your email address before signing in.',
        code: 'EMAIL_NOT_VERIFIED'
      });
    }
    const customToken = await admin.auth().createCustomToken(profile.uid);
    return res.json({ ok: true, customToken, username: profile.username });
  } catch (error) {
    console.error('Username login failed:', error.message);
    return res.status(500).json({ error: 'Login could not be completed. Please try again.' });
  }
});

// Password reset uses a generic response to avoid revealing which usernames exist.
app.post('/api/auth/forgot-password', rateLimit({ max: 5 }), async (req, res) => {
  const generic = { ok: true, message: 'If that account exists, a password reset email has been sent to its registered email address.' };
  if (!firebaseReady || !db || !FIREBASE_WEB_API_KEY) return res.json(generic);
  const parsed = normalizeUsername(req.body && req.body.username);
  if (!parsed) return res.json(generic);
  try {
    const snap = await db.collection('usernames').doc(parsed.key).get();
    if (snap.exists) {
      await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key=${encodeURIComponent(FIREBASE_WEB_API_KEY)}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ requestType: 'PASSWORD_RESET', email: snap.data().email })
      });
    }
  } catch (error) {
    console.error('Password reset request failed:', error.message);
  }
  return res.json(generic);
});

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 16 * 1024 });
const rooms = new Map();
const clients = new Map();

function makeCode() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code;
  do { code = Array.from({ length: 6 }, () => alphabet[crypto.randomInt(alphabet.length)]).join(''); }
  while (rooms.has(code));
  return code;
}
function safeName(value) {
  if (typeof value !== 'string') return 'Player';
  const name = value.trim().replace(/[<>]/g, '').slice(0, 20);
  return name || 'Player';
}
function safeRoomName(value, visibility) {
  const name = typeof value === 'string' ? Array.from(value.trim().replace(/[<>\u0000-\u001f]/g, '')).slice(0, 12).join('') : '';
  return name || (visibility === 'public' ? 'Public Room' : 'Private Room');
}
function send(ws, data) {
  if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(data));
}
function publicPlayers(room) {
  return [...room.players.values()].map(p => ({ id: p.id, roomPlayerId: p.roomPlayerId, name: p.name, x: p.x, y: p.y, z: p.z, rotation: p.rotation, vehicleId: p.vehicleId || null, seat: p.seat || 0, health:p.health, alive:p.alive, weapon:p.weapon||null, ammo:p.ammo||0, reserveAmmo:p.reserveAmmo||0, reloading:!!p.reloading }));
}
function publicVehicle(v) {
  return { id:v.id, type:v.type || 'rx7', ownerId:v.ownerId, ownerName:v.ownerName, locked:!!v.locked, x:v.x, y:v.y, z:v.z, rotation:v.rotation, qx:v.qx||0, qy:v.qy||0, qz:v.qz||0, qw:Number.isFinite(v.qw)?v.qw:1, speed:v.speed, seats:[...v.seats.entries()].map(([seat,playerId])=>({seat,playerId})) };
}
function systemMessage(room, message, color='#38d66b') { broadcast(room,{type:'system_chat',text:message,color,at:Date.now()}); }
function vehicleKey(ownerId, type='rx7') { return `${ownerId}:${String(type).toLowerCase()}`; }
function vehicleForOwner(room, ownerId, type='rx7') { return room.vehicles.get(vehicleKey(ownerId,type)) || null; }
function ownerVehicleForTarget(room, ownerId, type='rx7') { return [...room.vehicles.values()].find(v=>v.ownerId===ownerId&&(v.type||'rx7')===type)||null; }
function playerByRoomId(room, roomPlayerId) { return [...room.players.values()].find(p=>p.roomPlayerId===roomPlayerId) || null; }


const WEAPON_RULES = {
  m4:      { label:'M4',      clip:30, damage:10, interval:100, range:100, zoom:true,  reloadMs:1600 },
  shotgun: { label:'SHOTGUN', clip:7,  damage:20, interval:700, range:10,  zoom:false, reloadMs:1900 },
  mp5:     { label:'MP5',     clip:25, damage:5,  interval:50,  range:50,  zoom:true,  reloadMs:1500 },
  deagle:  { label:'DEAGLE',  clip:7,  damage:20, interval:600, range:20,  zoom:false, reloadMs:1400 },
  awp:     { label:'AWP',     clip:10, damage:50, interval:1000,range:200, zoom:true,  reloadMs:2100 }
};
function publicCombatState(p) {
  return { id:p.id, health:p.health, alive:p.alive, weapon:p.weapon || null,
    ammo:p.ammo || 0, reserveAmmo:p.reserveAmmo || 0, reloading:!!p.reloading };
}
function broadcastCombatState(room, p) {
  broadcast(room, { type:'combat_state', player:publicCombatState(p) });
}
function clearPlayerReload(p) {
  if (p.reloadTimer) clearTimeout(p.reloadTimer);
  p.reloadTimer = null;
  p.reloading = false;
}
function equipWeapon(ws, room, player, weaponKey) {
  const key = String(weaponKey || '').toLowerCase();
  const rule = WEAPON_RULES[key];
  if (!rule) return send(ws, { type:'error', message:'Unknown weapon.' });
  if (player.weapon !== key) {
    clearPlayerReload(player);
    player.weapon = key;
    player.ammo = rule.clip;
    player.reserveAmmo = rule.clip * 3;
    player.lastShotAt = 0;
  } else if (player.ammo <= 0) {
    // Re-entering the same /cg command after the clip is empty grants three extra magazines.
    player.reserveAmmo += rule.clip * 3;
    reloadWeapon(ws, room, player);
  }
  send(ws, { type:'weapon_equipped', player:publicCombatState(player), weapon:rule });
  broadcast(room, { type:'player_weapon', player:publicCombatState(player) }, player.id);
}
function reloadWeapon(ws, room, player) {
  const rule = WEAPON_RULES[player.weapon];
  if (!rule || player.reloading || player.ammo >= rule.clip || player.reserveAmmo <= 0 || !player.alive) return;
  player.reloading = true;
  send(ws, { type:'combat_state', player:publicCombatState(player) });
  player.reloadTimer = setTimeout(() => {
    const currentRoom = rooms.get(player.roomCode);
    if (!currentRoom || !currentRoom.players.has(player.id)) return;
    const need = rule.clip - player.ammo;
    const take = Math.min(need, player.reserveAmmo);
    player.ammo += take;
    player.reserveAmmo -= take;
    player.reloading = false;
    player.reloadTimer = null;
    send(player.ws, { type:'combat_state', player:publicCombatState(player) });
  }, rule.reloadMs);
}
function handleWeaponFire(ws, room, shooter, targetRefs) {
  const rule = WEAPON_RULES[shooter.weapon];
  if (!rule || !shooter.alive || shooter.reloading || shooter.vehicleId) return;
  const now = Date.now();
  if (now - (shooter.lastShotAt || 0) < rule.interval - 4) return;
  if (shooter.ammo <= 0) {
    reloadWeapon(ws, room, shooter);
    return;
  }
  shooter.lastShotAt = now;
  shooter.ammo -= 1;
  const ids = Array.isArray(targetRefs) ? targetRefs.slice(0, shooter.weapon === 'shotgun' ? 4 : 1) : [targetRefs];
  const pelletHits = new Map();
  for (const id of ids) {
    const target = typeof id === 'string' ? room.players.get(id) : null;
    if (!target || target.id === shooter.id || !target.alive || target.vehicleId) continue;
    const distance = Math.hypot(shooter.x-target.x, shooter.y-target.y, shooter.z-target.z);
    if (distance > rule.range) continue;
    pelletHits.set(target.id, (pelletHits.get(target.id) || 0) + 1);
  }
  const hitIds = [];
  for (const [targetId, pellets] of pelletHits) {
    const target = room.players.get(targetId);
    if (!target || !target.alive) continue;
    target.health = Math.max(0, target.health - rule.damage * pellets);
    hitIds.push(targetId);
    if (target.health <= 0) {
      target.alive = false;
      clearPlayerReload(target);
      broadcast(room, { type:'player_died', playerId:target.id, by:shooter.id, health:0 });
      const deadId = target.id;
      setTimeout(() => {
        const liveRoom = rooms.get(room.code);
        const livePlayer = liveRoom && liveRoom.players.get(deadId);
        if (!livePlayer || livePlayer.alive) return;
        livePlayer.health = 100;
        livePlayer.alive = true;
        livePlayer.ammo = livePlayer.weapon && WEAPON_RULES[livePlayer.weapon] ? WEAPON_RULES[livePlayer.weapon].clip : 0;
        send(livePlayer.ws, { type:'player_respawn', player:publicCombatState(livePlayer) });
        broadcast(liveRoom, { type:'player_respawned', player:publicCombatState(livePlayer) }, deadId);
      }, 5000);
    } else {
      broadcast(room, { type:'player_damaged', playerId:target.id, health:target.health, by:shooter.id });
    }
  }
  send(ws, { type:'combat_state', player:publicCombatState(shooter) });
  broadcast(room, { type:'weapon_shot', shooterId:shooter.id, targetIds:hitIds,
    weapon:shooter.weapon, hit:hitIds.length>0, at:now }, shooter.id);
}

function ejectPlayer(room, vehicle, target, notify=true) {
  if(!target || target.vehicleId!==vehicle.id) return false;
  const seat=target.seat; vehicle.seats.delete(seat); target.vehicleId=null; target.seat=0;
  if(notify) send(target.ws,{type:'vehicle_exited',vehicleId:vehicle.id,seat,reason:'kicked'});
  if(seat===1&&vehicle.seats.size){const [nextSeat,nextId]=[...vehicle.seats.entries()].sort((a,b)=>a[0]-b[0])[0];vehicle.seats.delete(nextSeat);vehicle.seats.set(1,nextId);const next=room.players.get(nextId);if(next)next.seat=1;broadcast(room,{type:'vehicle_driver_changed',vehicle:publicVehicle(vehicle),driverId:nextId});}
  broadcastVehicle(room,vehicle); return true;
}
function broadcastVehicle(room, v, exceptId = null) { broadcast(room, { type:'vehicle_state', vehicle:publicVehicle(v) }, exceptId); }
function releaseVehicleSeat(room, player, notify=true) {
  if (!player || !player.vehicleId) return;
  const oldId=player.vehicleId, oldSeat=player.seat;
  const v=room.vehicles && room.vehicles.get(oldId);
  if (v) {
    v.seats.delete(oldSeat);
    // The vehicle belongs to its owner. If the owner disconnects/leaves the room,
    // remove the vehicle and place every occupant back into the world.
    if (player.id===v.ownerId && notify===false) {
      for (const [,pid] of v.seats) {
        const occupant=room.players.get(pid);
        if(occupant){occupant.vehicleId=null;occupant.seat=0;send(occupant.ws,{type:'vehicle_forced_exit',vehicleId:v.id,reason:'owner_left'});}
      }
      room.vehicles.delete(v.id);
      broadcast(room,{type:'vehicle_removed',vehicleId:v.id});
    } else {
      // A departing driver does not eject passengers. Promote the earliest
      // remaining seat occupant to the driver position.
      if(oldSeat===1 && v.seats.size){
        const [nextSeat,nextId]=[...v.seats.entries()].sort((a,b)=>a[0]-b[0])[0];
        v.seats.delete(nextSeat);v.seats.set(1,nextId);
        const nextDriver=room.players.get(nextId);if(nextDriver)nextDriver.seat=1;
        broadcast(room,{type:'vehicle_driver_changed',vehicle:publicVehicle(v),driverId:nextId});
      }
      broadcastVehicle(room,v);
    }
  }
  player.vehicleId=null; player.seat=0;
  if (notify) send(player.ws,{type:'vehicle_exited',vehicleId:oldId,seat:oldSeat});
}

function publicRoomList() {
  return [...rooms.values()]
    .filter(room => room.visibility === 'public' && room.players.size > 0)
    .map(room => ({ code: room.code, name: room.name, players: room.players.size, maxPlayers: MAX_PLAYERS }));
}
function sendPublicRoomList(ws) { send(ws, { type: 'public_rooms', rooms: publicRoomList() }); }
function notifyPublicRoomList() {
  const payload = { type: 'room_list_changed' };
  for (const [ws, client] of clients) if (client.authenticated) send(ws, payload);
}
function broadcast(room, data, exceptId = null) {
  for (const [id, player] of room.players) if (id !== exceptId) send(player.ws, data);
}
function leaveRoom(ws) {
  const client = clients.get(ws);
  if (!client || !client.roomCode) return;
  const room = rooms.get(client.roomCode);
  if (room) {
    const leaving=room.players.get(client.id);
    if (leaving) { clearPlayerReload(leaving); releaseVehicleSeat(room, leaving, false); }
    // A car is owned by its creator-target player and is removed when that owner leaves.
    for(const [vehicleId,v] of [...room.vehicles]){if(v.ownerId===client.id){for(const pid of v.seats.values()){const occupant=room.players.get(pid);if(occupant){occupant.vehicleId=null;occupant.seat=0;send(occupant.ws,{type:'vehicle_forced_exit',vehicleId:v.id,reason:'owner_left'});}}room.vehicles.delete(vehicleId);broadcast(room,{type:'vehicle_removed',vehicleId});}}
    room.players.delete(client.id);
    broadcast(room, { type: 'player_left', playerId: client.id });
    if (room.players.size === 0) rooms.delete(room.code);
    if (room.visibility === 'public') notifyPublicRoomList();
  }
  client.roomCode = null;
}
function enterRoom(ws, code) {
  const client = clients.get(ws);
  if (!client || !client.authenticated) return send(ws, { type: 'error', message: 'Please authenticate first.' });
  const room = rooms.get(code);
  if (!room) return send(ws, { type: 'error', message: 'Room not found.' });
  if (room.players.size >= MAX_PLAYERS) return send(ws, { type: 'error', message: 'Room is full (8 players maximum).' });
  leaveRoom(ws);
  const player = { id: client.id, uid: client.uid, roomPlayerId: room.nextPlayerNumber++, name: safeName(client.username), ws, x: 0, y: 0, z: 0, rotation: 0, vehicleId:null, seat:0, health:100, alive:true, weapon:null, ammo:0, reserveAmmo:0, reloading:false, reloadTimer:null, lastShotAt:0, roomCode:code };
  room.players.set(client.id, player);
  client.roomCode = code;
  send(ws, { type: 'joined', roomCode: code, roomName: room.name, visibility: room.visibility, playerId: client.id, roomPlayerId: player.roomPlayerId, players: publicPlayers(room) });
  broadcast(room, { type: 'player_joined', player: { id: player.id, roomPlayerId: player.roomPlayerId, name: player.name, x: 0, y: 0, z: 0, rotation: 0, health:player.health, alive:player.alive, weapon:player.weapon, ammo:player.ammo, reserveAmmo:player.reserveAmmo } }, client.id);
  if (room.visibility === 'public') notifyPublicRoomList();
}

wss.on('connection', ws => {
  const id = crypto.randomUUID();
  clients.set(ws, { id, roomCode: null, isAlive: true, authenticated: false, uid: null, username: null });
  send(ws, { type: 'connected', playerId: id, authRequired: true });
  const authTimeout = setTimeout(() => {
    const client = clients.get(ws);
    if (client && !client.authenticated) ws.close(4401, 'Authentication required');
  }, 12000);

  ws.on('pong', () => { const client = clients.get(ws); if (client) client.isAlive = true; });
  ws.on('message', async raw => {
    let msg;
    try { msg = JSON.parse(raw.toString()); }
    catch { return send(ws, { type: 'error', message: 'Invalid JSON.' }); }
    if (!msg || typeof msg.type !== 'string') return send(ws, { type: 'error', message: 'Message type is required.' });

    const client = clients.get(ws);
    if (msg.type === 'authenticate') {
      if (!client || client.authenticated) return send(ws, { type: 'error', message: 'Authentication already completed or unavailable.' });
      try {
        if (!firebaseReady || !db) throw new Error('Authentication service unavailable');
        const decoded = await admin.auth().verifyIdToken(String(msg.idToken || ''), true);
        if (decoded.email_verified !== true) throw new Error('Email not verified');
        const userSnap = await db.collection('users').doc(decoded.uid).get();
        if (!userSnap.exists || typeof userSnap.data().username !== 'string' || !userSnap.data().username.trim()) {
          throw new Error('Profile missing or invalid');
        }
        // One active game connection per Firebase account. This prevents one
        // account appearing several times in the same room after reconnects/tabs.
        for (const [otherWs, otherClient] of clients) {
          if (otherWs !== ws && otherClient.authenticated && otherClient.uid === decoded.uid) {
            leaveRoom(otherWs);
            send(otherWs, { type: 'session_replaced', message: 'This account connected from another session.' });
            clients.delete(otherWs);
            try { otherWs.close(4001, 'Session replaced'); } catch (_) {}
          }
        }
        client.authenticated = true;
        client.uid = decoded.uid;
        client.username = userSnap.data().username;
        clearTimeout(authTimeout);
        return send(ws, { type: 'authenticated', username: client.username });
      } catch (_error) {
        return send(ws, { type: 'error', message: 'Authentication failed.' });
      }
    }
    if (!client || !client.authenticated) return send(ws, { type: 'error', message: 'Please authenticate first.' });

    if (msg.type === 'create_room') {
      leaveRoom(ws);
      const visibility = msg.visibility === 'public' ? 'public' : 'private';
      const code = makeCode();
      rooms.set(code, { code, visibility, name: safeRoomName(msg.name, visibility), creatorId: client.id, nextPlayerNumber: 1, players: new Map(), vehicles: new Map() });
      enterRoom(ws, code);
      return;
    }
    if (msg.type === 'list_public_rooms') {
      sendPublicRoomList(ws);
      return;
    }
    if (msg.type === 'join_room') {
      const code = typeof msg.code === 'string' ? msg.code.trim().toUpperCase() : '';
      if (!/^[A-HJ-NP-Z2-9]{6}$/.test(code)) return send(ws, { type: 'error', message: 'Room code must be 6 characters.' });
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
      const n = value => Number.isFinite(value) ? Math.max(-10000, Math.min(10000, value)) : 0;
      if (!player.vehicleId) {
        const nx=n(msg.x), nz=n(msg.z);
        // Server-authoritative player/player and player/vehicle separation.
        const blockedByPlayer=[...room.players.values()].some(other=>other.id!==player.id&&!other.vehicleId&&Math.hypot(nx-other.x,nz-other.z)<0.78);
        const blockedByVehicle=[...room.vehicles.values()].some(v=>Math.hypot(nx-v.x,nz-v.z)<1.72);
        if(!blockedByPlayer&&!blockedByVehicle){player.x=nx;player.y=n(msg.y);player.z=nz;}
        player.rotation=n(msg.rotation);
      }
      broadcast(room, { type: 'player_moved', player: { id: player.id, roomPlayerId: player.roomPlayerId, name: player.name, x: player.x, y: player.y, z: player.z, rotation: player.rotation, vehicleId:player.vehicleId||null, seat:player.seat||0 } }, client.id);
      return;
    }

    if (msg.type === 'weapon_equip') {
      const room = client.roomCode && rooms.get(client.roomCode);
      const player = room && room.players.get(client.id);
      if (!room || !player) return send(ws, { type:'error', message:'Join a room first.' });
      equipWeapon(ws, room, player, msg.weapon);
      return;
    }
    if (msg.type === 'weapon_fire') {
      const room = client.roomCode && rooms.get(client.roomCode);
      const player = room && room.players.get(client.id);
      if (!room || !player) return;
      handleWeaponFire(ws, room, player, msg.targetIds || msg.targetId);
      return;
    }
    if (msg.type === 'weapon_reload') {
      const room = client.roomCode && rooms.get(client.roomCode);
      const player = room && room.players.get(client.id);
      if (room && player) reloadWeapon(ws, room, player);
      return;
    }

    if (msg.type === 'vehicle_enter') {
      const room=client.roomCode && rooms.get(client.roomCode); const player=room && room.players.get(client.id);
      if(!player)return send(ws,{type:'error',message:'Join a room first.'});
      if(player.vehicleId)return send(ws,{type:'error',message:'You are already seated.'});
      const vehicleId=typeof msg.vehicleId==='string'?msg.vehicleId:'';const v=room.vehicles.get(vehicleId);
      if(!v)return send(ws,{type:'error',message:'Vehicle not found.'});
      if(v.locked)return send(ws,{type:'error',message:'This vehicle is locked.'});
      const distance=Math.hypot(player.x-v.x,player.z-v.z);if(distance>8)return send(ws,{type:'error',message:'Move closer to the vehicle first.'});
      const seat=[1,2,3,4].find(n=>!v.seats.has(n));
      if(!seat)return send(ws,{type:'error',message:'This vehicle is full.'});
      if(v.seats.size>=4)return send(ws,{type:'error',message:'This vehicle is full.'});
      v.seats.set(seat,player.id);player.vehicleId=v.id;player.seat=seat;
      const packet={type:seat===1?'vehicle_driver_seated':'vehicle_seated',vehicle:publicVehicle(v),seat};
      send(ws,packet);broadcastVehicle(room,v);return;
    }
    if (msg.type === 'vehicle_exit') {
      const room=client.roomCode && rooms.get(client.roomCode); const player=room && room.players.get(client.id);
      if(player)releaseVehicleSeat(room,player,true);
      return;
    }
    if (msg.type === 'vehicle_state') {
      const room=client.roomCode && rooms.get(client.roomCode); const player=room && room.players.get(client.id);
      if(!room||!player||!player.vehicleId||player.seat!==1)return;
      const vehicle=room.vehicles.get(player.vehicleId);if(!vehicle)return;
      const n=(v,limit=10000)=>Number.isFinite(v)?Math.max(-limit,Math.min(limit,v)):0;
      const nx=n(msg.x),nz=n(msg.z);
      // Server-authoritative vehicle/vehicle and vehicle/unseated-player collision guard.
      const blockedByVehicle=[...room.vehicles.values()].some(other=>other.id!==vehicle.id&&Math.hypot(nx-other.x,nz-other.z)<2.55);
      const blockedByPlayer=[...room.players.values()].some(other=>other.id!==player.id&&!other.vehicleId&&Math.hypot(nx-other.x,nz-other.z)<1.62);
      if(blockedByVehicle||blockedByPlayer){
        // Reject penetration and keep the last valid transform; clients receive the corrected state.
        broadcastVehicle(room,vehicle);return;
      }
      vehicle.x=nx;vehicle.y=n(msg.y);vehicle.z=nz;vehicle.rotation=n(msg.rotation,Math.PI*100);vehicle.qx=n(msg.qx,1);vehicle.qy=n(msg.qy,1);vehicle.qz=n(msg.qz,1);vehicle.qw=n(msg.qw,1);vehicle.speed=n(msg.speed,(vehicle.type==='rx7'?280:180)/3.6);
      broadcastVehicle(room,vehicle,player.id);return;
    }
    if (msg.type === 'vehicle_command') {
      const room=client.roomCode && rooms.get(client.roomCode); const actor=room && room.players.get(client.id);
      if(!room||!actor)return;
      const parts=String(msg.command||'').trim().split(/\s+/);
      const cmd=(parts[0]||'').toLowerCase();
      const kind=(parts[1]||'').toLowerCase();
      const validKind=k=>k==='rx7'||k==='rx7';
      const ownerVehicle=(k)=>[...room.vehicles.values()].find(v=>v.ownerId===actor.id&&(v.type||'rx7')===k)||null;
      const adminUser=await isAdmin(client);
      const targetById=()=>/^\d+$/.test(parts[2]||'')?playerByRoomId(room,Number(parts[2])):null;
      const grant=async(target,k)=>{
        if(!db||!target||!target.uid)return send(ws,{type:'error',message:'Player ID not found or profile unavailable.'});
        await db.collection('users').doc(target.uid).set({ownedVehicles:admin.firestore.FieldValue.arrayUnion(k)},{merge:true});
        send(ws,{type:'system_chat',text:k.toUpperCase()+' ownership saved permanently for '+target.name,color:'#38d66b',at:Date.now()});
      };
      const removeSpawn=(v,reason='vehicle_hidden')=>{
        for(const pid of v.seats.values()){
          const occupant=room.players.get(pid);
          if(occupant){const seat=occupant.seat;occupant.vehicleId=null;occupant.seat=0;send(occupant.ws,{type:'vehicle_forced_exit',vehicleId:v.id,seat,reason});}
        }
        room.vehicles.delete(v.id);broadcast(room,{type:'vehicle_removed',vehicleId:v.id});
      };
      if(cmd==='/give'){
        if(!adminUser)return send(ws,{type:'error',message:'Only the verified AqaPesar account can grant vehicles.'});
        if(parts.length!==3||!validKind(kind)||!/^\d+$/.test(parts[2]))return send(ws,{type:'error',message:'Usage: /give 206 (id) or /give rx7 (id)'});
        const target=targetById(); if(!target)return send(ws,{type:'error',message:'Player ID not found.'});
        await grant(target,kind);return;
      }
      if(cmd==='/spn'){
        if(parts.length!==2||!validKind(kind))return send(ws,{type:'error',message:'Usage: /spn 206 or /spn rx7'});
        if(!db||!actor.uid)return send(ws,{type:'error',message:'Firestore is unavailable.'});
        const profile=await db.collection('users').doc(actor.uid).get();
        const owned=profile.exists&&(profile.data().ownedVehicles||[]).includes(kind);
        if(!owned)return send(ws,{type:'error',message:'You do not own this vehicle. Ask AqaPesar to grant one.'});
        if(ownerVehicle(kind))return send(ws,{type:'error',message:'You already have this vehicle spawned in this room.'});
        const vehicle={id:actor.id+':'+kind,type:kind,ownerId:actor.id,ownerName:actor.name,locked:false,seats:new Map(),x:actor.x+1.8,y:actor.y,z:actor.z+1.8,rotation:actor.rotation||0,qx:0,qy:Math.sin(((actor.rotation||0)-Math.PI)/2),qz:0,qw:Math.cos(((actor.rotation||0)-Math.PI)/2),speed:0};
        room.vehicles.set(vehicle.id,vehicle);broadcastVehicle(room,vehicle);systemMessage(room,'Your '+kind.toUpperCase()+' has been spawned.','#38d66b');return;
      }
      if(cmd==='/dspn'){
        if(parts.length!==2||!validKind(kind))return send(ws,{type:'error',message:'Usage: /dspn 206 or /dspn rx7'});
        const v=ownerVehicle(kind);if(!v)return send(ws,{type:'error',message:'Your vehicle is not spawned.'});
        removeSpawn(v,'vehicle_hidden');systemMessage(room,'Your '+kind.toUpperCase()+' has been hidden. Ownership was kept.','#38d66b');return;
      }
      if(cmd==='/dt'){
        if(!adminUser)return send(ws,{type:'error',message:'Only the verified AqaPesar account can revoke vehicle ownership.'});
        if(parts.length!==3||!validKind(kind)||!/^[0-9]+$/.test(parts[2]))return send(ws,{type:'error',message:'Usage: /dt 206 (id) or /dt rx7 (id)'});
        const target=targetById();if(!target||!target.uid)return send(ws,{type:'error',message:'Player ID not found.'});
        if(db)await db.collection('users').doc(target.uid).set({ownedVehicles:admin.firestore.FieldValue.arrayRemove(kind)},{merge:true});
        const v=ownerVehicleForTarget(room,target.id,kind);if(v)removeSpawn(v,'vehicle_deleted');
        systemMessage(room,'You revoked '+kind.toUpperCase()+' ownership from '+target.name,'#38d66b');return;
      }
      if(cmd==='/lk'||cmd==='/unlk'){
        if(parts.length!==2||!validKind(kind))return send(ws,{type:'error',message:'Usage: /lk rx7, /unlk rx7 or /unlk 206'});
        const v=ownerVehicle(kind);if(!v)return send(ws,{type:'error',message:'You do not have this vehicle spawned.'});
        v.locked=cmd==='/lk';broadcastVehicle(room,v);systemMessage(room,cmd==='/lk'?'You locked your '+kind.toUpperCase():'You unlocked your '+kind.toUpperCase(),'#38d66b');return;
      }
      if(cmd==='/ejt'){
        if(parts.length!==2||!/^[0-9]+$/.test(parts[1]))return send(ws,{type:'error',message:'Usage: /ejt (id)'});
        const v=ownerVehicle('rx7')||ownerVehicle('rx7');if(!v)return send(ws,{type:'error',message:'You do not own a spawned vehicle.'});
        const target=playerByRoomId(room,Number(parts[1]));if(!target||target.vehicleId!==v.id)return send(ws,{type:'error',message:'That player is not in your vehicle.'});
        if(!ejectPlayer(room,v,target,true))return send(ws,{type:'error',message:'Could not eject that player.'});
        systemMessage(room,'You kicked out '+target.name+' of your vehicle','#38d66b');return;
      }
      if(cmd==='/im'){
        if(!adminUser)return send(ws,{type:'error',message:'This command is only available to the verified AqaPesar account.'});
        if(parts.length!==2||!/^\d+(?:\.\d{1,2})?$/.test(parts[1]))return send(ws,{type:'error',message:'Usage: /im (amount)'});
        const amount=Number(parts[1]);if(!Number.isFinite(amount)||amount<=0||amount>100000000)return send(ws,{type:'error',message:'Invalid amount.'});
        send(ws,{type:'admin_im',amount});return;
      }
      return send(ws,{type:'error',message:'Unknown vehicle command.'});
    }
    if (msg.type === 'chat') {
      const room = client.roomCode && rooms.get(client.roomCode);
      const player = room && room.players.get(client.id);
      if (!player) return;
      const text = typeof msg.text === 'string' ? msg.text.trim().slice(0, 240) : '';
      if (text) broadcast(room, { type: 'chat', playerId: player.id, name: player.name, text, at: Date.now() });
      return;
    }
    send(ws, { type: 'error', message: 'Unknown message type.' });
  });

  ws.on('close', () => { clearTimeout(authTimeout); leaveRoom(ws); clients.delete(ws); });
  ws.on('error', () => { clearTimeout(authTimeout); leaveRoom(ws); clients.delete(ws); });
});

const heartbeat = setInterval(() => {
  for (const ws of wss.clients) {
    const client = clients.get(ws);
    if (!client || client.isAlive === false) { ws.terminate(); continue; }
    client.isAlive = false;
    ws.ping();
  }
}, 30000);

server.listen(PORT, '0.0.0.0', () => console.log(`MONO LIFE server listening on port ${PORT}`));
process.on('SIGTERM', () => {
  clearInterval(heartbeat);
  server.close(() => process.exit(0));
});
