const express = require("express");
const http = require("http");
const { WebSocketServer, WebSocket } = require("ws");
const crypto = require("crypto");
const admin = require("firebase-admin");
const fs = require("fs");

const PORT = process.env.PORT || 3000;
const MAX_PLAYERS = 8;
const app = express();
app.disable("x-powered-by");
let db = null;
let firebaseReady = false;

try {
  const serviceAccountPath = "/etc/secrets/firebase-service-account.json";

  const serviceAccount = JSON.parse(
    fs.readFileSync(serviceAccountPath, "utf8")
  );

  admin.initializeApp({
    credential: admin.credential.cert(serviceAccount)
  });

  db = admin.firestore();
  firebaseReady = true;

  console.log("Firebase connected successfully.");
} catch (error) {
  console.error("Firebase connection failed:", error.message);
}
app.get("/", (_req, res) => res.status(200).send("MONO LIFE server is running."));
app.get("/health", (_req, res) => {
  res.json({
    ok: true,
    game: "MONO LIFE",
    firebase: firebaseReady
  });
});

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: "/ws", maxPayload: 16 * 1024 });
const rooms = new Map();
const clients = new Map();

function makeCode() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let code;
  do {
    code = Array.from({ length: 6 }, () => alphabet[crypto.randomInt(alphabet.length)]).join("");
  } while (rooms.has(code));
  return code;
}

function safeName(value) {
  if (typeof value !== "string") return "Player";
  const name = value.trim().replace(/[<>]/g, "").slice(0, 18);
  return name || "Player";
}

function send(ws, data) {
  if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(data));
}

function publicPlayers(room) {
  return [...room.players.values()].map(p => ({
    id: p.id, name: p.name, x: p.x, y: p.y, z: p.z, rotation: p.rotation
  }));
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
    room.players.delete(client.id);
    broadcast(room, { type: "player_left", playerId: client.id });
    if (room.players.size === 0) rooms.delete(room.code);
  }
  client.roomCode = null;
}

function enterRoom(ws, code, name) {
  const client = clients.get(ws);
  if (!client) return;
  const room = rooms.get(code);
  if (!room) return send(ws, { type: "error", message: "Room not found." });
  if (room.players.size >= MAX_PLAYERS) return send(ws, { type: "error", message: "Room is full (8 players maximum)." });

  leaveRoom(ws);
  const player = {
    id: client.id, name: safeName(name), ws,
    x: 0, y: 0, z: 0, rotation: 0
  };
  room.players.set(client.id, player);
  client.roomCode = code;
  send(ws, { type: "joined", roomCode: code, playerId: client.id, players: publicPlayers(room) });
  broadcast(room, { type: "player_joined", player: {
    id: player.id, name: player.name, x: player.x, y: player.y, z: player.z, rotation: player.rotation
  } }, client.id);
}

wss.on("connection", (ws) => {
  const id = crypto.randomUUID();
  clients.set(ws, { id, roomCode: null, isAlive: true });
  send(ws, { type: "connected", playerId: id });

  ws.on("pong", () => {
    const client = clients.get(ws);
    if (client) client.isAlive = true;
  });

  ws.on("message", (raw) => {
    let msg;
    try { msg = JSON.parse(raw.toString()); }
    catch { return send(ws, { type: "error", message: "Invalid JSON." }); }

    if (!msg || typeof msg.type !== "string") {
      return send(ws, { type: "error", message: "Message type is required." });
    }

    if (msg.type === "create_room") {
      leaveRoom(ws);
      const code = makeCode();
      rooms.set(code, { code, players: new Map() });
      enterRoom(ws, code, msg.name);
      return;
    }

    if (msg.type === "join_room") {
      const code = typeof msg.code === "string" ? msg.code.trim().toUpperCase() : "";
      if (!/^[A-HJ-NP-Z2-9]{6}$/.test(code)) {
        return send(ws, { type: "error", message: "Room code must be 6 characters." });
      }
      return enterRoom(ws, code, msg.name);
    }

    if (msg.type === "leave_room") {
      leaveRoom(ws);
      return send(ws, { type: "left_room" });
    }

    if (msg.type === "move") {
      const client = clients.get(ws);
      const room = client && client.roomCode && rooms.get(client.roomCode);
      const player = room && room.players.get(client.id);
      if (!player) return;
      const n = v => Number.isFinite(v) ? Math.max(-10000, Math.min(10000, v)) : 0;
      player.x = n(msg.x);
      player.y = n(msg.y);
      player.z = n(msg.z);
      player.rotation = n(msg.rotation);
      broadcast(room, {
        type: "player_moved",
        player: { id: player.id, x: player.x, y: player.y, z: player.z, rotation: player.rotation }
      }, client.id);
      return;
    }

    if (msg.type === "chat") {
      const client = clients.get(ws);
      const room = client && client.roomCode && rooms.get(client.roomCode);
      const player = room && room.players.get(client.id);
      if (!player) return;
      const text = typeof msg.text === "string" ? msg.text.trim().slice(0, 240) : "";
      if (text) broadcast(room, { type: "chat", playerId: player.id, name: player.name, text, at: Date.now() });
      return;
    }

    send(ws, { type: "error", message: "Unknown message type." });
  });

  ws.on("close", () => {
    leaveRoom(ws);
    clients.delete(ws);
  });
  ws.on("error", () => {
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

server.listen(PORT, "0.0.0.0", () => {
  console.log(`MONO LIFE server listening on port ${PORT}`);
});

process.on("SIGTERM", () => {
  clearInterval(heartbeat);
  server.close(() => process.exit(0));
});
