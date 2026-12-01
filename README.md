# MONO LIFE — starter multiplayer server

This is the first networking foundation, not the complete game.

## Deploy on Render
1. Upload these files to a GitHub repository.
2. In Render choose **New + → Web Service** and connect that repository.
3. Runtime: **Node**.
4. Build command: `npm install`
5. Start command: `npm start`
6. Create the service. Render supplies the `PORT` environment variable.

After deployment, test `https://YOUR-SERVICE.onrender.com/health`.
The WebSocket address for the game client is:
`wss://YOUR-SERVICE.onrender.com/ws`

## WebSocket messages

Send JSON messages:
- Create room: `{"type":"create_room","name":"Player"}`
- Join room: `{"type":"join_room","code":"ABC234","name":"Player"}`
- Move: `{"type":"move","x":1,"y":0,"z":2,"rotation":0}`
- Chat: `{"type":"chat","text":"Hello!"}`
- Leave: `{"type":"leave_room"}`

The server replies with events such as `connected`, `joined`, `player_joined`,
`player_left`, `player_moved`, `chat`, and `error`.

## Important next steps
- Add proper account registration/login and password hashing before public release.
- Add persistent database storage for player inventory, money, homes and vehicles.
- Add server-authoritative gameplay validation, rate limits and moderation.
- Use HTTPS/WSS only in production.
- Do not put database service-role keys or secrets in the game client.
