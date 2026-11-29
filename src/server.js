const http = require("http");
const dgram = require("dgram");
const fs = require("fs");
const path = require("path");
const os = require("os");
const crypto = require("crypto");
const { WebSocketServer } = require("ws");
const { AneesDatabase } = require("./db");

function getLocalIPv4s() {
  const ips = [];
  const nets = os.networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const net of nets[name] || []) {
      if (net.family === "IPv4" && !net.internal) ips.push(net.address);
    }
  }
  return ips;
}

function createAneesServer({
  port = Number(process.env.PORT || 3000),
  dbPath = path.join(process.env.DATA_DIR || path.join(__dirname, "..", "data"), "anees_whatsapp.db"),
  uploadsDir = path.join(process.env.DATA_DIR || path.join(__dirname, "..", "data"), "uploads"),
  publicDir = path.join(__dirname, "..", "public"),
  schedulerIntervalMs = 2000,
  enableUdpDiscovery = false
} = {}) {
  fs.mkdirSync(uploadsDir, { recursive: true });
  const db = new AneesDatabase(dbPath);

  // userId -> Set<WebSocket>
  const onlineSockets = new Map();

  function isUserOnline(userId) {
    const s = onlineSockets.get(userId);
    return !!(s && s.size > 0);
  }

  function sendToUser(userId, payload) {
    const sockets = onlineSockets.get(userId);
    if (!sockets || sockets.size === 0) return false;
    const raw = JSON.stringify(payload);
    let delivered = false;
    for (const ws of sockets) {
      if (ws.readyState === 1) {
        ws.send(raw);
        delivered = true;
      }
    }
    return delivered;
  }

  function broadcastToChat(chatId, payload, excludeUserId = null) {
    const members = db.getChatMembers(chatId);
    let deliveredToPeer = false;
    for (const m of members) {
      if (excludeUserId && m.user_id === excludeUserId) continue;
      if (sendToUser(m.user_id, payload)) {
        if (m.user_id !== payload.message?.sender_id) deliveredToPeer = true;
      }
    }
    return deliveredToPeer;
  }

  function broadcastAllOnline(payload) {
    const raw = JSON.stringify(payload);
    for (const sockets of onlineSockets.values()) {
      for (const ws of sockets) {
        if (ws.readyState === 1) ws.send(raw);
      }
    }
  }

  // --- HTTP Helpers ---
  function sendJson(res, status, data) {
    const body = JSON.stringify(data);
    res.writeHead(status, {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, X-File-Name, X-File-Mime",
      "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS"
    });
    res.end(body);
  }

  function readJsonBody(req, maxBytes = 15 * 1024 * 1024) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      req.on("data", chunk => {
        total += chunk.length;
        if (total > maxBytes) {
          reject(new Error("Payload too large"));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on("end", () => {
        try {
          const text = Buffer.concat(chunks).toString("utf8").trim();
          resolve(text ? JSON.parse(text) : {});
        } catch {
          reject(new Error("Invalid JSON"));
        }
      });
      req.on("error", reject);
    });
  }

  function readRawBody(req, maxBytes = 25 * 1024 * 1024) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      req.on("data", chunk => {
        total += chunk.length;
        if (total > maxBytes) {
          reject(new Error("File too large"));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on("end", () => resolve(Buffer.concat(chunks)));
      req.on("error", reject);
    });
  }

  function authenticate(req) {
    const auth = req.headers.authorization || "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : null;
    if (!token) return null;
    const sess = db.getSession(token);
    if (!sess) return null;
    return { token, session: sess, user: db.getUserPublic(sess.user_id) };
  }

  const MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".m4a": "audio/mp4",
    ".ogg": "audio/ogg",
    ".webm": "audio/webm",
    ".mp3": "audio/mpeg",
    ".mp4": "video/mp4",
    ".pdf": "application/pdf"
  };

  const server = http.createServer(async (req, res) => {
    try {
      if (req.method === "OPTIONS") {
        res.writeHead(204, {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Headers": "Content-Type, Authorization, X-File-Name, X-File-Mime",
          "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS"
        });
        return res.end();
      }

      const urlObj = new URL(req.url, `http://${req.headers.host || "localhost"}`);
      const pathname = urlObj.pathname;

      // Health & Server Info
      if (req.method === "GET" && pathname === "/api/health") {
        return sendJson(res, 200, {
          ok: true,
          app: "Anees WhatsApp Server",
          version: "2.1.0",
          time: Date.now(),
          ips: getLocalIPv4s()
        });
      }

      // --- WhatsApp-Style Phone OTP Verification Endpoints ---
      if (req.method === "POST" && pathname === "/api/auth/request-otp") {
        const body = await readJsonBody(req);
        if (!body.phone || String(body.phone).replace(/[^0-9]/g, "").length < 6) {
          return sendJson(res, 400, { error: "يرجى إدخال رقم هاتف صحيح" });
        }
        const otp = db.createOtp(body.phone);
        console.log(`[OTP] Phone ${otp.phone} -> Verification Code: ${otp.code}`);
        return sendJson(res, 200, {
          ok: true,
          phone: otp.phone,
          expiresInSec: 300,
          demoOtp: otp.code // Returned for graduation project / testing without paid SMS gateway
        });
      }

      if (req.method === "POST" && pathname === "/api/auth/verify-otp") {
        const body = await readJsonBody(req);
        if (!body.phone || !body.code) {
          return sendJson(res, 400, { error: "يرجى إدخال رقم الهاتف ورمز التحقق" });
        }
        const check = db.verifyOtp(body.phone, body.code);
        if (check.error) return sendJson(res, 400, check);

        const existing = db.findUserByIdentifier(check.phone);
        if (existing) {
          db.consumeVerifiedOtp(check.phone, check.verifiedToken);
          if (body.publicKey) db.updateUserProfile(existing.id, { publicKey: body.publicKey });
          const session = db.createSession(existing.id, body.deviceName || "Android Phone", body.deviceType || "android");
          return sendJson(res, 200, {
            ok: true,
            isNewUser: false,
            token: session.token,
            user: db.getUserPublic(existing.id)
          });
        }
        return sendJson(res, 200, {
          ok: true,
          isNewUser: true,
          phone: check.phone,
          verifiedToken: check.verifiedToken
        });
      }

      if (req.method === "POST" && pathname === "/api/auth/complete-profile") {
        const body = await readJsonBody(req);
        if (!body.phone || !body.verifiedToken || !body.displayName) {
          return sendJson(res, 400, { error: "بيانات إكمال الملف الشخصي غير مكتملة" });
        }
        if (!db.consumeVerifiedOtp(body.phone, body.verifiedToken)) {
          return sendJson(res, 401, { error: "انتهت جلسة التحقق، أعد التحقق من رقم الهاتف" });
        }
        const cleanDigits = String(body.phone).replace(/[^0-9]/g, "");
        let uname = (body.username || ("u" + cleanDigits)).toLowerCase().replace(/[^a-z0-9_]/g, "");
        if (db.findUserByIdentifier(uname)) uname = uname + "_" + crypto.randomBytes(2).toString("hex");
        const user = db.createUser({
          phone: body.phone,
          username: uname,
          displayName: body.displayName,
          about: body.about || "أستخدم Anees WhatsApp",
          avatarUrl: body.avatarUrl || "",
          password: body.password || crypto.randomBytes(12).toString("hex"),
          publicKey: body.publicKey || ""
        });
        const session = db.createSession(user.id, body.deviceName || "Android Phone", body.deviceType || "android");
        return sendJson(res, 201, { ok: true, token: session.token, user });
      }

      // --- Auth Endpoints ---
      if (req.method === "POST" && pathname === "/api/auth/register") {
        const body = await readJsonBody(req);
        if (!body.phone || !body.displayName || !body.password) {
          return sendJson(res, 400, { error: "يرجى إدخال رقم الهاتف والاسم وكلمة المرور" });
        }
        const username = (body.username || body.phone.replace(/[^a-zA-Z0-9]/g, "")).toLowerCase();
        if (db.findUserByIdentifier(body.phone) || db.findUserByIdentifier(username)) {
          return sendJson(res, 409, { error: "رقم الهاتف أو اسم المستخدم مسجّل مسبقاً" });
        }
        const user = db.createUser({
          phone: body.phone,
          username,
          displayName: body.displayName,
          password: body.password,
          publicKey: body.publicKey || ""
        });
        const session = db.createSession(user.id, body.deviceName || "Android Phone", body.deviceType || "android");
        return sendJson(res, 201, { token: session.token, user });
      }

      if (req.method === "POST" && pathname === "/api/auth/login") {
        const body = await readJsonBody(req);
        if (!body.identifier || !body.password) {
          return sendJson(res, 400, { error: "يرجى إدخال رقم الهاتف/اسم المستخدم وكلمة المرور" });
        }
        const userRow = db.findUserByIdentifier(body.identifier);
        if (!userRow || !db.verifyPassword(body.password, userRow.password_hash)) {
          return sendJson(res, 401, { error: "بيانات الدخول غير صحيحة" });
        }
        if (body.publicKey) {
          db.updateUserProfile(userRow.id, { publicKey: body.publicKey });
        }
        const session = db.createSession(userRow.id, body.deviceName || "Android Phone", body.deviceType || "android");
        return sendJson(res, 200, { token: session.token, user: db.getUserPublic(userRow.id) });
      }

      // --- Companion Pairing (No auth needed to request/poll code) ---
      if (req.method === "POST" && pathname === "/api/pairing/request") {
        const body = await readJsonBody(req);
        const pair = db.createPairingCode(body.deviceName || "Web Companion");
        return sendJson(res, 200, pair);
      }

      if (req.method === "GET" && pathname.startsWith("/api/pairing/status/")) {
        const code = decodeURIComponent(pathname.slice("/api/pairing/status/".length));
        return sendJson(res, 200, db.checkPairingCode(code));
      }

      // --- Serve Uploaded Media ---
      if (req.method === "GET" && pathname.startsWith("/uploads/")) {
        const fname = path.basename(pathname.slice("/uploads/".length));
        const fpath = path.join(uploadsDir, fname);
        if (!fs.existsSync(fpath)) return sendJson(res, 404, { error: "الملف غير موجود" });
        const ext = path.extname(fname).toLowerCase();
        res.writeHead(200, {
          "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
          "Access-Control-Allow-Origin": "*",
          "Cache-Control": "public, max-age=86400"
        });
        return fs.createReadStream(fpath).pipe(res);
      }

      // --- Authenticated API Routes ---
      if (pathname.startsWith("/api/")) {
        const auth = authenticate(req);
        if (!auth) return sendJson(res, 401, { error: "غير مصرّح — يرجى تسجيل الدخول" });
        const me = auth.user;

        if (req.method === "GET" && pathname === "/api/me") {
          return sendJson(res, 200, { user: me, sessions: db.listSessions(me.id) });
        }

        if (req.method === "PATCH" && pathname === "/api/me") {
          const body = await readJsonBody(req);
          const updated = db.updateUserProfile(me.id, body);
          return sendJson(res, 200, { user: updated });
        }

        if (req.method === "GET" && pathname === "/api/sessions") {
          return sendJson(res, 200, { sessions: db.listSessions(me.id), currentToken: auth.token });
        }

        if (req.method === "DELETE" && pathname.startsWith("/api/sessions/")) {
          const tok = decodeURIComponent(pathname.slice("/api/sessions/".length));
          db.revokeSession(me.id, tok);
          return sendJson(res, 200, { ok: true });
        }

        if (req.method === "POST" && pathname === "/api/pairing/approve") {
          const body = await readJsonBody(req);
          if (!body.code) return sendJson(res, 400, { error: "أدخل رمز الربط" });
          const result = db.approvePairingCode(body.code, me.id);
          if (result.error) return sendJson(res, 400, result);
          return sendJson(res, 200, result);
        }

        if (req.method === "GET" && pathname === "/api/users") {
          const users = db.listUsers(me.id).map(u => ({
            ...u,
            online: u.privacy_last_seen ? isUserOnline(u.id) : false
          }));
          return sendJson(res, 200, { users });
        }

        // Chats
        if (req.method === "GET" && pathname === "/api/chats") {
          const chats = db.getUserChats(me.id).map(c => ({
            ...c,
            peer_online: c.peer && c.peer.privacy_last_seen ? isUserOnline(c.peer.user_id) : false
          }));
          return sendJson(res, 200, { chats });
        }

        if (req.method === "POST" && pathname === "/api/chats/direct") {
          const body = await readJsonBody(req);
          if (!body.peerId) return sendJson(res, 400, { error: "معرّف المستخدم مطلوب" });
          const chat = db.getOrCreateDirectChat(me.id, body.peerId);
          return sendJson(res, 200, { chat });
        }

        if (req.method === "POST" && pathname === "/api/chats/group") {
          const body = await readJsonBody(req);
          if (!body.name) return sendJson(res, 400, { error: "اسم المجموعة مطلوب" });
          const chat = db.createGroupChat(me.id, body.name, body.description || "", body.memberIds || []);
          const sysMsg = db.createMessage({
            chatId: chat.id, senderId: me.id, type: "system",
            body: `أنشأ ${me.display_name} المجموعة "${chat.name}"`
          });
          broadcastToChat(chat.id, { event: "chat:updated", chatId: chat.id });
          broadcastToChat(chat.id, { event: "message:new", message: sysMsg });
          return sendJson(res, 201, { chat });
        }

        const chatMatch = pathname.match(/^\/api\/chats\/([^/]+)\/(messages|prefs|settings|read)$/);
        if (chatMatch) {
          const chatId = decodeURIComponent(chatMatch[1]);
          const sub = chatMatch[2];
          if (!db.isMember(chatId, me.id)) return sendJson(res, 403, { error: "لست عضواً في هذه المحادثة" });

          if (sub === "messages" && req.method === "GET") {
            const limit = Math.min(200, Number(urlObj.searchParams.get("limit") || 100));
            const before = urlObj.searchParams.get("before") ? Number(urlObj.searchParams.get("before")) : null;
            return sendJson(res, 200, { messages: db.getMessages(chatId, limit, before) });
          }

          if (sub === "messages" && req.method === "POST") {
            const body = await readJsonBody(req);
            const msg = db.createMessage({ ...body, chatId, senderId: me.id });
            const delivered = broadcastToChat(chatId, { event: "message:new", message: msg });
            let finalMsg = msg;
            if (delivered) {
              finalMsg = db.updateMessageStatus(msg.id, "delivered");
              sendToUser(me.id, { event: "message:status", chatId, messageIds: [msg.id], status: "delivered" });
            }
            return sendJson(res, 201, { message: finalMsg });
          }

          if (sub === "prefs" && req.method === "PATCH") {
            const body = await readJsonBody(req);
            const prefs = db.updateChatMemberPrefs(chatId, me.id, body);
            return sendJson(res, 200, { prefs });
          }

          if (sub === "settings" && req.method === "PATCH") {
            const body = await readJsonBody(req);
            const chat = db.updateChatSettings(chatId, body);
            broadcastToChat(chatId, { event: "chat:updated", chatId });
            return sendJson(res, 200, { chat });
          }

          if (sub === "read" && req.method === "POST") {
            const ids = db.markChatRead(chatId, me.id);
            if (ids.length > 0 && me.privacy_read_receipts) {
              broadcastToChat(chatId, { event: "message:status", chatId, messageIds: ids, status: "read" }, me.id);
            }
            return sendJson(res, 200, { readIds: ids });
          }
        }

        // Message actions
        const msgMatch = pathname.match(/^\/api\/messages\/([^/]+)(?:\/(react|star|vote|view-once))?$/);
        if (msgMatch) {
          const msgId = decodeURIComponent(msgMatch[1]);
          const action = msgMatch[2];
          if (!action && req.method === "PATCH") {
            const body = await readJsonBody(req);
            const updated = db.editMessage(msgId, me.id, body.body || "");
            if (!updated) return sendJson(res, 403, { error: "لا يمكنك تعديل هذه الرسالة" });
            broadcastToChat(updated.chat_id, { event: "message:updated", message: updated });
            return sendJson(res, 200, { message: updated });
          }
          if (!action && req.method === "DELETE") {
            const updated = db.deleteMessageForAll(msgId, me.id);
            if (!updated) return sendJson(res, 403, { error: "لا يمكنك حذف هذه الرسالة" });
            broadcastToChat(updated.chat_id, { event: "message:updated", message: updated });
            return sendJson(res, 200, { message: updated });
          }
          if (action === "react" && req.method === "POST") {
            const body = await readJsonBody(req);
            const updated = db.toggleReaction(msgId, me.id, body.emoji || "❤️");
            if (!updated) return sendJson(res, 404, { error: "الرسالة غير موجودة" });
            broadcastToChat(updated.chat_id, { event: "message:updated", message: updated });
            return sendJson(res, 200, { message: updated });
          }
          if (action === "star" && req.method === "POST") {
            const updated = db.toggleStar(msgId, me.id);
            return sendJson(res, 200, { message: updated });
          }
          if (action === "vote" && req.method === "POST") {
            const body = await readJsonBody(req);
            const updated = db.votePoll(msgId, me.id, Number(body.optionId));
            if (!updated) return sendJson(res, 404, { error: "الاستطلاع غير موجود" });
            broadcastToChat(updated.chat_id, { event: "message:updated", message: updated });
            return sendJson(res, 200, { message: updated });
          }
          if (action === "view-once" && req.method === "POST") {
            const updated = db.markViewOnceOpened(msgId, me.id);
            if (!updated) return sendJson(res, 404, { error: "الرسالة غير موجودة" });
            broadcastToChat(updated.chat_id, { event: "message:updated", message: updated });
            return sendJson(res, 200, { message: updated });
          }
        }

        if (req.method === "GET" && pathname === "/api/search") {
          const q = urlObj.searchParams.get("q") || "";
          return sendJson(res, 200, { results: q.trim() ? db.searchMessages(me.id, q) : [] });
        }

        // Scheduled Messages
        if (req.method === "GET" && pathname === "/api/scheduled") {
          const chatId = urlObj.searchParams.get("chatId");
          return sendJson(res, 200, { items: db.listScheduledMessages(me.id, chatId) });
        }
        if (req.method === "POST" && pathname === "/api/scheduled") {
          const body = await readJsonBody(req);
          if (!body.chatId || !body.body || !body.sendAt) return sendJson(res, 400, { error: "بيانات الجدولة ناقصة" });
          if (!db.isMember(body.chatId, me.id)) return sendJson(res, 403, { error: "غير مصرّح" });
          const item = db.scheduleMessage({ chatId: body.chatId, senderId: me.id, body: body.body, sendAt: Number(body.sendAt) });
          return sendJson(res, 201, { item });
        }
        if (req.method === "DELETE" && pathname.startsWith("/api/scheduled/")) {
          const sid = decodeURIComponent(pathname.slice("/api/scheduled/".length));
          db.cancelScheduledMessage(sid, me.id);
          return sendJson(res, 200, { ok: true });
        }

        // Statuses (24h)
        if (req.method === "GET" && pathname === "/api/statuses") {
          return sendJson(res, 200, { statuses: db.listActiveStatuses() });
        }
        if (req.method === "POST" && pathname === "/api/statuses") {
          const body = await readJsonBody(req);
          const status = db.createStatus({
            userId: me.id,
            type: body.type || "text",
            textContent: body.textContent || "",
            bgColor: body.bgColor || "#075E54",
            mediaUrl: body.mediaUrl || ""
          });
          broadcastAllOnline({ event: "status:new", status });
          return sendJson(res, 201, { status });
        }
        if (req.method === "POST" && pathname.match(/^\/api\/statuses\/([^/]+)\/view$/)) {
          const stId = decodeURIComponent(pathname.split("/")[3]);
          const updated = db.markStatusViewed(stId, me.id);
          return sendJson(res, 200, { status: updated });
        }

        // Media Upload (Raw binary upload with X-File-Name & X-File-Mime)
        if (req.method === "POST" && pathname === "/api/media/upload") {
          const raw = await readRawBody(req);
          if (!raw.length) return sendJson(res, 400, { error: "ملف فارغ" });
          const origName = decodeURIComponent(req.headers["x-file-name"] || "file.bin");
          const mime = req.headers["x-file-mime"] || "application/octet-stream";
          const safeExt = (path.extname(origName).replace(/[^a-zA-Z0-9.]/g, "") || ".bin").slice(0, 10);
          const storedName = `${Date.now()}_${crypto.randomBytes(6).toString("hex")}${safeExt}`;
          fs.writeFileSync(path.join(uploadsDir, storedName), raw);
          return sendJson(res, 201, {
            mediaUrl: `/uploads/${storedName}`,
            mediaName: origName,
            mediaMime: mime,
            mediaSize: raw.length
          });
        }

        // Calls log
        if (req.method === "GET" && pathname === "/api/calls") {
          return sendJson(res, 200, { calls: db.listCallLogs(me.id) });
        }

        // Encrypted Backup Export
        if (req.method === "GET" && pathname === "/api/backup/export") {
          const backup = db.exportUserBackup(me.id);
          return sendJson(res, 200, { backup });
        }

        return sendJson(res, 404, { error: "المسار غير موجود" });
      }

      // --- Static Web Companion App ---
      const reqFile = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
      const safePath = path.normalize(path.join(publicDir, reqFile));
      if (!safePath.startsWith(path.normalize(publicDir)) || !fs.existsSync(safePath) || fs.statSync(safePath).isDirectory()) {
        const fallback = path.join(publicDir, "index.html");
        if (fs.existsSync(fallback)) {
          res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
          return fs.createReadStream(fallback).pipe(res);
        }
        return sendJson(res, 404, { error: "Not found" });
      }
      const ext = path.extname(safePath).toLowerCase();
      res.writeHead(200, { "Content-Type": MIME_TYPES[ext] || "application/octet-stream" });
      fs.createReadStream(safePath).pipe(res);
    } catch (err) {
      sendJson(res, 500, { error: err.message || "خطأ داخلي في الخادم" });
    }
  });

  // --- WebSocket Real-Time Hub ---
  const wss = new WebSocketServer({ server, path: "/ws" });
  wss.on("connection", (ws, req) => {
    const urlObj = new URL(req.url, "http://localhost");
    const token = urlObj.searchParams.get("token");
    const sess = db.getSession(token);
    if (!sess) {
      ws.close(4001, "Unauthorized");
      return;
    }
    const userId = sess.user_id;
    ws.userId = userId;
    if (!onlineSockets.has(userId)) onlineSockets.set(userId, new Set());
    onlineSockets.get(userId).add(ws);
    db.touchLastSeen(userId);

    const user = db.getUserPublic(userId);
    if (user && user.privacy_last_seen) {
      broadcastAllOnline({ event: "presence", userId, online: true, lastSeen: Date.now() });
    }
    ws.send(JSON.stringify({ event: "connected", userId, serverTime: Date.now() }));

    ws.on("message", raw => {
      try {
        const data = JSON.parse(raw.toString("utf8"));
        if (data.type === "ping") {
          ws.send(JSON.stringify({ event: "pong", time: Date.now() }));
        } else if (data.type === "typing" && data.chatId) {
          if (db.isMember(data.chatId, userId)) {
            broadcastToChat(data.chatId, {
              event: "typing",
              chatId: data.chatId,
              userId,
              userName: user ? user.display_name : "",
              isTyping: !!data.isTyping
            }, userId);
          }
        } else if (data.type === "message:send" && data.chatId) {
          if (!db.isMember(data.chatId, userId)) return;
          const msg = db.createMessage({ ...data, senderId: userId });
          const delivered = broadcastToChat(data.chatId, { event: "message:new", message: msg });
          if (delivered) {
            db.updateMessageStatus(msg.id, "delivered");
            sendToUser(userId, { event: "message:status", chatId: data.chatId, messageIds: [msg.id], status: "delivered" });
          }
        } else if (data.type === "message:read" && data.chatId) {
          const ids = db.markChatRead(data.chatId, userId);
          const u = db.getUserPublic(userId);
          if (ids.length > 0 && u && u.privacy_read_receipts) {
            broadcastToChat(data.chatId, { event: "message:status", chatId: data.chatId, messageIds: ids, status: "read" }, userId);
          }
        } else if (data.type === "call:signal" && data.toUserId) {
          // WebRTC Call Signaling (offer, answer, ice, reject, end)
          let callId = data.callId;
          if (data.action === "offer" && !callId) {
            const log = db.logCall({ callerId: userId, calleeId: data.toUserId, callType: data.callType || "audio" });
            callId = log.id;
            ws.send(JSON.stringify({ event: "call:created", callId }));
          } else if (callId && (data.action === "answer" || data.action === "reject" || data.action === "end")) {
            const st = data.action === "answer" ? "active" : (data.action === "reject" ? "rejected" : "ended");
            db.updateCall(callId, st, Number(data.durationSec || 0));
          }
          sendToUser(data.toUserId, {
            event: "call:signal",
            callId,
            fromUserId: userId,
            fromName: user ? user.display_name : "مستخدم",
            callType: data.callType || "audio",
            action: data.action,
            sdp: data.sdp || null,
            candidate: data.candidate || null
          });
        }
      } catch {
        // ignore malformed frames
      }
    });

    ws.on("close", () => {
      const set = onlineSockets.get(userId);
      if (set) {
        set.delete(ws);
        if (set.size === 0) {
          onlineSockets.delete(userId);
          db.touchLastSeen(userId);
          const u = db.getUserPublic(userId);
          if (u && u.privacy_last_seen) {
            broadcastAllOnline({ event: "presence", userId, online: false, lastSeen: Date.now() });
          }
        }
      }
    });
  });

  // --- Background Scheduler for Scheduled Messages ---
  const timer = setInterval(() => {
    try {
      const due = db.popDueScheduledMessages();
      for (const item of due) {
        const msg = db.createMessage({
          chatId: item.chat_id,
          senderId: item.sender_id,
          type: "text",
          body: item.body
        });
        const delivered = broadcastToChat(item.chat_id, { event: "message:new", message: msg });
        if (delivered) {
          db.updateMessageStatus(msg.id, "delivered");
        }
      }
    } catch {
      // keep scheduler resilient
    }
  }, schedulerIntervalMs);
  timer.unref();

  // --- WebSocket Keep-Alive Heartbeat (prevents Render proxy idle drops) ---
  const wsHeartbeat = setInterval(() => {
    for (const sockets of onlineSockets.values()) {
      for (const ws of sockets) {
        if (ws.readyState === 1) {
          try { ws.ping(); } catch {}
        }
      }
    }
  }, 25000);
  wsHeartbeat.unref();

  let udpSocket = null;

  return {
    server,
    wss,
    db,
    start() {
      return new Promise(resolve => {
        server.listen(port, "0.0.0.0", () => {
          const actualPort = server.address().port;
          if (enableUdpDiscovery) {
            try {
              udpSocket = dgram.createSocket("udp4");
              udpSocket.on("message", (msg, rinfo) => {
                if (msg.toString("utf8").trim() === "ANEES_WHATSAPP_DISCOVER") {
                  const reply = Buffer.from(JSON.stringify({
                    app: "AneesWhatsApp",
                    version: "2.1.0",
                    port: actualPort,
                    ips: getLocalIPv4s()
                  }));
                  udpSocket.send(reply, rinfo.port, rinfo.address);
                }
              });
              udpSocket.on("error", () => {});
              udpSocket.bind(41234);
            } catch {
              // optional LAN discovery
            }
          }
          resolve({ port: actualPort, ips: getLocalIPv4s() });
        });
      });
    },
    stop() {
      clearInterval(timer);
      clearInterval(wsHeartbeat);
      if (udpSocket) {
        try { udpSocket.close(); } catch {}
        udpSocket = null;
      }
      return new Promise(resolve => {
        for (const sockets of onlineSockets.values()) {
          for (const ws of sockets) ws.close();
        }
        wss.close(() => server.close(() => { db.close(); resolve(); }));
      });
    }
  };
}

if (require.main === module) {
  const isCloud = Boolean(process.env.RENDER || process.env.RAILWAY_ENVIRONMENT || process.env.FLY_APP_NAME);
  const srv = createAneesServer({ enableUdpDiscovery: !isCloud });
  srv.start().then(({ port, ips }) => {
    console.log("==================================================");
    console.log("  Anees WhatsApp Server v2.1.0 is RUNNING!");
    if (!isCloud) console.log("  UDP Auto-Discovery listening on port 41234");
    console.log(`  Mode:    ${isCloud ? "Cloud Production (HTTPS/WSS)" : "Local LAN"}`);
    console.log(`  Local:   http://localhost:${port}`);
    for (const ip of ips) {
      console.log(`  Network: http://${ip}:${port}`);
    }
    console.log("==================================================");
  });
}

module.exports = { createAneesServer };
