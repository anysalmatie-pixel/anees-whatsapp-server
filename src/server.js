const http = require("http");
const dgram = require("dgram");
const fs = require("fs");
const path = require("path");
const os = require("os");
const crypto = require("crypto");
const { WebSocketServer } = require("ws");
const { AneesDatabase } = require("./db");
const { SlidingWindowRateLimiter } = require("./rateLimiter");
const { SmsProvider } = require("./smsProvider");
const { MediaStorageService } = require("./storage");
const { FcmPushService } = require("./fcmService");
const { MetaCloudBridge } = require("./metaCloudBridge");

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

function getClientIp(req) {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.trim()) return fwd.split(",")[0].trim();
  return req.socket?.remoteAddress || "unknown";
}

function createAneesServer({
  port = Number(process.env.PORT || 3000),
  dbPath = path.join(process.env.DATA_DIR || path.join(__dirname, "..", "data"), "anees_whatsapp.db"),
  uploadsDir = path.join(process.env.DATA_DIR || path.join(__dirname, "..", "data"), "uploads"),
  publicDir = path.join(__dirname, "..", "public"),
  schedulerIntervalMs = 2000,
  heartbeatIntervalMs = 20000,
  enableUdpDiscovery = false,
  enableRateLimit = true,
  env = process.env
} = {}) {
  const db = new AneesDatabase(dbPath);
  const rateLimiter = new SlidingWindowRateLimiter({ enabled: enableRateLimit });
  const storage = new MediaStorageService({ uploadsDir, signingSecret: env.MEDIA_SIGNING_SECRET });
  const fcm = new FcmPushService(env);
  const metaBridge = new MetaCloudBridge(env);
  const smsProvider = new SmsProvider(env, metaBridge);

  // userId -> Set<WebSocket> (multi-device concurrent sockets)
  const onlineSockets = new Map();

  function isUserOnline(userId) {
    const s = onlineSockets.get(userId);
    return !!(s && s.size > 0);
  }

  function sendToUser(userId, payload, excludeSocket = null) {
    const sockets = onlineSockets.get(userId);
    if (!sockets || sockets.size === 0) return false;
    const raw = JSON.stringify(payload);
    let sentAny = false;
    for (const ws of sockets) {
      if (excludeSocket && ws === excludeSocket) continue;
      if (ws.readyState === 1) {
        ws.send(raw);
        sentAny = true;
      }
    }
    return sentAny;
  }

  function broadcastToChat(chatId, payload, excludeUserId = null) {
    const members = db.getChatMembers(chatId);
    for (const m of members) {
      if (excludeUserId && m.user_id === excludeUserId) continue;
      sendToUser(m.user_id, payload);
    }
  }

  function dispatchMessageFanOut(chatId, senderId, result, excludeSenderSocket = null) {
    if (result.deduplicated) return;
    const members = db.getChatMembers(chatId);
    for (const m of members) {
      const ev = result.eventsByUser.get(m.user_id) || {
        event: "message:new",
        event_id: crypto.randomUUID(),
        message: result.message
      };
      const deliveredToSocket = sendToUser(m.user_id, ev, m.user_id === senderId ? excludeSenderSocket : null);

      // Push notification fallback when recipient is offline and chat is not muted
      if (m.user_id !== senderId && !deliveredToSocket && m.muted !== 1) {
        const tokens = db.getNotificationTokens(m.user_id);
        if (tokens.length > 0) {
          const preview = result.message.encrypted
            ? "رسالة مشفّرة جديدة"
            : (result.message.body || "مرفق جديد").slice(0, 100);
          fcm.sendPush({
            tokens,
            title: result.message.sender_name || "Anees WhatsApp",
            body: preview,
            data: { type: "message", chatId, messageId: result.message.id },
            onInvalidToken: tok => db.removeNotificationToken(tok)
          }).catch(() => {});
        }
      }
    }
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
  function sendJson(res, status, data, extraHeaders = {}) {
    const body = JSON.stringify(data);
    res.writeHead(status, {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, X-File-Name, X-File-Mime, X-Idempotency-Key",
      "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders
    });
    res.end(body);
  }

  function enforceRateLimit(req, res, bucket, key, limit, windowMs) {
    const r = rateLimiter.check(bucket, key, { limit, windowMs });
    if (!r.allowed) {
      sendJson(res, 429, { error: "تم تجاوز حد الطلبات المسموح به، حاول لاحقاً", retryAfterSec: r.retryAfterSec }, {
        "Retry-After": String(r.retryAfterSec)
      });
      return false;
    }
    return true;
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

  function readRawBody(req, maxBytes = 26 * 1024 * 1024) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      req.on("data", chunk => {
        total += chunk.length;
        if (total > maxBytes) {
          const err = new Error("حجم الملف يتجاوز الحد المسموح");
          err.statusCode = 413;
          reject(err);
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on("end", () => resolve(Buffer.concat(chunks)));
      req.on("error", reject);
    });
  }

  function authenticate(req, urlObj = null) {
    const hdr = req.headers.authorization || "";
    let token = hdr.startsWith("Bearer ") ? hdr.slice(7).trim() : "";
    if (!token && urlObj) token = urlObj.searchParams.get("token") || "";
    if (!token) return null;
    const sess = db.getSession(token);
    if (!sess) return null;
    const user = db.getUserPublic(sess.user_id);
    if (!user) return null;
    return { token, session: sess, user };
  }

  const MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".svg": "image/svg+xml",
    ".webm": "audio/webm",
    ".ogg": "audio/ogg",
    ".m4a": "audio/mp4",
    ".mp3": "audio/mpeg",
    ".mp4": "video/mp4",
    ".pdf": "application/pdf",
    ".awenc": "application/octet-stream"
  };

  function getIceServers() {
    const list = [
      { urls: "stun:stun.l.google.com:19302" },
      { urls: "stun:stun1.l.google.com:19302" }
    ];
    if (env.TURN_URL) {
      const turn = { urls: env.TURN_URL };
      if (env.TURN_USERNAME) turn.username = env.TURN_USERNAME;
      if (env.TURN_CREDENTIAL) turn.credential = env.TURN_CREDENTIAL;
      list.push(turn);
    }
    return list;
  }

  const server = http.createServer(async (req, res) => {
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "Content-Type, Authorization, X-File-Name, X-File-Mime, X-Idempotency-Key",
        "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS"
      });
      return res.end();
    }

    const urlObj = new URL(req.url, `http://${req.headers.host || "localhost"}`);
    const pathname = urlObj.pathname;
    const clientIp = getClientIp(req);

    try {
      // --- Health Check ---
      if (req.method === "GET" && pathname === "/api/health") {
        return sendJson(res, 200, {
          ok: true,
          app: "Anees WhatsApp Server",
          version: "3.3.0",
          time: Date.now(),
          dbIntegrity: db.verifyIntegrity(),
          otpChannels: smsProvider.availableChannels,
          fcmConfigured: fcm.isConfigured,
          metaBridgeConfigured: metaBridge.isConfigured,
          turnConfigured: Boolean(env.TURN_URL),
          ips: getLocalIPv4s()
        });
      }

      // --- Official Meta WhatsApp Business Cloud API Webhook ---
      if (req.method === "GET" && pathname === "/api/meta/webhook") {
        const v = metaBridge.verifyWebhook(
          urlObj.searchParams.get("hub.mode"),
          urlObj.searchParams.get("hub.verify_token"),
          urlObj.searchParams.get("hub.challenge")
        );
        if (v.ok) {
          res.writeHead(200, { "Content-Type": "text/plain" });
          return res.end(v.challenge);
        }
        return sendJson(res, 403, { error: "Invalid Meta webhook verify token" });
      }

      if (req.method === "POST" && pathname === "/api/meta/webhook") {
        const body = await readJsonBody(req);
        const incoming = metaBridge.parseIncomingWebhook(body);
        const users = db.listUsers();
        const owner = users[0] || null;
        if (owner && incoming.length > 0) {
          for (const item of incoming) {
            let senderUser = db.findUserByIdentifier(item.fromPhone);
            if (!senderUser) {
              const digits = item.fromPhone.replace(/[^\d]/g, "");
              senderUser = db.createUser({
                phone: item.fromPhone,
                username: `wa_${digits}`,
                displayName: `${item.senderName} (WhatsApp)`,
                about: "جهة اتصال عبر جسر Meta Cloud API"
              });
            }
            const chat = db.getOrCreateDirectChat(owner.id, senderUser.id);
            if (chat && !chat.error) {
              const r = db.createMessage({
                chatId: chat.id,
                senderId: senderUser.id,
                idempotencyKey: item.externalId || crypto.randomUUID(),
                type: "text",
                body: item.text
              });
              if (!r.error) dispatchMessageFanOut(chat.id, senderUser.id, r);
            }
          }
        }
        return sendJson(res, 200, { ok: true, received: incoming.length });
      }

      // --- Multi-Channel OTP Auth (SMS, Voice Call, Email, WhatsApp) ---
      const maskEmail = (raw) => {
        const em = String(raw || "").trim();
        const at = em.indexOf("@");
        if (at <= 1) return em ? `***${em.slice(at)}` : "";
        const local = em.slice(0, at);
        const domain = em.slice(at);
        return local.length <= 2
          ? `${local[0]}***${domain}`
          : `${local.slice(0, 2)}***${local[local.length - 1]}${domain}`;
      };

      if (req.method === "POST" && pathname === "/api/auth/check-phone") {
        if (!enforceRateLimit(req, res, "check_phone", clientIp, 30, 10 * 60 * 1000)) return;
        const body = await readJsonBody(req);
        if (!body.phone || String(body.phone).replace(/[^0-9]/g, "").length < 6) {
          return sendJson(res, 400, { error: "يرجى إدخال رقم هاتف صحيح" });
        }
        const existingUser = db.findUserByIdentifier(body.phone);
        const linkedEmail = String(existingUser?.email || existingUser?.two_step_email || "").trim();
        const avail = smsProvider.availableChannels;
        const preferredChannel = avail.sms
          ? "sms"
          : (linkedEmail && avail.email)
            ? "email"
            : avail.whatsapp
              ? "whatsapp"
              : avail.email
                ? "email_required"
                : "sms";
        return sendJson(res, 200, {
          ok: true,
          exists: Boolean(existingUser),
          hasLinkedEmail: Boolean(linkedEmail),
          maskedEmail: maskEmail(linkedEmail),
          availableChannels: avail,
          preferredChannel,
          strictRealOtp: smsProvider.isProductionStrict
        });
      }

      if (req.method === "POST" && pathname === "/api/auth/request-otp") {
        if (!enforceRateLimit(req, res, "otp_ip", clientIp, 15, 10 * 60 * 1000)) return;
        const body = await readJsonBody(req);
        if (!body.phone || String(body.phone).replace(/[^0-9]/g, "").length < 6) {
          return sendJson(res, 400, { error: "يرجى إدخال رقم هاتف صحيح" });
        }
        const phoneKey = String(body.phone).replace(/[^0-9]/g, "");
        if (!enforceRateLimit(req, res, "otp_phone", phoneKey, 5, 10 * 60 * 1000)) return;

        const requestedChannel = String(body.channel || "sms").trim().toLowerCase();
        const existingUser = db.findUserByIdentifier(body.phone);
        const linkedEmail = String(existingUser?.email || existingUser?.two_step_email || "").trim();
        const explicitEmail = String(body.email || "").trim();
        const targetEmail = explicitEmail || linkedEmail;
        const avail = smsProvider.availableChannels;

        // If SMS/Call is requested but unconfigured on server while real Email is configured:
        let effectiveChannel = requestedChannel;
        if (requestedChannel === "sms" && !avail.sms && avail.email) {
          if (targetEmail) {
            effectiveChannel = "email";
          } else if (body.requireReal === true || smsProvider.isProductionStrict) {
            return sendJson(res, 400, {
              error: "لا يوجد بريد إلكتروني مرتبط بهذا الحساب بعد، أدخل بريدك الإلكتروني لاستلام رمز التحقق الحقيقي",
              needsEmail: true,
              availableChannels: avail
            });
          }
        }

        const otp = db.createOtp(body.phone, effectiveChannel === "email" ? targetEmail : "");
        const delivery = await smsProvider.sendOtp(otp.phone, otp.code, { channel: effectiveChannel, email: targetEmail });
        if (body.requireReal === true && delivery.exposeDemoCode) {
          return sendJson(res, 400, {
            error: "تعذّر إرسال رمز حقيقي عبر هذه القناة، استخدم قناة البريد الإلكتروني الحقيقية",
            needsEmail: Boolean(avail.email && !targetEmail),
            availableChannels: avail
          });
        }
        db.recordAuditEvent({ action: "auth.otp_requested", details: { channel: delivery.channel, via: delivery.deliveredVia }, ip: clientIp });

        const masked = maskEmail(targetEmail);
        const resp = {
          ok: true,
          phone: otp.phone,
          channel: delivery.channel || effectiveChannel,
          deliveredVia: delivery.deliveredVia,
          usedLinkedEmail: Boolean(!explicitEmail && linkedEmail && delivery.channel === "email"),
          maskedEmail: delivery.channel === "email" ? masked : "",
          targetEmail: delivery.channel === "email" ? (explicitEmail || masked) : "",
          expiresInSec: 300,
          availableChannels: avail
        };
        if (delivery.exposeDemoCode && body.requireReal !== true) {
          resp.demoOtp = otp.code;
        }
        return sendJson(res, 200, resp);
      }

      if (req.method === "POST" && pathname === "/api/auth/verify-otp") {
        if (!enforceRateLimit(req, res, "verify_otp", clientIp, 20, 10 * 60 * 1000)) return;
        const body = await readJsonBody(req);
        if (!body.phone || !body.code) {
          return sendJson(res, 400, { error: "يرجى إدخال رقم الهاتف ورمز التحقق" });
        }
        const check = db.verifyOtp(body.phone, body.code);
        if (check.error) return sendJson(res, 400, check);

        const existing = db.findUserByIdentifier(check.phone);
        if (existing) {
          if (existing.two_step_enabled === 1) {
            if (!body.twoStepPin) {
              return sendJson(res, 200, {
                ok: true,
                isNewUser: false,
                requiresTwoStep: true,
                phone: check.phone,
                verifiedToken: check.verifiedToken,
                hasRecoveryEmail: Boolean(existing.two_step_email || existing.email)
              });
            }
            if (!db.verifyTwoStepPin(existing.id, body.twoStepPin)) {
              db.recordTwoStepAttemptFailure(check.phone);
              return sendJson(res, 401, { error: "رمز التحقق بخطوتين (PIN) غير صحيح" });
            }
          }
          const pendingEmail = check.pendingEmail || db.getPendingOtpEmail(check.phone, check.verifiedToken);
          db.consumeVerifiedOtp(check.phone, check.verifiedToken);
          const profileUpdates = {};
          if (body.publicKey) profileUpdates.publicKey = body.publicKey;
          if (!existing.email && pendingEmail) profileUpdates.email = pendingEmail;
          if (Object.keys(profileUpdates).length > 0) db.updateUserProfile(existing.id, profileUpdates);
          const session = db.createSession(existing.id, body.deviceName || "Android Phone", body.deviceType || "android", {
            deviceId: body.deviceId || null,
            identityKeyPub: body.publicKey || ""
          });
          db.recordAuditEvent({ userId: existing.id, action: "auth.otp_login", details: { deviceId: session.device_id }, ip: clientIp });
          return sendJson(res, 200, {
            ok: true,
            isNewUser: false,
            requiresTwoStep: false,
            token: session.token,
            refreshToken: session.refresh_token,
            deviceId: session.device_id,
            expiresAt: session.expires_at,
            user: db.getUserPublic(existing.id)
          });
        }
        return sendJson(res, 200, {
          ok: true,
          isNewUser: true,
          requiresTwoStep: false,
          phone: check.phone,
          verifiedToken: check.verifiedToken
        });
      }

      if (req.method === "POST" && pathname === "/api/auth/verify-two-step") {
        if (!enforceRateLimit(req, res, "verify_two_step", clientIp, 20, 10 * 60 * 1000)) return;
        const body = await readJsonBody(req);
        if (!body.phone || !body.verifiedToken || !body.pin) {
          return sendJson(res, 400, { error: "يرجى إدخال رمز التحقق بخطوتين المكوّن من 6 أرقام" });
        }
        const pending = db.checkVerifiedOtpPending(body.phone, body.verifiedToken);
        if (pending.error) return sendJson(res, 401, pending);

        const existing = db.findUserByIdentifier(pending.phone);
        if (!existing) return sendJson(res, 404, { error: "الحساب غير موجود" });
        if (!db.verifyTwoStepPin(existing.id, body.pin)) {
          db.recordTwoStepAttemptFailure(pending.phone);
          return sendJson(res, 401, { error: "رمز التحقق بخطوتين (PIN) غير صحيح" });
        }

        const pendingEmail = db.getPendingOtpEmail(pending.phone, body.verifiedToken);
        db.consumeVerifiedOtp(pending.phone, body.verifiedToken);
        const profileUpdates = {};
        if (body.publicKey) profileUpdates.publicKey = body.publicKey;
        if (!existing.email && pendingEmail) profileUpdates.email = pendingEmail;
        if (Object.keys(profileUpdates).length > 0) db.updateUserProfile(existing.id, profileUpdates);
        const session = db.createSession(existing.id, body.deviceName || "Android Phone", body.deviceType || "android", {
          deviceId: body.deviceId || null,
          identityKeyPub: body.publicKey || ""
        });
        db.recordAuditEvent({ userId: existing.id, action: "auth.two_step_login", details: { deviceId: session.device_id }, ip: clientIp });
        return sendJson(res, 200, {
          ok: true,
          isNewUser: false,
          requiresTwoStep: false,
          token: session.token,
          refreshToken: session.refresh_token,
          deviceId: session.device_id,
          expiresAt: session.expires_at,
          user: db.getUserPublic(existing.id)
        });
      }

      if (req.method === "POST" && pathname === "/api/auth/complete-profile") {
        const body = await readJsonBody(req);
        if (!body.phone || !body.verifiedToken || !body.displayName) {
          return sendJson(res, 400, { error: "بيانات إكمال الملف الشخصي غير مكتملة" });
        }
        const pendingEmail = db.getPendingOtpEmail(body.phone, body.verifiedToken);
        if (!db.consumeVerifiedOtp(body.phone, body.verifiedToken)) {
          return sendJson(res, 401, { error: "انتهت جلسة التحقق، أعد التحقق من رقم الهاتف" });
        }
        const cleanDigits = String(body.phone).replace(/[^0-9]/g, "");
        let uname = (body.username || ("u" + cleanDigits)).toLowerCase().replace(/[^a-z0-9_]/g, "");
        if (db.findUserByIdentifier(uname)) uname = uname + "_" + crypto.randomBytes(2).toString("hex");
        let user = db.createUser({
          phone: body.phone,
          username: uname,
          displayName: body.displayName,
          about: body.about || "أستخدم Anees WhatsApp",
          avatarUrl: body.avatarUrl || "",
          password: body.password || crypto.randomBytes(16).toString("hex"),
          publicKey: body.publicKey || ""
        });
        const resolvedEmail = String(body.email || pendingEmail || "").trim();
        if (resolvedEmail) user = db.updateUserProfile(user.id, { email: resolvedEmail });
        const session = db.createSession(user.id, body.deviceName || "Android Phone", body.deviceType || "android", {
          deviceId: body.deviceId || null,
          identityKeyPub: body.publicKey || ""
        });
        db.recordAuditEvent({ userId: user.id, action: "auth.registered", details: { deviceId: session.device_id }, ip: clientIp });
        return sendJson(res, 201, {
          ok: true,
          token: session.token,
          refreshToken: session.refresh_token,
          deviceId: session.device_id,
          expiresAt: session.expires_at,
          user
        });
      }

      // --- Classic Auth & Token Refresh ---
      if (req.method === "POST" && pathname === "/api/auth/register") {
        if (!enforceRateLimit(req, res, "auth_reg", clientIp, 20, 10 * 60 * 1000)) return;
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
        const session = db.createSession(user.id, body.deviceName || "Android Phone", body.deviceType || "android", {
          deviceId: body.deviceId || null,
          identityKeyPub: body.publicKey || ""
        });
        return sendJson(res, 201, {
          token: session.token,
          refreshToken: session.refresh_token,
          deviceId: session.device_id,
          user
        });
      }

      if (req.method === "POST" && pathname === "/api/auth/login") {
        if (!enforceRateLimit(req, res, "auth_login", clientIp, 20, 10 * 60 * 1000)) return;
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
        const session = db.createSession(userRow.id, body.deviceName || "Android Phone", body.deviceType || "android", {
          deviceId: body.deviceId || null,
          identityKeyPub: body.publicKey || ""
        });
        db.recordAuditEvent({ userId: userRow.id, action: "auth.login", details: { deviceId: session.device_id }, ip: clientIp });
        return sendJson(res, 200, {
          token: session.token,
          refreshToken: session.refresh_token,
          deviceId: session.device_id,
          user: db.getUserPublic(userRow.id)
        });
      }

      if (req.method === "POST" && pathname === "/api/auth/refresh") {
        const body = await readJsonBody(req);
        const refreshed = db.refreshSession(body.refreshToken);
        if (!refreshed) return sendJson(res, 401, { error: "رمز التحديث غير صالح" });
        return sendJson(res, 200, {
          token: refreshed.token,
          refreshToken: refreshed.refresh_token,
          deviceId: refreshed.device_id,
          expiresAt: refreshed.expires_at
        });
      }

      // --- Companion Pairing ---
      if (req.method === "POST" && pathname === "/api/pairing/request") {
        const body = await readJsonBody(req);
        const pair = db.createPairingCode(body.deviceName || "Web Companion");
        return sendJson(res, 200, pair);
      }

      if (req.method === "GET" && pathname.startsWith("/api/pairing/status/")) {
        const code = decodeURIComponent(pathname.slice("/api/pairing/status/".length));
        return sendJson(res, 200, db.checkPairingCode(code));
      }

      // --- Authenticated / Signed Media Download ---
      if (req.method === "GET" && pathname.startsWith("/uploads/")) {
        const fname = path.basename(decodeURIComponent(pathname.slice("/uploads/".length)));
        const exp = urlObj.searchParams.get("exp");
        const sig = urlObj.searchParams.get("sig");
        const signedOk = storage.verifySignedQuery(fname, exp, sig);
        const authOk = signedOk || Boolean(authenticate(req, urlObj));
        if (!authOk) {
          return sendJson(res, 401, { error: "تنزيل الملفات يتطلب رابطاً موقّعاً أو مصادقة صالحة" });
        }
        const fpath = storage.resolveSafeFilePath(fname);
        if (!fpath) return sendJson(res, 404, { error: "الملف غير موجود" });
        const ext = path.extname(fname).toLowerCase();
        res.writeHead(200, {
          "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
          "Access-Control-Allow-Origin": "*",
          "Cache-Control": "private, max-age=3600",
          "X-Content-Type-Options": "nosniff"
        });
        return fs.createReadStream(fpath).pipe(res);
      }

      // --- Authenticated API Routes ---
      if (pathname.startsWith("/api/")) {
        const auth = authenticate(req, urlObj);
        if (!auth) return sendJson(res, 401, { error: "غير مصرّح — يرجى تسجيل الدخول" });
        const me = auth.user;

        if (req.method === "POST" && pathname === "/api/auth/logout") {
          db.revokeSession(me.id, auth.token);
          db.recordAuditEvent({ userId: me.id, action: "auth.logout", details: {}, ip: clientIp });
          return sendJson(res, 200, { ok: true });
        }

        if (req.method === "GET" && pathname === "/api/me") {
          return sendJson(res, 200, {
            user: me,
            privacy: db.getPrivacySettings(me.id),
            sessions: db.listSessions(me.id),
            devices: db.listDevices(me.id)
          });
        }

        if (req.method === "PATCH" && pathname === "/api/me") {
          const body = await readJsonBody(req);
          const updated = db.updateUserProfile(me.id, body);
          return sendJson(res, 200, { user: updated });
        }

        // Account Management: Two-Step Verification, Change Phone & Delete Account
        if (req.method === "GET" && pathname === "/api/account/two-step") {
          return sendJson(res, 200, db.getTwoStepStatus(me.id));
        }

        if (req.method === "POST" && pathname === "/api/account/two-step") {
          const body = await readJsonBody(req);
          const r = db.setTwoStepPin(me.id, body.pin, body.recoveryEmail || "");
          if (r.error) return sendJson(res, 400, r);
          return sendJson(res, 200, r);
        }

        if (req.method === "DELETE" && pathname === "/api/account/two-step") {
          const r = db.disableTwoStepPin(me.id);
          return sendJson(res, 200, r);
        }

        if (req.method === "POST" && pathname === "/api/account/change-phone") {
          const body = await readJsonBody(req);
          if (!body.newPhone) return sendJson(res, 400, { error: "رقم الهاتف الجديد مطلوب" });
          const r = db.changePhoneNumber(me.id, body.newPhone);
          if (r.error) return sendJson(res, 409, r);
          return sendJson(res, 200, r);
        }

        if (req.method === "DELETE" && pathname === "/api/account") {
          const sockets = onlineSockets.get(me.id);
          if (sockets) {
            for (const ws of sockets) ws.close(4002, "Account deleted");
            onlineSockets.delete(me.id);
          }
          db.deleteUserAccount(me.id);
          return sendJson(res, 200, { ok: true });
        }

        // Privacy Settings
        if (req.method === "GET" && pathname === "/api/privacy") {
          return sendJson(res, 200, { privacy: db.getPrivacySettings(me.id) });
        }
        if (req.method === "PATCH" && pathname === "/api/privacy") {
          const body = await readJsonBody(req);
          const privacy = db.updatePrivacySettings(me.id, body);
          db.recordAuditEvent({ userId: me.id, action: "privacy.updated", details: body, ip: clientIp });
          return sendJson(res, 200, { privacy });
        }

        // Devices & Per-Device E2EE Prekey Bundles
        if (req.method === "GET" && pathname === "/api/devices") {
          return sendJson(res, 200, { devices: db.listDevices(me.id) });
        }
        if (req.method === "PUT" && pathname.match(/^\/api\/devices\/([^/]+)\/keys$/)) {
          const devId = decodeURIComponent(pathname.split("/")[3]);
          const body = await readJsonBody(req);
          if (!body.identityKeyPub) return sendJson(res, 400, { error: "identityKeyPub مطلوب" });
          const saved = db.upsertDeviceKeys(me.id, devId, body);
          return sendJson(res, 200, { keys: saved });
        }
        if (req.method === "GET" && pathname.match(/^\/api\/users\/([^/]+)\/keys$/)) {
          const targetId = decodeURIComponent(pathname.split("/")[3]);
          return sendJson(res, 200, { bundles: db.claimUserKeyBundles(targetId) });
        }

        // Sessions & Pairing
        if (req.method === "GET" && pathname === "/api/sessions") {
          return sendJson(res, 200, { sessions: db.listSessions(me.id), currentToken: auth.token });
        }
        if (req.method === "DELETE" && pathname.startsWith("/api/sessions/")) {
          const tok = decodeURIComponent(pathname.slice("/api/sessions/".length));
          db.revokeSession(me.id, tok);
          db.recordAuditEvent({ userId: me.id, action: "session.revoked", details: {}, ip: clientIp });
          return sendJson(res, 200, { ok: true });
        }
        if (req.method === "POST" && pathname === "/api/pairing/approve") {
          const body = await readJsonBody(req);
          if (!body.code) return sendJson(res, 400, { error: "أدخل رمز الربط" });
          const result = db.approvePairingCode(body.code, me.id);
          if (result.error) return sendJson(res, 400, result);
          return sendJson(res, 200, result);
        }

        // Contacts Discovery (Privacy-Preserving HMAC + Blocking)
        if (req.method === "POST" && pathname === "/api/contacts/sync") {
          const body = await readJsonBody(req);
          const matched = db.syncContacts(me.id, {
            phoneHashes: Array.isArray(body.phoneHashes) ? body.phoneHashes : [],
            phones: Array.isArray(body.phones) ? body.phones : []
          }).map(u => ({
            ...u,
            online: db.canViewerSeeScope(u.id, me.id, db.getPrivacySettings(u.id).last_seen_scope) ? isUserOnline(u.id) : false
          }));
          return sendJson(res, 200, { contacts: matched });
        }

        if (req.method === "GET" && pathname === "/api/contacts") {
          const contacts = db.listSavedContacts(me.id).map(u => ({
            ...u,
            online: db.canViewerSeeScope(u.id, me.id, db.getPrivacySettings(u.id).last_seen_scope) ? isUserOnline(u.id) : false
          }));
          return sendJson(res, 200, { contacts });
        }

        if (req.method === "POST" && pathname === "/api/contacts/block") {
          const body = await readJsonBody(req);
          if (!body.userId) return sendJson(res, 400, { error: "userId مطلوب" });
          const r = db.blockUser(me.id, body.userId);
          if (r.error) return sendJson(res, 400, r);
          return sendJson(res, 200, r);
        }

        if (req.method === "POST" && pathname === "/api/contacts/unblock") {
          const body = await readJsonBody(req);
          if (!body.userId) return sendJson(res, 400, { error: "userId مطلوب" });
          return sendJson(res, 200, db.unblockUser(me.id, body.userId));
        }

        if (req.method === "GET" && pathname === "/api/contacts/blocked") {
          return sendJson(res, 200, { blocked: db.listBlockedUsers(me.id) });
        }

        if (req.method === "GET" && pathname === "/api/users") {
          const users = db.listUsers(me.id).map(u => ({
            ...u,
            online: db.canViewerSeeScope(u.id, me.id, db.getPrivacySettings(u.id).last_seen_scope) ? isUserOnline(u.id) : false
          }));
          return sendJson(res, 200, { users });
        }

        // Delta Sync Endpoint
        if (req.method === "GET" && pathname === "/api/sync/events") {
          const sinceSeq = Number(urlObj.searchParams.get("sinceSeq") || 0);
          const events = db.getSyncEventsSince(me.id, sinceSeq, 200);
          const latestSeq = db.getLatestSyncSeq(me.id);
          return sendJson(res, 200, { events, latestSeq });
        }

        // Chats & Groups
        if (req.method === "GET" && pathname === "/api/chats") {
          const chats = db.getUserChats(me.id).map(c => ({
            ...c,
            peer_online: c.peer && db.canViewerSeeScope(c.peer.user_id, me.id, db.getPrivacySettings(c.peer.user_id).last_seen_scope)
              ? isUserOnline(c.peer.user_id)
              : false
          }));
          return sendJson(res, 200, { chats });
        }

        if (req.method === "POST" && pathname === "/api/chats/direct") {
          const body = await readJsonBody(req);
          if (!body.peerId) return sendJson(res, 400, { error: "معرّف المستخدم مطلوب" });
          const chat = db.getOrCreateDirectChat(me.id, body.peerId);
          if (chat.error) return sendJson(res, 403, chat);
          return sendJson(res, 200, { chat });
        }

        // Automatic By-Phone Chat Resolution (works transparently for BOTH Anees WhatsApp users AND Official Meta WhatsApp accounts!)
        if (req.method === "POST" && pathname === "/api/chats/by-phone") {
          const body = await readJsonBody(req);
          const rawPhone = String(body.phone || "").trim();
          const digits = rawPhone.replace(/[^\d]/g, "");
          if (digits.length < 7) return sendJson(res, 400, { error: "يرجى إدخال رقم هاتف صحيح" });

          const normPhone = rawPhone.startsWith("+") ? `+${digits}` : `+${digits}`;
          let peer = db.findUserByIdentifier(normPhone);
          let bridgeMode = "internal";

          if (!peer) {
            if (!metaBridge.isConfigured) {
              return sendJson(res, 200, {
                registered: false,
                metaBridgeConfigured: false,
                phone: normPhone,
                message: "هذا الرقم غير مسجل بعد في Anees WhatsApp"
              });
            }
            peer = db.createUser({
              phone: normPhone,
              username: `wa_${digits}`,
              displayName: (body.displayName || normPhone).trim(),
              about: "محادثة متصلة بواتساب الرسمي"
            });
            bridgeMode = "meta_whatsapp";
          } else if (String(peer.username || "").startsWith("wa_")) {
            bridgeMode = "meta_whatsapp";
          }

          if (peer.id === me.id) return sendJson(res, 400, { error: "لا يمكنك فتح محادثة مباشرة مع نفسك — استخدم الرسائل المحفوظة" });
          const chat = db.getOrCreateDirectChat(me.id, peer.id);
          if (chat.error) return sendJson(res, 403, chat);
          return sendJson(res, 200, { registered: true, bridgeMode, chat, peer: db.getUserPublic(peer.id, me.id) });
        }

        if (req.method === "POST" && pathname === "/api/chats/group") {
          const body = await readJsonBody(req);
          if (!body.name) return sendJson(res, 400, { error: "اسم المجموعة مطلوب" });
          const chat = db.createGroupChat(me.id, body.name, body.description || "", body.memberIds || []);
          const sysRes = db.createMessage({
            chatId: chat.id, senderId: me.id, type: "system",
            body: `أنشأ ${me.display_name} المجموعة "${chat.name}"`
          });
          broadcastToChat(chat.id, { event: "chat:updated", chatId: chat.id });
          if (!sysRes.error) dispatchMessageFanOut(chat.id, me.id, sysRes);
          return sendJson(res, 201, { chat });
        }

        // Join Group by Invite Code
        if (req.method === "POST" && pathname.match(/^\/api\/groups\/join\/([^/]+)$/)) {
          const code = decodeURIComponent(pathname.split("/")[4]);
          const r = db.joinGroupByInvite(code, me.id);
          if (r.error) return sendJson(res, r.statusCode || 400, r);
          broadcastToChat(r.chat.id, { event: "chat:updated", chatId: r.chat.id });
          return sendJson(res, 200, r);
        }

        // Group Admin Routes: Members / Role / Invite / Leave / Delete
        const grpMemberRoleMatch = pathname.match(/^\/api\/chats\/([^/]+)\/members\/([^/]+)\/role$/);
        if (grpMemberRoleMatch && req.method === "PATCH") {
          const chatId = decodeURIComponent(grpMemberRoleMatch[1]);
          const targetUid = decodeURIComponent(grpMemberRoleMatch[2]);
          const body = await readJsonBody(req);
          const r = db.setGroupMemberRole(chatId, me.id, targetUid, body.role);
          if (r.error) return sendJson(res, r.statusCode || 403, r);
          broadcastToChat(chatId, { event: "chat:updated", chatId });
          return sendJson(res, 200, r);
        }

        const grpMemberDelMatch = pathname.match(/^\/api\/chats\/([^/]+)\/members\/([^/]+)$/);
        if (grpMemberDelMatch && req.method === "DELETE") {
          const chatId = decodeURIComponent(grpMemberDelMatch[1]);
          const targetUid = decodeURIComponent(grpMemberDelMatch[2]);
          const r = db.removeGroupMember(chatId, me.id, targetUid);
          if (r.error) return sendJson(res, r.statusCode || 403, r);
          broadcastToChat(chatId, { event: "chat:updated", chatId });
          return sendJson(res, 200, r);
        }

        const grpActionMatch = pathname.match(/^\/api\/chats\/([^/]+)\/(members|invite|leave)$/);
        if (grpActionMatch) {
          const chatId = decodeURIComponent(grpActionMatch[1]);
          const action = grpActionMatch[2];
          if (action === "members" && req.method === "POST") {
            const body = await readJsonBody(req);
            const r = db.addGroupMember(chatId, me.id, body.userId);
            if (r.error) return sendJson(res, r.statusCode || 403, r);
            broadcastToChat(chatId, { event: "chat:updated", chatId });
            return sendJson(res, 200, r);
          }
          if (action === "invite" && req.method === "POST") {
            const r = db.createGroupInvite(chatId, me.id);
            if (r.error) return sendJson(res, r.statusCode || 403, r);
            return sendJson(res, 201, r);
          }
          if (action === "leave" && req.method === "POST") {
            const r = db.removeGroupMember(chatId, me.id, me.id);
            if (r.error) return sendJson(res, r.statusCode || 400, r);
            broadcastToChat(chatId, { event: "chat:updated", chatId });
            return sendJson(res, 200, r);
          }
        }

        const chatDelMatch = pathname.match(/^\/api\/chats\/([^/]+)$/);
        if (chatDelMatch && req.method === "DELETE") {
          const chatId = decodeURIComponent(chatDelMatch[1]);
          const r = db.deleteGroup(chatId, me.id);
          if (r.error) return sendJson(res, r.statusCode || 403, r);
          return sendJson(res, 200, r);
        }

        // Chat Messages, Prefs, Settings, Read
        const chatMatch = pathname.match(/^\/api\/chats\/([^/]+)\/(messages|prefs|settings|read)$/);
        if (chatMatch) {
          const chatId = decodeURIComponent(chatMatch[1]);
          const sub = chatMatch[2];
          if (!db.isMember(chatId, me.id)) return sendJson(res, 403, { error: "لست عضواً في هذه المحادثة" });

          if (sub === "messages" && req.method === "GET") {
            const limit = Math.min(200, Number(urlObj.searchParams.get("limit") || 50));
            const before = urlObj.searchParams.get("before") ? Number(urlObj.searchParams.get("before")) : null;
            return sendJson(res, 200, { messages: db.getMessages(chatId, limit, before, me.id) });
          }

          if (sub === "messages" && req.method === "POST") {
            const body = await readJsonBody(req);
            const idem = req.headers["x-idempotency-key"] || body.idempotencyKey || body.idempotency_key || body.clientId;
            const result = db.createMessage({ ...body, idempotencyKey: idem, chatId, senderId: me.id });
            if (result.error) return sendJson(res, result.statusCode || 400, result);
            dispatchMessageFanOut(chatId, me.id, result);

            // Automatic Transparent Outbound Relay to Official Meta WhatsApp when peer is an external WhatsApp account (wa_*)
            if (!result.deduplicated && metaBridge.isConfigured && !body.encrypted) {
              const members = db.getChatMembers(chatId);
              const waPeer = members.find(m => m.user_id !== me.id && String(m.username || "").startsWith("wa_"));
              if (waPeer && waPeer.phone && (body.body || "").trim()) {
                try {
                  await metaBridge.sendTextMessage(waPeer.phone, body.body);
                  db.updateMessageStatus(result.message.id, "DELIVERED");
                  result.message.status = "DELIVERED";
                } catch {
                  // Keep saved in DB even if external relay returned transient error
                }
              }
            }

            return sendJson(res, result.deduplicated ? 200 : 201, {
              message: result.message,
              deduplicated: result.deduplicated
            });
          }

          if (sub === "prefs" && req.method === "PATCH") {
            const body = await readJsonBody(req);
            const prefs = db.updateChatMemberPrefs(chatId, me.id, body);
            return sendJson(res, 200, { prefs });
          }

          if (sub === "settings" && req.method === "PATCH") {
            const body = await readJsonBody(req);
            const chat = db.updateChatSettings(chatId, me.id, body);
            if (chat && chat.error) return sendJson(res, chat.statusCode || 403, chat);
            broadcastToChat(chatId, { event: "chat:updated", chatId });
            return sendJson(res, 200, { chat });
          }

          if (sub === "read" && req.method === "POST") {
            const r = db.markChatRead(chatId, me.id);
            const priv = db.getPrivacySettings(me.id);
            if (r.readIds.length > 0 && priv.read_receipts) {
              for (const [uid, ev] of r.eventsBySender.entries()) {
                if (uid !== me.id) sendToUser(uid, ev);
              }
            }
            // Sync read state to reader's other linked devices
            const readerEv = r.eventsBySender.get(me.id);
            if (readerEv) sendToUser(me.id, readerEv);
            return sendJson(res, 200, { readIds: r.readIds, readAt: r.readAt });
          }
        }

        // Starred Messages & Explicit HTTP Delivery ACK
        if (req.method === "GET" && pathname === "/api/messages/starred") {
          return sendJson(res, 200, { messages: db.listStarredMessages(me.id) });
        }
        if (req.method === "POST" && pathname === "/api/messages/ack") {
          const body = await readJsonBody(req);
          const notifications = db.ackDelivery(me.id, body.messageIds || []);
          for (const n of notifications) {
            sendToUser(n.senderId, n.syncEvent);
          }
          return sendJson(res, 200, { ok: true, ackedSenders: notifications.length });
        }

        // Message Actions
        const msgMatch = pathname.match(/^\/api\/messages\/([^/]+)(?:\/(react|star|vote|view-once|forward|delete-for-me|edit-history))?$/);
        if (msgMatch) {
          const msgId = decodeURIComponent(msgMatch[1]);
          const action = msgMatch[2];
          if (!action && req.method === "PATCH") {
            const body = await readJsonBody(req);
            const updated = db.editMessage(msgId, me.id, body.body || "", {
              iv: body.iv !== undefined ? body.iv : null,
              encrypted: body.encrypted !== undefined ? body.encrypted : null
            });
            if (!updated) return sendJson(res, 403, { error: "لا يمكنك تعديل هذه الرسالة" });
            broadcastToChat(updated.chat_id, { event: "message:updated", event_id: crypto.randomUUID(), message: updated });
            return sendJson(res, 200, { message: updated });
          }
          if (!action && req.method === "DELETE") {
            const updated = db.deleteMessageForAll(msgId, me.id);
            if (!updated) return sendJson(res, 403, { error: "لا يمكنك حذف هذه الرسالة" });
            broadcastToChat(updated.chat_id, { event: "message:updated", event_id: crypto.randomUUID(), message: updated });
            return sendJson(res, 200, { message: updated });
          }
          if (action === "delete-for-me" && req.method === "POST") {
            const r = db.deleteMessageForMe(msgId, me.id);
            if (!r) return sendJson(res, 404, { error: "الرسالة غير موجودة" });
            return sendJson(res, 200, r);
          }
          if (action === "edit-history" && req.method === "GET") {
            const hist = db.getEditHistory(msgId, me.id);
            if (!hist) return sendJson(res, 403, { error: "غير مصرّح" });
            return sendJson(res, 200, { history: hist });
          }
          if (action === "forward" && req.method === "POST") {
            const body = await readJsonBody(req);
            if (!body.targetChatId) return sendJson(res, 400, { error: "targetChatId مطلوب" });
            const r = db.forwardMessage(msgId, me.id, body.targetChatId, { idempotencyKey: body.idempotencyKey });
            if (r.error) return sendJson(res, r.statusCode || 400, r);
            dispatchMessageFanOut(body.targetChatId, me.id, r);
            return sendJson(res, 201, { message: r.message });
          }
          if (action === "react" && req.method === "POST") {
            const body = await readJsonBody(req);
            const updated = db.toggleReaction(msgId, me.id, body.emoji || "❤️");
            if (!updated) return sendJson(res, 404, { error: "الرسالة غير موجودة" });
            broadcastToChat(updated.chat_id, { event: "message:updated", event_id: crypto.randomUUID(), message: updated });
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
            broadcastToChat(updated.chat_id, { event: "message:updated", event_id: crypto.randomUUID(), message: updated });
            return sendJson(res, 200, { message: updated });
          }
          if (action === "view-once" && req.method === "POST") {
            const updated = db.markViewOnceOpened(msgId, me.id);
            if (!updated) return sendJson(res, 404, { error: "الرسالة غير موجودة" });
            broadcastToChat(updated.chat_id, { event: "message:updated", event_id: crypto.randomUUID(), message: updated });
            return sendJson(res, 200, { message: updated });
          }
        }

        if (req.method === "GET" && pathname === "/api/search") {
          const q = urlObj.searchParams.get("q") || "";
          const chatId = urlObj.searchParams.get("chatId") || null;
          return sendJson(res, 200, { results: q.trim() ? db.searchMessages(me.id, q, chatId) : [] });
        }

        // Channels
        if (req.method === "GET" && pathname === "/api/channels") {
          return sendJson(res, 200, { channels: db.listChannels(me.id) });
        }
        if (req.method === "POST" && pathname === "/api/channels") {
          const body = await readJsonBody(req);
          if (!body.name) return sendJson(res, 400, { error: "اسم القناة مطلوب" });
          const channel = db.createChannel(me.id, body);
          return sendJson(res, 201, { channel });
        }
        const chMatch = pathname.match(/^\/api\/channels\/([^/]+)\/(follow|unfollow|posts)$/);
        if (chMatch) {
          const chId = decodeURIComponent(chMatch[1]);
          const sub = chMatch[2];
          if (sub === "follow" && req.method === "POST") {
            const r = db.followChannel(chId, me.id);
            if (r.error) return sendJson(res, r.statusCode || 404, r);
            return sendJson(res, 200, r);
          }
          if (sub === "unfollow" && req.method === "POST") {
            return sendJson(res, 200, db.unfollowChannel(chId, me.id));
          }
          if (sub === "posts" && req.method === "GET") {
            return sendJson(res, 200, { posts: db.getChannelPosts(chId) });
          }
          if (sub === "posts" && req.method === "POST") {
            const body = await readJsonBody(req);
            const r = db.postToChannel(chId, me.id, body);
            if (r.error) return sendJson(res, r.statusCode || 403, r);
            broadcastAllOnline({ event: "channel:post", channelId: chId, post: r.post });
            return sendJson(res, 201, r);
          }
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

        // Statuses (24h + Privacy + Delete)
        if (req.method === "GET" && pathname === "/api/statuses") {
          return sendJson(res, 200, { statuses: db.listActiveStatuses(me.id) });
        }
        if (req.method === "POST" && pathname === "/api/statuses") {
          const body = await readJsonBody(req);
          const priv = db.getPrivacySettings(me.id);
          const status = db.createStatus({
            userId: me.id,
            type: body.type || "text",
            textContent: body.textContent || "",
            bgColor: body.bgColor || "#0D47A1",
            mediaUrl: body.mediaUrl || "",
            privacyScope: body.privacyScope || priv.status_scope || "everyone"
          });
          broadcastAllOnline({ event: "status:new", status });
          return sendJson(res, 201, { status });
        }
        if (req.method === "POST" && pathname.match(/^\/api\/statuses\/([^/]+)\/view$/)) {
          const stId = decodeURIComponent(pathname.split("/")[3]);
          const updated = db.markStatusViewed(stId, me.id);
          return sendJson(res, 200, { status: updated });
        }
        if (req.method === "DELETE" && pathname.match(/^\/api\/statuses\/([^/]+)$/)) {
          const stId = decodeURIComponent(pathname.split("/")[3]);
          return sendJson(res, 200, db.deleteStatus(stId, me.id));
        }

        // Media Upload (Magic-Byte Validated + SHA-256 + Signed URL)
        if (req.method === "POST" && pathname === "/api/media/upload") {
          if (!enforceRateLimit(req, res, "media_up", me.id, 30, 60 * 1000)) return;
          const raw = await readRawBody(req);
          const origName = decodeURIComponent(req.headers["x-file-name"] || "file.bin");
          const declaredMime = req.headers["x-file-mime"] || "application/octet-stream";
          const stored = storage.validateAndStore(raw, { originalName: origName, declaredMime });
          db.recordMediaFile(me.id, stored);
          const signedUrl = storage.signDownloadUrl(stored.storedName, 24 * 3600);
          return sendJson(res, 201, {
            mediaId: stored.mediaId,
            mediaUrl: signedUrl,
            mediaName: stored.originalName,
            mediaMime: stored.mimeType,
            mediaSize: stored.sizeBytes,
            sha256: stored.sha256,
            encrypted: stored.encrypted
          });
        }

        // Notifications (FCM Token Registration)
        if (req.method === "POST" && pathname === "/api/notifications/token") {
          const body = await readJsonBody(req);
          if (!body.token) return sendJson(res, 400, { error: "token مطلوب" });
          return sendJson(res, 200, db.registerNotificationToken(me.id, body.token, auth.session.device_id || "", body.platform || "android"));
        }
        if (req.method === "DELETE" && pathname === "/api/notifications/token") {
          const body = await readJsonBody(req);
          if (body.token) db.removeNotificationToken(body.token);
          return sendJson(res, 200, { ok: true });
        }

        // Calls & ICE/STUN/TURN Config
        if (req.method === "GET" && pathname === "/api/calls") {
          return sendJson(res, 200, { calls: db.listCallLogs(me.id) });
        }
        if (req.method === "GET" && pathname === "/api/calls/ice-servers") {
          return sendJson(res, 200, { iceServers: getIceServers() });
        }

        // Official Meta WhatsApp Cloud API Status & Outbound Send
        if (req.method === "GET" && pathname === "/api/meta/status") {
          return sendJson(res, 200, {
            configured: metaBridge.isConfigured,
            webhookPath: "/api/meta/webhook",
            apiVersion: metaBridge.apiVersion
          });
        }
        if (req.method === "POST" && pathname === "/api/meta/send") {
          const body = await readJsonBody(req);
          if (!body.toPhone || !body.text) return sendJson(res, 400, { error: "رقم الهاتف ونص الرسالة مطلوبان" });
          const sent = await metaBridge.sendTextMessage(body.toPhone, body.text);
          db.recordAuditEvent({ userId: me.id, action: "meta.cloud_send", details: { to: sent.to }, ip: clientIp });
          return sendJson(res, 200, sent);
        }

        // Encrypted Backup Export & Metadata
        if (req.method === "GET" && pathname === "/api/backup/export") {
          const backup = db.exportUserBackup(me.id);
          return sendJson(res, 200, { backup });
        }
        if (req.method === "GET" && pathname === "/api/backup/metadata") {
          return sendJson(res, 200, { backups: db.listBackupMetadata(me.id) });
        }
        if (req.method === "GET" && pathname === "/api/audit") {
          return sendJson(res, 200, { events: db.listAuditEvents(me.id) });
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
      sendJson(res, err.statusCode || 500, {
        error: err.message || "خطأ داخلي في الخادم",
        ...(err.needsEmail ? { needsEmail: true } : {})
      });
    }
  });

  // --- WebSocket Real-Time Engine (Auth, Heartbeat, Multi-Device, ACK, Offline Flush, Delta Sync) ---
  const wss = new WebSocketServer({ server, path: "/ws" });
  wss.on("connection", (ws, req) => {
    const urlObj = new URL(req.url, "http://localhost");
    const hdrAuth = req.headers.authorization || "";
    const token = urlObj.searchParams.get("token") || (hdrAuth.startsWith("Bearer ") ? hdrAuth.slice(7).trim() : "");
    const lastSeq = Number(urlObj.searchParams.get("lastSeq") || 0);
    const sess = db.getSession(token);
    if (!sess) {
      ws.close(4001, "Unauthorized");
      return;
    }

    const userId = sess.user_id;
    ws.userId = userId;
    ws.deviceId = sess.device_id || "";
    ws.isAlive = true;
    ws.on("pong", () => { ws.isAlive = true; });

    if (!onlineSockets.has(userId)) onlineSockets.set(userId, new Set());
    onlineSockets.get(userId).add(ws);
    db.touchLastSeen(userId);

    const user = db.getUserPublic(userId);
    const priv = db.getPrivacySettings(userId);
    if (priv.last_seen_scope !== "nobody") {
      broadcastAllOnline({ event: "presence", userId, online: true, lastSeen: Date.now() });
    }

    const latestSeq = db.getLatestSyncSeq(userId);
    ws.send(JSON.stringify({
      event: "connected",
      userId,
      deviceId: ws.deviceId,
      latestSeq,
      serverTime: Date.now()
    }));

    // 1. Delta Sync missed events if client passed lastSeq > 0
    const sentMsgIds = new Set();
    if (lastSeq > 0) {
      const missed = db.getSyncEventsSince(userId, lastSeq, 200);
      for (const ev of missed) {
        if (ev.event === "message:new" && ev.message?.id) sentMsgIds.add(ev.message.id);
        ws.send(JSON.stringify(ev));
      }
    }

    // 2. Always flush any still-undelivered offline messages from pending_deliveries
    const undelivered = db.getUndeliveredMessages(userId);
    for (const msg of undelivered) {
      if (sentMsgIds.has(msg.id)) continue;
      ws.send(JSON.stringify({
        event: "message:new",
        event_id: `offline_${msg.id}`,
        server_seq: msg.server_seq || latestSeq,
        offlineReplay: true,
        message: msg
      }));
    }

    ws.on("message", raw => {
      try {
        ws.isAlive = true;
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
          const result = db.createMessage({ ...data, senderId: userId });
          if (result.error) {
            ws.send(JSON.stringify({
              event: "message:error",
              idempotencyKey: data.idempotencyKey || data.clientId || "",
              error: result.error
            }));
            return;
          }
          // Immediate server acceptance ACK -> Sender transitions SENDING -> SENT
          ws.send(JSON.stringify({
            event: "message:sent",
            event_id: crypto.randomUUID(),
            deduplicated: result.deduplicated,
            message: result.message
          }));
          // Fan out to all chat members (including sender's other devices)
          dispatchMessageFanOut(data.chatId, userId, result, ws);
        } else if (data.type === "message:ack") {
          // Recipient confirms receipt on device -> updates DB to DELIVERED & notifies sender
          const ids = Array.isArray(data.messageIds)
            ? data.messageIds
            : (data.messageId ? [data.messageId] : []);
          const notifications = db.ackDelivery(userId, ids);
          for (const n of notifications) {
            sendToUser(n.senderId, n.syncEvent);
          }
        } else if (data.type === "message:read" && data.chatId) {
          if (!db.isMember(data.chatId, userId)) return;
          const r = db.markChatRead(data.chatId, userId);
          const uPriv = db.getPrivacySettings(userId);
          if (r.readIds.length > 0 && uPriv.read_receipts) {
            for (const [sid, ev] of r.eventsBySender.entries()) {
              if (sid !== userId) sendToUser(sid, ev);
            }
          }
          const readerEv = r.eventsBySender.get(userId);
          if (readerEv) sendToUser(userId, readerEv, ws);
        } else if (data.type === "sync:request") {
          const events = db.getSyncEventsSince(userId, Number(data.sinceSeq || 0), 200);
          ws.send(JSON.stringify({ event: "sync:batch", events, latestSeq: db.getLatestSyncSeq(userId) }));
        } else if (data.type === "call:signal" && data.toUserId) {
          if (db.isBlockedEitherWay(userId, data.toUserId)) {
            ws.send(JSON.stringify({ event: "call:error", error: "لا يمكن الاتصال بهذا المستخدم" }));
            return;
          }
          let callId = data.callId;
          if (data.action === "offer" && !callId) {
            const log = db.logCall({ callerId: userId, calleeId: data.toUserId, callType: data.callType || "audio" });
            callId = log.id;
            ws.send(JSON.stringify({ event: "call:created", callId, iceServers: getIceServers() }));
          } else if (callId && (data.action === "answer" || data.action === "reject" || data.action === "end" || data.action === "missed")) {
            const st = data.action === "answer" ? "active" : (data.action === "reject" ? "rejected" : (data.action === "missed" ? "missed" : "ended"));
            db.updateCall(callId, st, Number(data.durationSec || 0));
          }
          const delivered = sendToUser(data.toUserId, {
            event: "call:signal",
            callId,
            fromUserId: userId,
            fromName: user ? user.display_name : "مستخدم",
            callType: data.callType || "audio",
            action: data.action,
            sdp: data.sdp || null,
            candidate: data.candidate || null
          });
          if (!delivered && data.action === "offer") {
            const tokens = db.getNotificationTokens(data.toUserId);
            if (tokens.length > 0) {
              fcm.sendPush({
                tokens,
                title: user ? user.display_name : "مكالمة واردة",
                body: data.callType === "video" ? "مكالمة فيديو واردة" : "مكالمة صوتية واردة",
                data: { type: "call", callId, callType: data.callType || "audio", fromUserId: userId }
              }).catch(() => {});
            }
          }
        }
      } catch {
        // ignore malformed JSON frames
      }
    });

    ws.on("close", () => {
      const set = onlineSockets.get(userId);
      if (set) {
        set.delete(ws);
        if (set.size === 0) {
          onlineSockets.delete(userId);
          db.touchLastSeen(userId);
          const uPriv = db.getPrivacySettings(userId);
          if (uPriv.last_seen_scope !== "nobody") {
            broadcastAllOnline({ event: "presence", userId, online: false, lastSeen: Date.now() });
          }
        }
      }
    });
  });

  // --- Background Scheduler + Disappearing Message Pruner ---
  const timer = setInterval(() => {
    try {
      const due = db.popDueScheduledMessages();
      for (const item of due) {
        const res = db.createMessage({
          chatId: item.chat_id,
          senderId: item.sender_id,
          type: "text",
          body: item.body
        });
        if (!res.error) dispatchMessageFanOut(item.chat_id, item.sender_id, res);
      }
      const expired = db.pruneExpiredMessages();
      if (expired.length > 0) {
        const chatsHit = new Set(expired.map(e => e.chat_id));
        for (const cid of chatsHit) {
          broadcastToChat(cid, {
            event: "messages:expired",
            chatId: cid,
            messageIds: expired.filter(e => e.chat_id === cid).map(e => e.id)
          });
        }
      }
    } catch {
      // resilient scheduler
    }
  }, schedulerIntervalMs);
  timer.unref();

  // --- Bidirectional WebSocket Heartbeat & Dead-Socket Reaper ---
  const wsHeartbeat = setInterval(() => {
    for (const sockets of onlineSockets.values()) {
      for (const ws of sockets) {
        if (ws.isAlive === false) {
          ws.terminate();
          continue;
        }
        ws.isAlive = false;
        try { ws.ping(); } catch {}
      }
    }
  }, heartbeatIntervalMs);
  wsHeartbeat.unref();

  let udpSocket = null;

  return {
    server,
    wss,
    db,
    fcm,
    storage,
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
                    version: "3.0.0",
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
    console.log("  Anees WhatsApp Server v3.3.0 is RUNNING!");
    console.log(`  Mode:    ${isCloud ? "Cloud Production (HTTPS/WSS)" : "Local LAN"}`);
    console.log(`  Local:   http://localhost:${port}`);
    for (const ip of ips) {
      console.log(`  Network: http://${ip}:${port}`);
    }
    console.log("==================================================");
  });
}

module.exports = { createAneesServer };
