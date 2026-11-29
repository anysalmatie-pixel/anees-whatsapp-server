const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { DatabaseSync } = require("node:sqlite");

class AneesDatabase {
  constructor(dbPath) {
    const dir = path.dirname(dbPath);
    fs.mkdirSync(dir, { recursive: true });
    this.db = new DatabaseSync(dbPath);
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA foreign_keys = ON;");
    this.db.exec("PRAGMA synchronous = NORMAL;");
    this.initSchema();
  }

  initSchema() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        phone TEXT UNIQUE NOT NULL,
        username TEXT UNIQUE NOT NULL,
        display_name TEXT NOT NULL,
        about TEXT DEFAULT 'أستخدم Anees WhatsApp',
        avatar_color TEXT DEFAULT '#1565C0',
        avatar_url TEXT DEFAULT '',
        password_hash TEXT NOT NULL,
        public_key TEXT DEFAULT '',
        privacy_last_seen INTEGER DEFAULT 1,
        privacy_read_receipts INTEGER DEFAULT 1,
        last_seen INTEGER DEFAULT 0,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS otp_codes (
        phone TEXT PRIMARY KEY,
        code TEXT NOT NULL,
        verified_token TEXT DEFAULT '',
        attempts INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        device_name TEXT NOT NULL,
        device_type TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        last_active INTEGER NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS pairing_codes (
        code TEXT PRIMARY KEY,
        device_name TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        user_id TEXT,
        session_token TEXT,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS chats (
        id TEXT PRIMARY KEY,
        type TEXT NOT NULL, -- 'direct' | 'group' | 'saved'
        name TEXT DEFAULT '',
        description TEXT DEFAULT '',
        avatar_color TEXT DEFAULT '#075E54',
        disappearing_sec INTEGER DEFAULT 0,
        pinned_message_id TEXT,
        created_by TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS chat_members (
        chat_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'member', -- 'admin' | 'member'
        folder TEXT NOT NULL DEFAULT 'all',  -- 'all' | 'work' | 'family' | 'favorites'
        muted INTEGER NOT NULL DEFAULT 0,
        locked INTEGER NOT NULL DEFAULT 0,
        archived INTEGER NOT NULL DEFAULT 0,
        joined_at INTEGER NOT NULL,
        PRIMARY KEY (chat_id, user_id),
        FOREIGN KEY (chat_id) REFERENCES chats(id) ON DELETE CASCADE,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS messages (
        id TEXT PRIMARY KEY,
        client_id TEXT,
        chat_id TEXT NOT NULL,
        sender_id TEXT NOT NULL,
        type TEXT NOT NULL DEFAULT 'text', -- 'text' | 'image' | 'audio' | 'file' | 'poll' | 'system'
        body TEXT DEFAULT '',
        encrypted INTEGER NOT NULL DEFAULT 0,
        iv TEXT DEFAULT '',
        media_url TEXT DEFAULT '',
        media_name TEXT DEFAULT '',
        media_mime TEXT DEFAULT '',
        media_size INTEGER DEFAULT 0,
        media_duration INTEGER DEFAULT 0,
        reply_to_id TEXT,
        view_once INTEGER NOT NULL DEFAULT 0,
        viewed_by_json TEXT DEFAULT '[]',
        expires_at INTEGER DEFAULT 0,
        edited_at INTEGER DEFAULT 0,
        deleted_for_all INTEGER NOT NULL DEFAULT 0,
        reactions_json TEXT DEFAULT '{}',
        starred_by_json TEXT DEFAULT '[]',
        poll_json TEXT DEFAULT '',
        status TEXT NOT NULL DEFAULT 'sent', -- 'sent' | 'delivered' | 'read'
        created_at INTEGER NOT NULL,
        FOREIGN KEY (chat_id) REFERENCES chats(id) ON DELETE CASCADE,
        FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_messages_chat_time ON messages(chat_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_messages_client_id ON messages(client_id);

      CREATE TABLE IF NOT EXISTS scheduled_messages (
        id TEXT PRIMARY KEY,
        chat_id TEXT NOT NULL,
        sender_id TEXT NOT NULL,
        body TEXT NOT NULL,
        send_at INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending', -- 'pending' | 'sent' | 'canceled'
        created_at INTEGER NOT NULL,
        FOREIGN KEY (chat_id) REFERENCES chats(id) ON DELETE CASCADE,
        FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS statuses (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        type TEXT NOT NULL DEFAULT 'text', -- 'text' | 'image'
        text_content TEXT DEFAULT '',
        bg_color TEXT DEFAULT '#075E54',
        media_url TEXT DEFAULT '',
        viewers_json TEXT DEFAULT '[]',
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS call_logs (
        id TEXT PRIMARY KEY,
        caller_id TEXT NOT NULL,
        callee_id TEXT NOT NULL,
        call_type TEXT NOT NULL DEFAULT 'audio', -- 'audio' | 'video'
        status TEXT NOT NULL DEFAULT 'ringing',  -- 'ringing' | 'active' | 'ended' | 'missed' | 'rejected'
        duration_sec INTEGER DEFAULT 0,
        created_at INTEGER NOT NULL
      );
    `);
    // Safe migration for existing databases lacking avatar_url
    try {
      this.db.exec("ALTER TABLE users ADD COLUMN avatar_url TEXT DEFAULT '';");
    } catch {
      // already exists
    }
  }

  // --- Phone OTP Verification (WhatsApp-style 6-digit OTP) ---
  createOtp(phone) {
    const cleanPhone = phone.trim();
    const code = String(Math.floor(100000 + Math.random() * 900000));
    const now = Date.now();
    const expiresAt = now + 5 * 60 * 1000;
    this.db.prepare(`
      INSERT OR REPLACE INTO otp_codes (phone, code, verified_token, attempts, created_at, expires_at)
      VALUES (?, ?, '', 0, ?, ?)
    `).run(cleanPhone, code, now, expiresAt);
    return { phone: cleanPhone, code, expiresAt };
  }

  verifyOtp(phone, code) {
    const cleanPhone = phone.trim();
    const row = this.db.prepare("SELECT * FROM otp_codes WHERE phone = ?").get(cleanPhone);
    if (!row) return { error: "لم يتم طلب رمز تحقق لهذا الرقم" };
    if (row.expires_at < Date.now()) return { error: "انتهت صلاحية رمز التحقق، أعد الإرسال" };
    if (row.attempts >= 5) return { error: "تم تجاوز عدد المحاولات، اطلب رمزاً جديداً" };
    if (row.code !== String(code).trim()) {
      this.db.prepare("UPDATE otp_codes SET attempts = attempts + 1 WHERE phone = ?").run(cleanPhone);
      return { error: "رمز التحقق غير صحيح" };
    }
    const verifiedToken = "otp_" + crypto.randomBytes(16).toString("hex");
    this.db.prepare("UPDATE otp_codes SET verified_token = ? WHERE phone = ?").run(verifiedToken, cleanPhone);
    return { ok: true, phone: cleanPhone, verifiedToken };
  }

  consumeVerifiedOtp(phone, verifiedToken) {
    const cleanPhone = phone.trim();
    const row = this.db.prepare("SELECT * FROM otp_codes WHERE phone = ? AND verified_token = ?").get(cleanPhone, verifiedToken);
    if (!row || !verifiedToken) return false;
    this.db.prepare("DELETE FROM otp_codes WHERE phone = ?").run(cleanPhone);
    return true;
  }

  // --- Password hashing (scrypt built-in) ---
  hashPassword(password) {
    const salt = crypto.randomBytes(16).toString("hex");
    const derived = crypto.scryptSync(password, salt, 32).toString("hex");
    return `${salt}:${derived}`;
  }

  verifyPassword(password, stored) {
    const [salt, hash] = String(stored).split(":");
    if (!salt || !hash) return false;
    const derived = crypto.scryptSync(password, salt, 32).toString("hex");
    return crypto.timingSafeEqual(Buffer.from(hash, "hex"), Buffer.from(derived, "hex"));
  }

  // --- Users & Sessions ---
  createUser({ phone, username, displayName, password, publicKey = "", about = "أستخدم Anees WhatsApp", avatarUrl = "" }) {
    const now = Date.now();
    const id = "u_" + crypto.randomBytes(8).toString("hex");
    const colors = ["#0D47A1", "#1565C0", "#1E88E5", "#075E54", "#6A1B9A", "#00838F", "#2E7D32"];
    const avatarColor = colors[Math.floor(Math.random() * colors.length)];
    const passwordHash = this.hashPassword(password || crypto.randomBytes(12).toString("hex"));

    this.db.prepare(`
      INSERT INTO users (id, phone, username, display_name, about, avatar_color, avatar_url, password_hash, public_key, last_seen, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(id, phone.trim(), username.trim().toLowerCase(), displayName.trim(), about.trim(), avatarColor, avatarUrl || "", passwordHash, publicKey, now, now);

    // Auto-create "Saved Messages" personal chat for every user
    const savedChatId = `saved_${id}`;
    this.db.prepare(`
      INSERT INTO chats (id, type, name, description, avatar_color, created_by, created_at, updated_at)
      VALUES (?, 'saved', 'الرسائل المحفوظة', 'مساحتك الشخصية لحفظ الملاحظات والروابط والملفات', '#128C7E', ?, ?, ?)
    `).run(savedChatId, id, now, now);
    this.db.prepare(`
      INSERT INTO chat_members (chat_id, user_id, role, folder, joined_at)
      VALUES (?, ?, 'admin', 'favorites', ?)
    `).run(savedChatId, id, now);

    return this.getUserPublic(id);
  }

  findUserByIdentifier(identifier) {
    const q = identifier.trim();
    return this.db.prepare("SELECT * FROM users WHERE phone = ? OR username = ?").get(q, q.toLowerCase());
  }

  getUserPublic(id) {
    return this.db.prepare(`
      SELECT id, phone, username, display_name, about, avatar_color, avatar_url, public_key,
             privacy_last_seen, privacy_read_receipts, last_seen, created_at
      FROM users WHERE id = ?
    `).get(id);
  }

  listUsers(excludeUserId = null) {
    if (excludeUserId) {
      return this.db.prepare(`
        SELECT id, phone, username, display_name, about, avatar_color, avatar_url, public_key,
               privacy_last_seen, privacy_read_receipts, last_seen
        FROM users WHERE id != ? ORDER BY display_name ASC
      `).all(excludeUserId);
    }
    return this.db.prepare(`
      SELECT id, phone, username, display_name, about, avatar_color, avatar_url, public_key,
             privacy_last_seen, privacy_read_receipts, last_seen
      FROM users ORDER BY display_name ASC
    `).all();
  }

  updateUserProfile(userId, fields) {
    const u = this.getUserPublic(userId);
    if (!u) return null;
    const displayName = fields.displayName ?? u.display_name;
    const about = fields.about ?? u.about;
    const avatarUrl = fields.avatarUrl ?? u.avatar_url;
    const publicKey = fields.publicKey ?? u.public_key;
    const privacyLastSeen = fields.privacyLastSeen !== undefined ? (fields.privacyLastSeen ? 1 : 0) : u.privacy_last_seen;
    const privacyReadReceipts = fields.privacyReadReceipts !== undefined ? (fields.privacyReadReceipts ? 1 : 0) : u.privacy_read_receipts;
    this.db.prepare(`
      UPDATE users SET display_name = ?, about = ?, avatar_url = ?, public_key = ?, privacy_last_seen = ?, privacy_read_receipts = ?
      WHERE id = ?
    `).run(displayName, about, avatarUrl, publicKey, privacyLastSeen, privacyReadReceipts, userId);
    return this.getUserPublic(userId);
  }

  touchLastSeen(userId) {
    this.db.prepare("UPDATE users SET last_seen = ? WHERE id = ?").run(Date.now(), userId);
  }

  createSession(userId, deviceName = "Android Device", deviceType = "android") {
    const token = "tk_" + crypto.randomBytes(24).toString("hex");
    const now = Date.now();
    this.db.prepare(`
      INSERT INTO sessions (token, user_id, device_name, device_type, created_at, last_active)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(token, userId, deviceName, deviceType, now, now);
    return { token, user_id: userId, device_name: deviceName, device_type: deviceType, created_at: now };
  }

  getSession(token) {
    if (!token) return null;
    const s = this.db.prepare("SELECT * FROM sessions WHERE token = ?").get(token);
    if (s) {
      this.db.prepare("UPDATE sessions SET last_active = ? WHERE token = ?").run(Date.now(), token);
    }
    return s;
  }

  listSessions(userId) {
    return this.db.prepare(`
      SELECT token, device_name, device_type, created_at, last_active
      FROM sessions WHERE user_id = ? ORDER BY last_active DESC
    `).all(userId);
  }

  revokeSession(userId, token) {
    return this.db.prepare("DELETE FROM sessions WHERE user_id = ? AND token = ?").run(userId, token);
  }

  // --- Multi-Device Companion Pairing ---
  createPairingCode(deviceName = "Web Companion") {
    const code = String(Math.floor(100000 + Math.random() * 900000));
    const now = Date.now();
    const expiresAt = now + 5 * 60 * 1000; // 5 minutes
    this.db.prepare(`
      INSERT OR REPLACE INTO pairing_codes (code, device_name, status, created_at, expires_at)
      VALUES (?, ?, 'pending', ?, ?)
    `).run(code, deviceName, now, expiresAt);
    return { code, deviceName, expiresAt };
  }

  approvePairingCode(code, userId) {
    const now = Date.now();
    const row = this.db.prepare("SELECT * FROM pairing_codes WHERE code = ?").get(code.trim());
    if (!row) return { error: "رمز الربط غير موجود" };
    if (row.expires_at < now) return { error: "انتهت صلاحية رمز الربط" };
    if (row.status !== "pending") return { error: "تم استخدام رمز الربط مسبقاً" };
    const sess = this.createSession(userId, row.device_name, "companion");
    this.db.prepare(`
      UPDATE pairing_codes SET status = 'approved', user_id = ?, session_token = ? WHERE code = ?
    `).run(userId, sess.token, row.code);
    return { ok: true, session: sess };
  }

  checkPairingCode(code) {
    const row = this.db.prepare("SELECT * FROM pairing_codes WHERE code = ?").get(code.trim());
    if (!row) return { status: "invalid" };
    if (row.expires_at < Date.now() && row.status === "pending") return { status: "expired" };
    if (row.status === "approved") {
      return { status: "approved", token: row.session_token, user: this.getUserPublic(row.user_id) };
    }
    return { status: "pending", expiresAt: row.expires_at };
  }

  // --- Chats & Groups ---
  getOrCreateDirectChat(userA, userB) {
    const existing = this.db.prepare(`
      SELECT c.* FROM chats c
      JOIN chat_members m1 ON c.id = m1.chat_id AND m1.user_id = ?
      JOIN chat_members m2 ON c.id = m2.chat_id AND m2.user_id = ?
      WHERE c.type = 'direct'
      LIMIT 1
    `).get(userA, userB);
    if (existing) return existing;

    const now = Date.now();
    const id = "c_" + crypto.randomBytes(8).toString("hex");
    this.db.prepare(`
      INSERT INTO chats (id, type, name, created_by, created_at, updated_at)
      VALUES (?, 'direct', '', ?, ?, ?)
    `).run(id, userA, now, now);
    const ins = this.db.prepare("INSERT INTO chat_members (chat_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)");
    ins.run(id, userA, now);
    ins.run(id, userB, now);
    return this.db.prepare("SELECT * FROM chats WHERE id = ?").get(id);
  }

  createGroupChat(creatorId, name, description, memberIds) {
    const now = Date.now();
    const id = "g_" + crypto.randomBytes(8).toString("hex");
    this.db.prepare(`
      INSERT INTO chats (id, type, name, description, avatar_color, created_by, created_at, updated_at)
      VALUES (?, 'group', ?, ?, '#075E54', ?, ?, ?)
    `).run(id, name.trim(), (description || "").trim(), creatorId, now, now);

    const uniqueMembers = new Set([creatorId, ...memberIds]);
    const ins = this.db.prepare("INSERT OR IGNORE INTO chat_members (chat_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)");
    for (const uid of uniqueMembers) {
      ins.run(id, uid, uid === creatorId ? "admin" : "member", now);
    }
    return this.db.prepare("SELECT * FROM chats WHERE id = ?").get(id);
  }

  getChatMembers(chatId) {
    return this.db.prepare(`
      SELECT cm.*, u.username, u.phone, u.display_name, u.avatar_color, u.public_key, u.last_seen, u.privacy_last_seen
      FROM chat_members cm
      JOIN users u ON u.id = cm.user_id
      WHERE cm.chat_id = ?
    `).all(chatId);
  }

  isMember(chatId, userId) {
    return !!this.db.prepare("SELECT 1 FROM chat_members WHERE chat_id = ? AND user_id = ?").get(chatId, userId);
  }

  getUserChats(userId) {
    const rows = this.db.prepare(`
      SELECT c.*, cm.role, cm.folder, cm.muted, cm.locked, cm.archived
      FROM chats c
      JOIN chat_members cm ON c.id = cm.chat_id
      WHERE cm.user_id = ?
      ORDER BY c.updated_at DESC
    `).all(userId);

    return rows.map(chat => {
      const members = this.getChatMembers(chat.id);
      const lastMsg = this.db.prepare(`
        SELECT * FROM messages WHERE chat_id = ? ORDER BY created_at DESC LIMIT 1
      `).get(chat.id);
      const unreadRow = this.db.prepare(`
        SELECT COUNT(*) as cnt FROM messages
        WHERE chat_id = ? AND sender_id != ? AND status != 'read' AND deleted_for_all = 0
      `).get(chat.id, userId);

      let displayTitle = chat.name;
      let avatarColor = chat.avatar_color;
      let peer = null;
      if (chat.type === "direct") {
        peer = members.find(m => m.user_id !== userId) || members[0];
        if (peer) {
          displayTitle = peer.display_name;
          avatarColor = peer.avatar_color;
        }
      }
      return {
        ...chat,
        display_title: displayTitle,
        avatar_color: avatarColor,
        peer,
        members,
        last_message: lastMsg ? this.hydrateMessage(lastMsg) : null,
        unread_count: unreadRow ? unreadRow.cnt : 0
      };
    });
  }

  updateChatMemberPrefs(chatId, userId, { folder, muted, locked, archived }) {
    const cur = this.db.prepare("SELECT * FROM chat_members WHERE chat_id = ? AND user_id = ?").get(chatId, userId);
    if (!cur) return null;
    this.db.prepare(`
      UPDATE chat_members SET folder = ?, muted = ?, locked = ?, archived = ?
      WHERE chat_id = ? AND user_id = ?
    `).run(
      folder ?? cur.folder,
      muted !== undefined ? (muted ? 1 : 0) : cur.muted,
      locked !== undefined ? (locked ? 1 : 0) : cur.locked,
      archived !== undefined ? (archived ? 1 : 0) : cur.archived,
      chatId, userId
    );
    return this.db.prepare("SELECT * FROM chat_members WHERE chat_id = ? AND user_id = ?").get(chatId, userId);
  }

  updateChatSettings(chatId, { disappearingSec, pinnedMessageId, name, description }) {
    const cur = this.db.prepare("SELECT * FROM chats WHERE id = ?").get(chatId);
    if (!cur) return null;
    this.db.prepare(`
      UPDATE chats SET disappearing_sec = ?, pinned_message_id = ?, name = ?, description = ?, updated_at = ?
      WHERE id = ?
    `).run(
      disappearingSec !== undefined ? disappearingSec : cur.disappearing_sec,
      pinnedMessageId !== undefined ? pinnedMessageId : cur.pinned_message_id,
      name !== undefined ? name : cur.name,
      description !== undefined ? description : cur.description,
      Date.now(), chatId
    );
    return this.db.prepare("SELECT * FROM chats WHERE id = ?").get(chatId);
  }

  // --- Messages ---
  hydrateMessage(row) {
    if (!row) return null;
    const sender = this.getUserPublic(row.sender_id);
    return {
      ...row,
      sender_name: sender ? sender.display_name : "مستخدم",
      reactions: JSON.parse(row.reactions_json || "{}"),
      starred_by: JSON.parse(row.starred_by_json || "[]"),
      viewed_by: JSON.parse(row.viewed_by_json || "[]"),
      poll: row.poll_json ? JSON.parse(row.poll_json) : null
    };
  }

  createMessage(msg) {
    // Idempotency by client_id
    if (msg.clientId) {
      const dup = this.db.prepare("SELECT * FROM messages WHERE client_id = ? AND sender_id = ?").get(msg.clientId, msg.senderId);
      if (dup) return this.hydrateMessage(dup);
    }
    const now = Date.now();
    const id = "m_" + crypto.randomBytes(8).toString("hex");
    const chat = this.db.prepare("SELECT * FROM chats WHERE id = ?").get(msg.chatId);
    const expiresAt = msg.expiresAt || (chat && chat.disappearing_sec > 0 ? now + chat.disappearing_sec * 1000 : 0);

    let pollJson = "";
    if (msg.type === "poll" && msg.poll) {
      pollJson = JSON.stringify({
        question: msg.poll.question,
        options: (msg.poll.options || []).map((text, idx) => ({ id: idx, text, votes: [] }))
      });
    }

    this.db.prepare(`
      INSERT INTO messages (
        id, client_id, chat_id, sender_id, type, body, encrypted, iv,
        media_url, media_name, media_mime, media_size, media_duration,
        reply_to_id, view_once, expires_at, poll_json, status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'sent', ?)
    `).run(
      id, msg.clientId || null, msg.chatId, msg.senderId, msg.type || "text",
      msg.body || "", msg.encrypted ? 1 : 0, msg.iv || "",
      msg.mediaUrl || "", msg.mediaName || "", msg.mediaMime || "",
      msg.mediaSize || 0, msg.mediaDuration || 0,
      msg.replyToId || null, msg.viewOnce ? 1 : 0, expiresAt, pollJson, now
    );

    this.db.prepare("UPDATE chats SET updated_at = ? WHERE id = ?").run(now, msg.chatId);
    return this.hydrateMessage(this.db.prepare("SELECT * FROM messages WHERE id = ?").get(id));
  }

  getMessages(chatId, limit = 100, beforeTs = null) {
    const now = Date.now();
    // Prune expired disappearing messages first
    this.db.prepare("DELETE FROM messages WHERE chat_id = ? AND expires_at > 0 AND expires_at <= ?").run(chatId, now);

    let rows;
    if (beforeTs) {
      rows = this.db.prepare(`
        SELECT * FROM messages WHERE chat_id = ? AND created_at < ?
        ORDER BY created_at DESC LIMIT ?
      `).all(chatId, beforeTs, limit);
    } else {
      rows = this.db.prepare(`
        SELECT * FROM messages WHERE chat_id = ?
        ORDER BY created_at DESC LIMIT ?
      `).all(chatId, limit);
    }
    return rows.reverse().map(r => this.hydrateMessage(r));
  }

  updateMessageStatus(messageId, status) {
    const order = { sent: 1, delivered: 2, read: 3 };
    const cur = this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId);
    if (!cur) return null;
    if ((order[status] || 0) > (order[cur.status] || 0)) {
      this.db.prepare("UPDATE messages SET status = ? WHERE id = ?").run(status, messageId);
    }
    return this.hydrateMessage(this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId));
  }

  markChatRead(chatId, readerId) {
    const updated = this.db.prepare(`
      SELECT id FROM messages WHERE chat_id = ? AND sender_id != ? AND status != 'read'
    `).all(chatId, readerId);
    this.db.prepare(`
      UPDATE messages SET status = 'read' WHERE chat_id = ? AND sender_id != ? AND status != 'read'
    `).run(chatId, readerId);
    return updated.map(r => r.id);
  }

  editMessage(messageId, userId, newBody) {
    const cur = this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId);
    if (!cur || cur.sender_id !== userId) return null;
    this.db.prepare("UPDATE messages SET body = ?, edited_at = ? WHERE id = ?").run(newBody, Date.now(), messageId);
    return this.hydrateMessage(this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId));
  }

  deleteMessageForAll(messageId, userId) {
    const cur = this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId);
    if (!cur || cur.sender_id !== userId) return null;
    this.db.prepare("UPDATE messages SET deleted_for_all = 1, body = 'تم حذف هذه الرسالة', media_url = '' WHERE id = ?").run(messageId);
    return this.hydrateMessage(this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId));
  }

  toggleReaction(messageId, userId, emoji) {
    const cur = this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId);
    if (!cur) return null;
    const reactions = JSON.parse(cur.reactions_json || "{}");
    if (reactions[userId] === emoji) delete reactions[userId];
    else reactions[userId] = emoji;
    this.db.prepare("UPDATE messages SET reactions_json = ? WHERE id = ?").run(JSON.stringify(reactions), messageId);
    return this.hydrateMessage(this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId));
  }

  toggleStar(messageId, userId) {
    const cur = this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId);
    if (!cur) return null;
    const starred = new Set(JSON.parse(cur.starred_by_json || "[]"));
    if (starred.has(userId)) starred.delete(userId);
    else starred.add(userId);
    this.db.prepare("UPDATE messages SET starred_by_json = ? WHERE id = ?").run(JSON.stringify([...starred]), messageId);
    return this.hydrateMessage(this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId));
  }

  markViewOnceOpened(messageId, userId) {
    const cur = this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId);
    if (!cur || !cur.view_once) return null;
    const viewed = new Set(JSON.parse(cur.viewed_by_json || "[]"));
    viewed.add(userId);
    this.db.prepare("UPDATE messages SET viewed_by_json = ? WHERE id = ?").run(JSON.stringify([...viewed]), messageId);
    return this.hydrateMessage(this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId));
  }

  votePoll(messageId, userId, optionId) {
    const cur = this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId);
    if (!cur || !cur.poll_json) return null;
    const poll = JSON.parse(cur.poll_json);
    for (const opt of poll.options) {
      opt.votes = opt.votes.filter(u => u !== userId);
      if (opt.id === optionId) opt.votes.push(userId);
    }
    this.db.prepare("UPDATE messages SET poll_json = ? WHERE id = ?").run(JSON.stringify(poll), messageId);
    return this.hydrateMessage(this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId));
  }

  searchMessages(userId, query) {
    const like = `%${query.trim()}%`;
    const rows = this.db.prepare(`
      SELECT m.* FROM messages m
      JOIN chat_members cm ON cm.chat_id = m.chat_id AND cm.user_id = ?
      WHERE m.deleted_for_all = 0 AND m.body LIKE ?
      ORDER BY m.created_at DESC LIMIT 50
    `).all(userId, like);
    return rows.map(r => this.hydrateMessage(r));
  }

  // --- Scheduled Messages ---
  scheduleMessage({ chatId, senderId, body, sendAt }) {
    const id = "sch_" + crypto.randomBytes(6).toString("hex");
    const now = Date.now();
    this.db.prepare(`
      INSERT INTO scheduled_messages (id, chat_id, sender_id, body, send_at, status, created_at)
      VALUES (?, ?, ?, ?, ?, 'pending', ?)
    `).run(id, chatId, senderId, body, sendAt, now);
    return this.db.prepare("SELECT * FROM scheduled_messages WHERE id = ?").get(id);
  }

  listScheduledMessages(userId, chatId = null) {
    if (chatId) {
      return this.db.prepare(`
        SELECT * FROM scheduled_messages WHERE sender_id = ? AND chat_id = ? AND status = 'pending' ORDER BY send_at ASC
      `).all(userId, chatId);
    }
    return this.db.prepare(`
      SELECT * FROM scheduled_messages WHERE sender_id = ? AND status = 'pending' ORDER BY send_at ASC
    `).all(userId);
  }

  cancelScheduledMessage(id, userId) {
    return this.db.prepare("UPDATE scheduled_messages SET status = 'canceled' WHERE id = ? AND sender_id = ?").run(id, userId);
  }

  popDueScheduledMessages() {
    const now = Date.now();
    const due = this.db.prepare("SELECT * FROM scheduled_messages WHERE status = 'pending' AND send_at <= ?").all(now);
    for (const item of due) {
      this.db.prepare("UPDATE scheduled_messages SET status = 'sent' WHERE id = ?").run(item.id);
    }
    return due;
  }

  // --- Statuses (24h Stories) ---
  createStatus({ userId, type = "text", textContent = "", bgColor = "#075E54", mediaUrl = "" }) {
    const id = "st_" + crypto.randomBytes(6).toString("hex");
    const now = Date.now();
    const expiresAt = now + 24 * 60 * 60 * 1000;
    this.db.prepare(`
      INSERT INTO statuses (id, user_id, type, text_content, bg_color, media_url, created_at, expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(id, userId, type, textContent, bgColor, mediaUrl, now, expiresAt);
    return this.hydrateStatus(this.db.prepare("SELECT * FROM statuses WHERE id = ?").get(id));
  }

  hydrateStatus(row) {
    if (!row) return null;
    const u = this.getUserPublic(row.user_id);
    return {
      ...row,
      user_name: u ? u.display_name : "مستخدم",
      user_avatar_color: u ? u.avatar_color : "#075E54",
      viewers: JSON.parse(row.viewers_json || "[]")
    };
  }

  listActiveStatuses() {
    const now = Date.now();
    this.db.prepare("DELETE FROM statuses WHERE expires_at <= ?").run(now);
    const rows = this.db.prepare("SELECT * FROM statuses WHERE expires_at > ? ORDER BY created_at DESC").all(now);
    return rows.map(r => this.hydrateStatus(r));
  }

  markStatusViewed(statusId, viewerId) {
    const row = this.db.prepare("SELECT * FROM statuses WHERE id = ?").get(statusId);
    if (!row) return null;
    const viewers = new Set(JSON.parse(row.viewers_json || "[]"));
    viewers.add(viewerId);
    this.db.prepare("UPDATE statuses SET viewers_json = ? WHERE id = ?").run(JSON.stringify([...viewers]), statusId);
    return this.hydrateStatus(this.db.prepare("SELECT * FROM statuses WHERE id = ?").get(statusId));
  }

  // --- Call Logs ---
  logCall({ callerId, calleeId, callType = "audio", status = "ringing" }) {
    const id = "call_" + crypto.randomBytes(6).toString("hex");
    const now = Date.now();
    this.db.prepare(`
      INSERT INTO call_logs (id, caller_id, callee_id, call_type, status, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(id, callerId, calleeId, callType, status, now);
    return this.db.prepare("SELECT * FROM call_logs WHERE id = ?").get(id);
  }

  updateCall(callId, status, durationSec = 0) {
    this.db.prepare("UPDATE call_logs SET status = ?, duration_sec = ? WHERE id = ?").run(status, durationSec, callId);
    return this.db.prepare("SELECT * FROM call_logs WHERE id = ?").get(callId);
  }

  listCallLogs(userId) {
    const rows = this.db.prepare(`
      SELECT * FROM call_logs WHERE caller_id = ? OR callee_id = ? ORDER BY created_at DESC LIMIT 50
    `).all(userId, userId);
    return rows.map(r => {
      const peerId = r.caller_id === userId ? r.callee_id : r.caller_id;
      const peer = this.getUserPublic(peerId);
      return { ...r, direction: r.caller_id === userId ? "outgoing" : "incoming", peer_name: peer ? peer.display_name : "مستخدم" };
    });
  }

  // --- Encrypted Backup Export ---
  exportUserBackup(userId) {
    const chats = this.getUserChats(userId);
    const messagesByChat = {};
    for (const c of chats) {
      messagesByChat[c.id] = this.getMessages(c.id, 500);
    }
    return {
      format: "anees-whatsapp-backup-v1",
      exportedAt: Date.now(),
      user: this.getUserPublic(userId),
      chats,
      messagesByChat
    };
  }

  close() {
    this.db.close();
  }
}

module.exports = { AneesDatabase };
