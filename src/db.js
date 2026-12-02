const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { DatabaseSync } = require("node:sqlite");

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const STATUS_ORDER = { FAILED: 0, PENDING: 1, SENDING: 2, SENT: 3, DELIVERED: 4, READ: 5 };

function normalizeStatus(st) {
  const up = String(st || "SENT").toUpperCase();
  return STATUS_ORDER[up] !== undefined ? up : "SENT";
}

function normalizePhone(raw, defaultCountryCode = "+967") {
  let digits = String(raw || "").trim().replace(/[^\d+]/g, "");
  if (!digits) return "";
  if (digits.startsWith("00")) digits = "+" + digits.slice(2);
  if (!digits.startsWith("+")) {
    digits = digits.replace(/^0+/, "");
    digits = defaultCountryCode + digits;
  }
  return digits;
}

function computePhoneHmac(phone, secret) {
  const norm = normalizePhone(phone);
  return crypto.createHmac("sha256", secret).update(norm).digest("hex");
}

class AneesDatabase {
  constructor(dbPath, { contactHmacSecret = process.env.CONTACT_HMAC_SECRET || "anees-whatsapp-contacts-hmac-v3" } = {}) {
    this.dbPath = dbPath;
    this.contactHmacSecret = contactHmacSecret;
    const dir = path.dirname(dbPath);
    fs.mkdirSync(dir, { recursive: true });
    this.db = new DatabaseSync(dbPath);
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA foreign_keys = ON;");
    this.db.exec("PRAGMA synchronous = NORMAL;");
    this.db.exec("PRAGMA busy_timeout = 5000;");
    this.initSchema();
    this.runMigrations();
  }

  runInTransaction(fn) {
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const result = fn();
      this.db.exec("COMMIT;");
      return result;
    } catch (err) {
      try { this.db.exec("ROLLBACK;"); } catch { }
      throw err;
    }
  }

  safeAddColumn(table, columnDef) {
    try {
      this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${columnDef};`);
    } catch {
      // column already exists
    }
  }

  initSchema() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        phone TEXT UNIQUE NOT NULL,
        phone_hmac TEXT DEFAULT '',
        username TEXT UNIQUE NOT NULL,
        display_name TEXT NOT NULL,
        about TEXT DEFAULT 'أستخدم Anees WhatsApp',
        avatar_color TEXT DEFAULT '#1565C0',
        avatar_url TEXT DEFAULT '',
        password_hash TEXT NOT NULL,
        public_key TEXT DEFAULT '',
        two_step_pin_hash TEXT DEFAULT '',
        two_step_email TEXT DEFAULT '',
        two_step_enabled INTEGER NOT NULL DEFAULT 0,
        privacy_last_seen INTEGER DEFAULT 1,
        privacy_read_receipts INTEGER DEFAULT 1,
        last_seen INTEGER DEFAULT 0,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS otp_codes (
        phone TEXT PRIMARY KEY,
        code TEXT NOT NULL,
        verified_token TEXT DEFAULT '',
        pending_email TEXT DEFAULT '',
        attempts INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS user_devices (
        device_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        device_name TEXT NOT NULL,
        device_type TEXT NOT NULL DEFAULT 'android',
        is_primary INTEGER NOT NULL DEFAULT 0,
        revoked INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        last_active INTEGER NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );
      CREATE INDEX IF NOT EXISTS idx_user_devices_user ON user_devices(user_id);

      CREATE TABLE IF NOT EXISTS device_keys (
        device_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        identity_key_pub TEXT NOT NULL,
        signed_prekey_id INTEGER NOT NULL DEFAULT 1,
        signed_prekey_pub TEXT DEFAULT '',
        signed_prekey_sig TEXT DEFAULT '',
        one_time_prekeys_json TEXT DEFAULT '[]',
        rotated_at INTEGER NOT NULL,
        FOREIGN KEY (device_id) REFERENCES user_devices(device_id) ON DELETE CASCADE,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );
      CREATE INDEX IF NOT EXISTS idx_device_keys_user ON device_keys(user_id);

      CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        refresh_token TEXT DEFAULT '',
        device_id TEXT DEFAULT '',
        user_id TEXT NOT NULL,
        device_name TEXT NOT NULL,
        device_type TEXT NOT NULL,
        expires_at INTEGER DEFAULT 0,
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

      CREATE TABLE IF NOT EXISTS contacts (
        owner_user_id TEXT NOT NULL,
        contact_user_id TEXT NOT NULL,
        nickname TEXT DEFAULT '',
        is_favorite INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (owner_user_id, contact_user_id),
        FOREIGN KEY (owner_user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (contact_user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS blocked_users (
        blocker_id TEXT NOT NULL,
        blocked_id TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (blocker_id, blocked_id),
        FOREIGN KEY (blocker_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (blocked_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS privacy_settings (
        user_id TEXT PRIMARY KEY,
        last_seen_scope TEXT NOT NULL DEFAULT 'everyone',
        profile_photo_scope TEXT NOT NULL DEFAULT 'everyone',
        about_scope TEXT NOT NULL DEFAULT 'everyone',
        groups_add_scope TEXT NOT NULL DEFAULT 'everyone',
        status_scope TEXT NOT NULL DEFAULT 'everyone',
        read_receipts INTEGER NOT NULL DEFAULT 1,
        updated_at INTEGER NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS chats (
        id TEXT PRIMARY KEY,
        type TEXT NOT NULL,
        name TEXT DEFAULT '',
        description TEXT DEFAULT '',
        avatar_color TEXT DEFAULT '#1565C0',
        avatar_url TEXT DEFAULT '',
        only_admins_send INTEGER NOT NULL DEFAULT 0,
        disappearing_sec INTEGER DEFAULT 0,
        pinned_message_id TEXT,
        created_by TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS chat_members (
        chat_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'member',
        folder TEXT NOT NULL DEFAULT 'all',
        muted INTEGER NOT NULL DEFAULT 0,
        locked INTEGER NOT NULL DEFAULT 0,
        archived INTEGER NOT NULL DEFAULT 0,
        joined_at INTEGER NOT NULL,
        PRIMARY KEY (chat_id, user_id),
        FOREIGN KEY (chat_id) REFERENCES chats(id) ON DELETE CASCADE,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS group_invitations (
        code TEXT PRIMARY KEY,
        chat_id TEXT NOT NULL,
        created_by TEXT NOT NULL,
        expires_at INTEGER DEFAULT 0,
        revoked INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        FOREIGN KEY (chat_id) REFERENCES chats(id) ON DELETE CASCADE,
        FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS messages (
        id TEXT PRIMARY KEY,
        client_id TEXT,
        idempotency_key TEXT,
        chat_id TEXT NOT NULL,
        sender_id TEXT NOT NULL,
        type TEXT NOT NULL DEFAULT 'text',
        body TEXT DEFAULT '',
        encrypted INTEGER NOT NULL DEFAULT 0,
        iv TEXT DEFAULT '',
        encryption_scheme TEXT DEFAULT 'none',
        metadata_json TEXT DEFAULT '{}',
        media_url TEXT DEFAULT '',
        media_name TEXT DEFAULT '',
        media_mime TEXT DEFAULT '',
        media_size INTEGER DEFAULT 0,
        media_duration INTEGER DEFAULT 0,
        reply_to_id TEXT,
        forwarded_from_id TEXT,
        is_forwarded INTEGER NOT NULL DEFAULT 0,
        view_once INTEGER NOT NULL DEFAULT 0,
        viewed_by_json TEXT DEFAULT '[]',
        expires_at INTEGER DEFAULT 0,
        edited_at INTEGER DEFAULT 0,
        deleted_for_all INTEGER NOT NULL DEFAULT 0,
        deleted_at INTEGER DEFAULT 0,
        deleted_for_json TEXT DEFAULT '[]',
        reactions_json TEXT DEFAULT '{}',
        starred_by_json TEXT DEFAULT '[]',
        poll_json TEXT DEFAULT '',
        status TEXT NOT NULL DEFAULT 'SENT',
        delivered_at INTEGER DEFAULT 0,
        read_at INTEGER DEFAULT 0,
        server_seq INTEGER DEFAULT 0,
        created_at INTEGER NOT NULL,
        FOREIGN KEY (chat_id) REFERENCES chats(id) ON DELETE CASCADE,
        FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_messages_chat_time ON messages(chat_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_messages_client_id ON messages(client_id);

      CREATE TABLE IF NOT EXISTS message_edit_history (
        id TEXT PRIMARY KEY,
        message_id TEXT NOT NULL,
        previous_body TEXT NOT NULL,
        edited_at INTEGER NOT NULL,
        FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS pending_deliveries (
        message_id TEXT NOT NULL,
        recipient_id TEXT NOT NULL,
        chat_id TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'SENT',
        created_at INTEGER NOT NULL,
        delivered_at INTEGER DEFAULT 0,
        PRIMARY KEY (message_id, recipient_id),
        FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE,
        FOREIGN KEY (recipient_id) REFERENCES users(id) ON DELETE CASCADE
      );
      CREATE INDEX IF NOT EXISTS idx_pending_deliveries_recip ON pending_deliveries(recipient_id, status);

      CREATE TABLE IF NOT EXISTS sync_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT UNIQUE NOT NULL,
        user_id TEXT NOT NULL,
        chat_id TEXT DEFAULT '',
        event_type TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );
      CREATE INDEX IF NOT EXISTS idx_sync_events_user_seq ON sync_events(user_id, seq);

      CREATE TABLE IF NOT EXISTS channels (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT DEFAULT '',
        owner_id TEXT NOT NULL,
        avatar_color TEXT DEFAULT '#1565C0',
        verified INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS channel_followers (
        channel_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        muted INTEGER NOT NULL DEFAULT 0,
        followed_at INTEGER NOT NULL,
        PRIMARY KEY (channel_id, user_id),
        FOREIGN KEY (channel_id) REFERENCES channels(id) ON DELETE CASCADE,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS channel_posts (
        id TEXT PRIMARY KEY,
        channel_id TEXT NOT NULL,
        author_id TEXT NOT NULL,
        body TEXT DEFAULT '',
        media_url TEXT DEFAULT '',
        created_at INTEGER NOT NULL,
        FOREIGN KEY (channel_id) REFERENCES channels(id) ON DELETE CASCADE,
        FOREIGN KEY (author_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS scheduled_messages (
        id TEXT PRIMARY KEY,
        chat_id TEXT NOT NULL,
        sender_id TEXT NOT NULL,
        body TEXT NOT NULL,
        send_at INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        created_at INTEGER NOT NULL,
        FOREIGN KEY (chat_id) REFERENCES chats(id) ON DELETE CASCADE,
        FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS statuses (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        type TEXT NOT NULL DEFAULT 'text',
        text_content TEXT DEFAULT '',
        bg_color TEXT DEFAULT '#0D47A1',
        media_url TEXT DEFAULT '',
        privacy_scope TEXT DEFAULT 'everyone',
        viewers_json TEXT DEFAULT '[]',
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS call_logs (
        id TEXT PRIMARY KEY,
        caller_id TEXT NOT NULL,
        callee_id TEXT NOT NULL,
        call_type TEXT NOT NULL DEFAULT 'audio',
        status TEXT NOT NULL DEFAULT 'ringing',
        duration_sec INTEGER DEFAULT 0,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS notification_tokens (
        token TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        device_id TEXT DEFAULT '',
        platform TEXT NOT NULL DEFAULT 'android',
        updated_at INTEGER NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS media_files (
        id TEXT PRIMARY KEY,
        uploader_id TEXT NOT NULL,
        stored_name TEXT UNIQUE NOT NULL,
        orig_name TEXT NOT NULL,
        mime_type TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        encrypted INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        FOREIGN KEY (uploader_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS backup_metadata (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        message_count INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS audit_events (
        id TEXT PRIMARY KEY,
        user_id TEXT,
        action TEXT NOT NULL,
        details_json TEXT DEFAULT '{}',
        ip TEXT DEFAULT '',
        created_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_audit_user_time ON audit_events(user_id, created_at DESC);
    `);
  }

  runMigrations() {
    // Non-destructive column upgrades for any existing v1/v2 SQLite database
    this.safeAddColumn("users", "avatar_url TEXT DEFAULT ''");
    this.safeAddColumn("users", "phone_hmac TEXT DEFAULT ''");
    this.safeAddColumn("users", "email TEXT DEFAULT ''");
    this.safeAddColumn("users", "two_step_pin_hash TEXT DEFAULT ''");
    this.safeAddColumn("users", "two_step_email TEXT DEFAULT ''");
    this.safeAddColumn("users", "two_step_enabled INTEGER NOT NULL DEFAULT 0");
    this.safeAddColumn("otp_codes", "pending_email TEXT DEFAULT ''");
    this.safeAddColumn("sessions", "refresh_token TEXT DEFAULT ''");
    this.safeAddColumn("sessions", "device_id TEXT DEFAULT ''");
    this.safeAddColumn("sessions", "expires_at INTEGER DEFAULT 0");
    this.safeAddColumn("chats", "avatar_url TEXT DEFAULT ''");
    this.safeAddColumn("chats", "only_admins_send INTEGER NOT NULL DEFAULT 0");
    this.safeAddColumn("statuses", "privacy_scope TEXT DEFAULT 'everyone'");

    this.safeAddColumn("messages", "idempotency_key TEXT");
    this.safeAddColumn("messages", "encryption_scheme TEXT DEFAULT 'none'");
    this.safeAddColumn("messages", "metadata_json TEXT DEFAULT '{}'");
    this.safeAddColumn("messages", "forwarded_from_id TEXT");
    this.safeAddColumn("messages", "is_forwarded INTEGER NOT NULL DEFAULT 0");
    this.safeAddColumn("messages", "deleted_at INTEGER DEFAULT 0");
    this.safeAddColumn("messages", "deleted_for_json TEXT DEFAULT '[]'");
    this.safeAddColumn("messages", "delivered_at INTEGER DEFAULT 0");
    this.safeAddColumn("messages", "read_at INTEGER DEFAULT 0");
    this.safeAddColumn("messages", "server_seq INTEGER DEFAULT 0");

    // Unique index enforcing strict per-sender idempotency
    this.db.exec(`
      CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_sender_idem
      ON messages(sender_id, idempotency_key)
      WHERE idempotency_key IS NOT NULL AND idempotency_key != '';
    `);

    // Backfill phone_hmac for any pre-v3 users
    const missingHmac = this.db.prepare("SELECT id, phone FROM users WHERE phone_hmac IS NULL OR phone_hmac = ''").all();
    for (const u of missingHmac) {
      this.db.prepare("UPDATE users SET phone_hmac = ? WHERE id = ?")
        .run(computePhoneHmac(u.phone, this.contactHmacSecret), u.id);
    }

    // Normalize legacy lowercase message statuses to canonical uppercase
    this.db.exec(`
      UPDATE messages SET status = UPPER(status)
      WHERE status IN ('pending','sending','sent','delivered','read','failed');
    `);

    this.db.prepare("INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (3, 'v3_messaging_engine_full', ?)")
      .run(Date.now());
  }

  // --- Audit Trail ---
  recordAuditEvent({ userId = null, action, details = {}, ip = "" }) {
    this.db.prepare(`
      INSERT INTO audit_events (id, user_id, action, details_json, ip, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(crypto.randomUUID(), userId, action, JSON.stringify(details), ip || "", Date.now());
  }

  listAuditEvents(userId, limit = 50) {
    return this.db.prepare(`
      SELECT id, action, details_json, ip, created_at
      FROM audit_events WHERE user_id = ? ORDER BY created_at DESC LIMIT ?
    `).all(userId, limit).map(r => ({ ...r, details: JSON.parse(r.details_json || "{}") }));
  }

  // --- Phone OTP Verification ---
  createOtp(phone, pendingEmail = "") {
    const cleanPhone = normalizePhone(phone) || phone.trim();
    const code = String(crypto.randomInt(100000, 1000000));
    const now = Date.now();
    const expiresAt = now + 5 * 60 * 1000;
    const cleanPendingEmail = String(pendingEmail || "").trim().toLowerCase();
    this.db.prepare(`
      INSERT OR REPLACE INTO otp_codes (phone, code, verified_token, pending_email, attempts, created_at, expires_at)
      VALUES (?, ?, '', ?, 0, ?, ?)
    `).run(cleanPhone, code, cleanPendingEmail, now, expiresAt);
    return { phone: cleanPhone, code, expiresAt, pendingEmail: cleanPendingEmail };
  }

  verifyOtp(phone, code) {
    const cleanPhone = normalizePhone(phone) || phone.trim();
    const row = this.db.prepare("SELECT * FROM otp_codes WHERE phone = ?").get(cleanPhone);
    if (!row) return { error: "لم يتم طلب رمز تحقق لهذا الرقم" };
    if (row.expires_at < Date.now()) return { error: "انتهت صلاحية رمز التحقق، أعد الإرسال" };
    if (row.attempts >= 5) return { error: "تم تجاوز عدد المحاولات، اطلب رمزاً جديداً" };
    if (row.code !== String(code).trim()) {
      this.db.prepare("UPDATE otp_codes SET attempts = attempts + 1 WHERE phone = ?").run(cleanPhone);
      return { error: "رمز التحقق غير صحيح" };
    }
    const verifiedToken = "otp_" + crypto.randomBytes(20).toString("hex");
    this.db.prepare("UPDATE otp_codes SET verified_token = ? WHERE phone = ?").run(verifiedToken, cleanPhone);
    return { ok: true, phone: cleanPhone, verifiedToken, pendingEmail: row.pending_email || "" };
  }

  getPendingOtpEmail(phone, verifiedToken) {
    const cleanPhone = normalizePhone(phone) || phone.trim();
    const row = this.db.prepare("SELECT pending_email FROM otp_codes WHERE phone = ? AND verified_token = ?").get(cleanPhone, verifiedToken);
    return row?.pending_email || "";
  }

  consumeVerifiedOtp(phone, verifiedToken) {
    const cleanPhone = normalizePhone(phone) || phone.trim();
    const row = this.db.prepare("SELECT * FROM otp_codes WHERE phone = ? AND verified_token = ?").get(cleanPhone, verifiedToken);
    if (!row || !verifiedToken) return false;
    this.db.prepare("DELETE FROM otp_codes WHERE phone = ?").run(cleanPhone);
    return true;
  }

  checkVerifiedOtpPending(phone, verifiedToken) {
    const cleanPhone = normalizePhone(phone) || phone.trim();
    const row = this.db.prepare("SELECT * FROM otp_codes WHERE phone = ? AND verified_token = ?").get(cleanPhone, verifiedToken);
    if (!row || !verifiedToken) return { error: "انتهت جلسة التحقق، أعد التحقق من رقم الهاتف" };
    if (row.expires_at < Date.now()) return { error: "انتهت صلاحية جلسة التحقق، أعد المحاولة" };
    if (row.attempts >= 10) return { error: "تم تجاوز عدد محاولات التحقق بخطوتين، اطلب رمز OTP جديداً" };
    return { ok: true, phone: cleanPhone };
  }

  recordTwoStepAttemptFailure(phone) {
    const cleanPhone = normalizePhone(phone) || phone.trim();
    this.db.prepare("UPDATE otp_codes SET attempts = attempts + 1 WHERE phone = ?").run(cleanPhone);
  }

  // --- Password Hashing (scrypt) ---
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

  // --- Users, Devices, Sessions & Privacy ---
  createUser({ phone, username, displayName, password, publicKey = "", about = "أستخدم Anees WhatsApp", avatarUrl = "" }) {
    const now = Date.now();
    const id = crypto.randomUUID();
    const normPhone = normalizePhone(phone) || phone.trim();
    const phoneHmac = computePhoneHmac(normPhone, this.contactHmacSecret);
    const colors = ["#0D47A1", "#1565C0", "#1E88E5", "#075E54", "#6A1B9A", "#00838F", "#2E7D32"];
    const avatarColor = colors[crypto.randomInt(0, colors.length)];
    const passwordHash = this.hashPassword(password || crypto.randomBytes(16).toString("hex"));

    this.runInTransaction(() => {
      this.db.prepare(`
        INSERT INTO users (id, phone, phone_hmac, username, display_name, about, avatar_color, avatar_url, password_hash, public_key, last_seen, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(id, normPhone, phoneHmac, username.trim().toLowerCase(), displayName.trim(), about.trim(), avatarColor, avatarUrl || "", passwordHash, publicKey, now, now);

      this.db.prepare(`
        INSERT OR IGNORE INTO privacy_settings (user_id, last_seen_scope, profile_photo_scope, about_scope, groups_add_scope, status_scope, read_receipts, updated_at)
        VALUES (?, 'everyone', 'everyone', 'everyone', 'everyone', 'everyone', 1, ?)
      `).run(id, now);

      const savedChatId = `saved_${id}`;
      this.db.prepare(`
        INSERT INTO chats (id, type, name, description, avatar_color, created_by, created_at, updated_at)
        VALUES (?, 'saved', 'الرسائل المحفوظة', 'مساحتك الشخصية لحفظ الملاحظات والروابط والملفات', '#1565C0', ?, ?, ?)
      `).run(savedChatId, id, now, now);
      this.db.prepare(`
        INSERT INTO chat_members (chat_id, user_id, role, folder, joined_at)
        VALUES (?, ?, 'admin', 'favorites', ?)
      `).run(savedChatId, id, now);
    });

    return this.getUserPublic(id);
  }

  findUserByIdentifier(identifier) {
    const q = String(identifier || "").trim();
    const norm = normalizePhone(q);
    return this.db.prepare("SELECT * FROM users WHERE phone = ? OR phone = ? OR username = ?")
      .get(q, norm, q.toLowerCase());
  }

  getPrivacySettings(userId) {
    const row = this.db.prepare("SELECT * FROM privacy_settings WHERE user_id = ?").get(userId);
    if (row) return row;
    const u = this.db.prepare("SELECT privacy_last_seen, privacy_read_receipts FROM users WHERE id = ?").get(userId);
    return {
      user_id: userId,
      last_seen_scope: u && !u.privacy_last_seen ? "nobody" : "everyone",
      profile_photo_scope: "everyone",
      about_scope: "everyone",
      groups_add_scope: "everyone",
      status_scope: "everyone",
      read_receipts: u ? u.privacy_read_receipts : 1,
      updated_at: Date.now()
    };
  }

  updatePrivacySettings(userId, fields) {
    const cur = this.getPrivacySettings(userId);
    const valid = new Set(["everyone", "contacts", "nobody"]);
    const pick = (v, fb) => (valid.has(v) ? v : fb);
    const next = {
      last_seen_scope: pick(fields.lastSeenScope ?? fields.last_seen_scope, cur.last_seen_scope),
      profile_photo_scope: pick(fields.profilePhotoScope ?? fields.profile_photo_scope, cur.profile_photo_scope),
      about_scope: pick(fields.aboutScope ?? fields.about_scope, cur.about_scope),
      groups_add_scope: pick(fields.groupsAddScope ?? fields.groups_add_scope, cur.groups_add_scope),
      status_scope: pick(fields.statusScope ?? fields.status_scope, cur.status_scope),
      read_receipts: fields.readReceipts !== undefined ? (fields.readReceipts ? 1 : 0)
        : (fields.read_receipts !== undefined ? (fields.read_receipts ? 1 : 0) : cur.read_receipts)
    };
    const now = Date.now();
    this.db.prepare(`
      INSERT OR REPLACE INTO privacy_settings
      (user_id, last_seen_scope, profile_photo_scope, about_scope, groups_add_scope, status_scope, read_receipts, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(userId, next.last_seen_scope, next.profile_photo_scope, next.about_scope, next.groups_add_scope, next.status_scope, next.read_receipts, now);

    // Keep legacy user flags synchronized
    this.db.prepare("UPDATE users SET privacy_last_seen = ?, privacy_read_receipts = ? WHERE id = ?")
      .run(next.last_seen_scope === "nobody" ? 0 : 1, next.read_receipts, userId);

    return this.getPrivacySettings(userId);
  }

  canViewerSeeScope(ownerId, viewerId, scope) {
    if (!viewerId || ownerId === viewerId) return true;
    if (this.isBlockedEitherWay(ownerId, viewerId)) return false;
    if (scope === "everyone") return true;
    if (scope === "nobody") return false;
    // scope === 'contacts'
    return !!this.db.prepare("SELECT 1 FROM contacts WHERE owner_user_id = ? AND contact_user_id = ?").get(ownerId, viewerId);
  }

  getUserPublic(id, viewerId = null) {
    const u = this.db.prepare(`
      SELECT id, phone, email, username, display_name, about, avatar_color, avatar_url, public_key,
             two_step_enabled, two_step_email,
             privacy_last_seen, privacy_read_receipts, last_seen, created_at
      FROM users WHERE id = ?
    `).get(id);
    if (!u) return null;
    u.two_step_enabled = Boolean(u.two_step_enabled);
    if (viewerId && viewerId !== id) {
      u.email = ""; // Never expose private verification email to other users
      u.two_step_email = "";
      const priv = this.getPrivacySettings(id);
      if (!this.canViewerSeeScope(id, viewerId, priv.last_seen_scope)) u.last_seen = 0;
      if (!this.canViewerSeeScope(id, viewerId, priv.about_scope)) u.about = "";
      if (!this.canViewerSeeScope(id, viewerId, priv.profile_photo_scope)) u.avatar_url = "";
    }
    return u;
  }

  listUsers(excludeUserId = null) {
    const rows = excludeUserId
      ? this.db.prepare("SELECT id FROM users WHERE id != ? ORDER BY display_name ASC").all(excludeUserId)
      : this.db.prepare("SELECT id FROM users ORDER BY display_name ASC").all();
    const out = [];
    for (const r of rows) {
      if (excludeUserId && this.isBlockedEitherWay(excludeUserId, r.id)) continue;
      const u = this.getUserPublic(r.id, excludeUserId);
      if (u) out.push(u);
    }
    return out;
  }

  updateUserProfile(userId, fields) {
    const u = this.getUserPublic(userId);
    if (!u) return null;
    const displayName = fields.displayName ?? u.display_name;
    const about = fields.about ?? u.about;
    const email = fields.email !== undefined ? String(fields.email || "").trim().toLowerCase() : (u.email || "");
    const avatarUrl = fields.avatarUrl ?? u.avatar_url;
    const publicKey = fields.publicKey ?? u.public_key;
    const privacyLastSeen = fields.privacyLastSeen !== undefined ? (fields.privacyLastSeen ? 1 : 0) : u.privacy_last_seen;
    const privacyReadReceipts = fields.privacyReadReceipts !== undefined ? (fields.privacyReadReceipts ? 1 : 0) : u.privacy_read_receipts;
    this.db.prepare(`
      UPDATE users SET display_name = ?, about = ?, email = ?, avatar_url = ?, public_key = ?, privacy_last_seen = ?, privacy_read_receipts = ?
      WHERE id = ?
    `).run(displayName, about, email, avatarUrl, publicKey, privacyLastSeen, privacyReadReceipts, userId);

    if (fields.privacyLastSeen !== undefined || fields.privacyReadReceipts !== undefined) {
      this.updatePrivacySettings(userId, {
        lastSeenScope: fields.privacyLastSeen === false ? "nobody" : (fields.privacyLastSeen === true ? "everyone" : undefined),
        readReceipts: fields.privacyReadReceipts
      });
    }
    return this.getUserPublic(userId);
  }

  changePhoneNumber(userId, newPhone) {
    const norm = normalizePhone(newPhone) || newPhone.trim();
    const existing = this.findUserByIdentifier(norm);
    if (existing && existing.id !== userId) {
      return { error: "رقم الهاتف الجديد مستخدم بالفعل لحساب آخر" };
    }
    const hmac = computePhoneHmac(norm, this.contactHmacSecret);
    this.db.prepare("UPDATE users SET phone = ?, phone_hmac = ? WHERE id = ?").run(norm, hmac, userId);
    this.recordAuditEvent({ userId, action: "account.change_phone", details: { newPhoneSuffix: norm.slice(-4) } });
    return { ok: true, user: this.getUserPublic(userId) };
  }

  getTwoStepStatus(userId) {
    const row = this.db.prepare("SELECT two_step_enabled, two_step_email, email FROM users WHERE id = ?").get(userId);
    if (!row) return { enabled: false, email: "" };
    return {
      enabled: Boolean(row.two_step_enabled),
      email: row.two_step_email || row.email || ""
    };
  }

  setTwoStepPin(userId, pin, recoveryEmail = "") {
    const cleanPin = String(pin || "").trim();
    if (!/^\d{6}$/.test(cleanPin)) {
      return { error: "يجب أن يتكون رمز التحقق بخطوتين من 6 أرقام" };
    }
    const cleanEmail = String(recoveryEmail || "").trim().toLowerCase();
    if (cleanEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return { error: "يرجى إدخال بريد إلكتروني صحيح للاسترداد" };
    }
    const pinHash = this.hashPassword(cleanPin);
    const existing = this.db.prepare("SELECT two_step_email, email FROM users WHERE id = ?").get(userId);
    const finalEmail = cleanEmail || existing?.two_step_email || existing?.email || "";
    this.db.prepare(`
      UPDATE users SET two_step_pin_hash = ?, two_step_email = ?, two_step_enabled = 1 WHERE id = ?
    `).run(pinHash, finalEmail, userId);
    this.recordAuditEvent({ userId, action: "account.two_step_enabled", details: { hasEmail: Boolean(finalEmail) } });
    return { ok: true, enabled: true, email: finalEmail, user: this.getUserPublic(userId) };
  }

  disableTwoStepPin(userId) {
    this.db.prepare(`
      UPDATE users SET two_step_pin_hash = '', two_step_enabled = 0 WHERE id = ?
    `).run(userId);
    this.recordAuditEvent({ userId, action: "account.two_step_disabled", details: {} });
    return { ok: true, enabled: false, user: this.getUserPublic(userId) };
  }

  verifyTwoStepPin(userId, pin) {
    const row = this.db.prepare("SELECT two_step_enabled, two_step_pin_hash FROM users WHERE id = ?").get(userId);
    if (!row || !row.two_step_enabled || !row.two_step_pin_hash) return true;
    return this.verifyPassword(String(pin || "").trim(), row.two_step_pin_hash);
  }

  deleteUserAccount(userId) {
    this.runInTransaction(() => {
      this.recordAuditEvent({ userId, action: "account.deleted", details: {} });
      this.db.prepare("DELETE FROM users WHERE id = ?").run(userId);
    });
    return { ok: true };
  }

  touchLastSeen(userId) {
    this.db.prepare("UPDATE users SET last_seen = ? WHERE id = ?").run(Date.now(), userId);
  }

  // --- Devices, Per-Device Keys & Access/Refresh Sessions ---
  registerDevice(userId, { deviceId = null, deviceName = "Android Device", deviceType = "android", isPrimary = false, identityKeyPub = "" }) {
    const now = Date.now();
    const id = deviceId || crypto.randomUUID();
    this.db.prepare(`
      INSERT INTO user_devices (device_id, user_id, device_name, device_type, is_primary, revoked, created_at, last_active)
      VALUES (?, ?, ?, ?, ?, 0, ?, ?)
      ON CONFLICT(device_id) DO UPDATE SET device_name = excluded.device_name, last_active = excluded.last_active, revoked = 0
    `).run(id, userId, deviceName, deviceType, isPrimary ? 1 : 0, now, now);

    if (identityKeyPub) {
      this.upsertDeviceKeys(userId, id, { identityKeyPub });
    }
    return this.db.prepare("SELECT * FROM user_devices WHERE device_id = ?").get(id);
  }

  listDevices(userId) {
    return this.db.prepare(`
      SELECT d.*, k.identity_key_pub, k.signed_prekey_id, k.rotated_at
      FROM user_devices d
      LEFT JOIN device_keys k ON k.device_id = d.device_id
      WHERE d.user_id = ? AND d.revoked = 0
      ORDER BY d.last_active DESC
    `).all(userId);
  }

  upsertDeviceKeys(userId, deviceId, { identityKeyPub, signedPrekeyId = 1, signedPrekeyPub = "", signedPrekeySig = "", oneTimePrekeys = [] }) {
    const now = Date.now();
    this.db.prepare(`
      INSERT INTO device_keys (device_id, user_id, identity_key_pub, signed_prekey_id, signed_prekey_pub, signed_prekey_sig, one_time_prekeys_json, rotated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(device_id) DO UPDATE SET
        identity_key_pub = excluded.identity_key_pub,
        signed_prekey_id = excluded.signed_prekey_id,
        signed_prekey_pub = CASE WHEN excluded.signed_prekey_pub != '' THEN excluded.signed_prekey_pub ELSE device_keys.signed_prekey_pub END,
        signed_prekey_sig = CASE WHEN excluded.signed_prekey_sig != '' THEN excluded.signed_prekey_sig ELSE device_keys.signed_prekey_sig END,
        one_time_prekeys_json = CASE WHEN excluded.one_time_prekeys_json != '[]' THEN excluded.one_time_prekeys_json ELSE device_keys.one_time_prekeys_json END,
        rotated_at = excluded.rotated_at
    `).run(deviceId, userId, identityKeyPub, signedPrekeyId, signedPrekeyPub, signedPrekeySig, JSON.stringify(oneTimePrekeys || []), now);
    return this.db.prepare("SELECT * FROM device_keys WHERE device_id = ?").get(deviceId);
  }

  claimUserKeyBundles(targetUserId) {
    const rows = this.db.prepare(`
      SELECT k.*, d.device_name, d.device_type
      FROM device_keys k
      JOIN user_devices d ON d.device_id = k.device_id
      WHERE k.user_id = ? AND d.revoked = 0
    `).all(targetUserId);

    return rows.map(r => {
      const otps = JSON.parse(r.one_time_prekeys_json || "[]");
      let claimedOtp = null;
      if (otps.length > 0) {
        claimedOtp = otps.shift();
        this.db.prepare("UPDATE device_keys SET one_time_prekeys_json = ? WHERE device_id = ?")
          .run(JSON.stringify(otps), r.device_id);
      }
      return {
        deviceId: r.device_id,
        deviceName: r.device_name,
        deviceType: r.device_type,
        identityKeyPub: r.identity_key_pub,
        signedPrekeyId: r.signed_prekey_id,
        signedPrekeyPub: r.signed_prekey_pub,
        signedPrekeySig: r.signed_prekey_sig,
        oneTimePrekey: claimedOtp
      };
    });
  }

  createSession(userId, deviceName = "Android Device", deviceType = "android", { deviceId = null, identityKeyPub = "" } = {}) {
    const device = this.registerDevice(userId, { deviceId, deviceName, deviceType, isPrimary: deviceType === "android", identityKeyPub });
    const token = "tk_" + crypto.randomBytes(24).toString("hex");
    const refreshToken = "rt_" + crypto.randomBytes(28).toString("hex");
    const now = Date.now();
    const expiresAt = now + 30 * 24 * 60 * 60 * 1000; // 30 days
    this.db.prepare(`
      INSERT INTO sessions (token, refresh_token, device_id, user_id, device_name, device_type, expires_at, created_at, last_active)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(token, refreshToken, device.device_id, userId, deviceName, deviceType, expiresAt, now, now);
    return {
      token,
      refresh_token: refreshToken,
      device_id: device.device_id,
      user_id: userId,
      device_name: deviceName,
      device_type: deviceType,
      expires_at: expiresAt,
      created_at: now
    };
  }

  getSession(token) {
    if (!token) return null;
    const s = this.db.prepare("SELECT * FROM sessions WHERE token = ?").get(token);
    if (!s) return null;
    if (s.expires_at > 0 && s.expires_at < Date.now()) return null;
    const now = Date.now();
    this.db.prepare("UPDATE sessions SET last_active = ? WHERE token = ?").run(now, token);
    if (s.device_id) {
      this.db.prepare("UPDATE user_devices SET last_active = ? WHERE device_id = ?").run(now, s.device_id);
    }
    return s;
  }

  refreshSession(refreshToken) {
    if (!refreshToken) return null;
    const cur = this.db.prepare("SELECT * FROM sessions WHERE refresh_token = ?").get(refreshToken);
    if (!cur) return null;
    const nextToken = "tk_" + crypto.randomBytes(24).toString("hex");
    const nextRefresh = "rt_" + crypto.randomBytes(28).toString("hex");
    const now = Date.now();
    const expiresAt = now + 30 * 24 * 60 * 60 * 1000;
    this.db.prepare(`
      UPDATE sessions SET token = ?, refresh_token = ?, expires_at = ?, last_active = ?
      WHERE token = ?
    `).run(nextToken, nextRefresh, expiresAt, now, cur.token);
    return {
      token: nextToken,
      refresh_token: nextRefresh,
      device_id: cur.device_id,
      user_id: cur.user_id,
      expires_at: expiresAt
    };
  }

  listSessions(userId) {
    return this.db.prepare(`
      SELECT token, device_id, device_name, device_type, created_at, last_active, expires_at
      FROM sessions WHERE user_id = ? ORDER BY last_active DESC
    `).all(userId);
  }

  revokeSession(userId, token) {
    const s = this.db.prepare("SELECT device_id FROM sessions WHERE user_id = ? AND token = ?").get(userId, token);
    if (s && s.device_id) {
      this.db.prepare("UPDATE user_devices SET revoked = 1 WHERE device_id = ? AND user_id = ?").run(s.device_id, userId);
    }
    return this.db.prepare("DELETE FROM sessions WHERE user_id = ? AND token = ?").run(userId, token);
  }

  // --- Multi-Device Pairing ---
  createPairingCode(deviceName = "Web Companion") {
    const code = String(crypto.randomInt(100000, 1000000));
    const now = Date.now();
    const expiresAt = now + 5 * 60 * 1000;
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
    this.recordAuditEvent({ userId, action: "device.paired", details: { deviceName: row.device_name, deviceId: sess.device_id } });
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

  // --- Contacts Discovery (Privacy-Preserving HMAC + Normalized Phones) & Blocking ---
  syncContacts(ownerUserId, { phoneHashes = [], phones = [] }) {
    const hashSet = new Set();
    for (const h of phoneHashes) {
      if (typeof h === "string" && h.length === 64) hashSet.add(h.toLowerCase());
    }
    for (const p of phones) {
      const norm = normalizePhone(p);
      if (norm.length >= 7) {
        hashSet.add(computePhoneHmac(norm, this.contactHmacSecret));
        hashSet.add(crypto.createHash("sha256").update(norm).digest("hex"));
      }
    }

    const candidates = this.db.prepare("SELECT id, phone, phone_hmac FROM users WHERE id != ?").all(ownerUserId);
    const matched = [];
    const now = Date.now();
    for (const c of candidates) {
      if (this.isBlockedEitherWay(ownerUserId, c.id)) continue;
      const sha256Phone = crypto.createHash("sha256").update(normalizePhone(c.phone)).digest("hex");
      if (hashSet.has(c.phone_hmac) || hashSet.has(sha256Phone)) {
        this.db.prepare(`
          INSERT OR IGNORE INTO contacts (owner_user_id, contact_user_id, created_at)
          VALUES (?, ?, ?)
        `).run(ownerUserId, c.id, now);
        const pub = this.getUserPublic(c.id, ownerUserId);
        if (pub) matched.push(pub);
      }
    }
    return matched;
  }

  listSavedContacts(ownerUserId) {
    const rows = this.db.prepare(`
      SELECT c.contact_user_id, c.nickname, c.is_favorite
      FROM contacts c
      WHERE c.owner_user_id = ?
    `).all(ownerUserId);
    const out = [];
    for (const r of rows) {
      if (this.isBlockedEitherWay(ownerUserId, r.contact_user_id)) continue;
      const u = this.getUserPublic(r.contact_user_id, ownerUserId);
      if (u) out.push({ ...u, nickname: r.nickname, is_favorite: r.is_favorite === 1 });
    }
    return out;
  }

  blockUser(blockerId, blockedId) {
    if (blockerId === blockedId) return { error: "لا يمكنك حظر نفسك" };
    this.db.prepare("INSERT OR IGNORE INTO blocked_users (blocker_id, blocked_id, created_at) VALUES (?, ?, ?)")
      .run(blockerId, blockedId, Date.now());
    this.recordAuditEvent({ userId: blockerId, action: "contact.blocked", details: { blockedId } });
    return { ok: true };
  }

  unblockUser(blockerId, blockedId) {
    this.db.prepare("DELETE FROM blocked_users WHERE blocker_id = ? AND blocked_id = ?").run(blockerId, blockedId);
    this.recordAuditEvent({ userId: blockerId, action: "contact.unblocked", details: { blockedId } });
    return { ok: true };
  }

  listBlockedUsers(blockerId) {
    return this.db.prepare(`
      SELECT b.blocked_id, b.created_at, u.display_name, u.phone, u.username
      FROM blocked_users b
      JOIN users u ON u.id = b.blocked_id
      WHERE b.blocker_id = ?
      ORDER BY b.created_at DESC
    `).all(blockerId);
  }

  isBlockedEitherWay(userA, userB) {
    if (!userA || !userB || userA === userB) return false;
    return !!this.db.prepare(`
      SELECT 1 FROM blocked_users
      WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)
      LIMIT 1
    `).get(userA, userB, userB, userA);
  }

  // --- Chats & Groups (with Admin RBAC & Invitations) ---
  getOrCreateDirectChat(userA, userB) {
    if (this.isBlockedEitherWay(userA, userB)) {
      return { error: "لا يمكن بدء محادثة مع مستخدم محظور" };
    }
    const existing = this.db.prepare(`
      SELECT c.* FROM chats c
      JOIN chat_members m1 ON c.id = m1.chat_id AND m1.user_id = ?
      JOIN chat_members m2 ON c.id = m2.chat_id AND m2.user_id = ?
      WHERE c.type = 'direct'
      LIMIT 1
    `).get(userA, userB);
    if (existing) return existing;

    const now = Date.now();
    const id = "c_" + crypto.randomUUID().slice(0, 13).replace(/-/g, "");
    this.runInTransaction(() => {
      this.db.prepare(`
        INSERT INTO chats (id, type, name, created_by, created_at, updated_at)
        VALUES (?, 'direct', '', ?, ?, ?)
      `).run(id, userA, now, now);
      const ins = this.db.prepare("INSERT INTO chat_members (chat_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)");
      ins.run(id, userA, now);
      ins.run(id, userB, now);
    });
    return this.db.prepare("SELECT * FROM chats WHERE id = ?").get(id);
  }

  createGroupChat(creatorId, name, description, memberIds) {
    const now = Date.now();
    const id = "g_" + crypto.randomUUID().slice(0, 13).replace(/-/g, "");
    this.runInTransaction(() => {
      this.db.prepare(`
        INSERT INTO chats (id, type, name, description, avatar_color, created_by, created_at, updated_at)
        VALUES (?, 'group', ?, ?, '#1565C0', ?, ?, ?)
      `).run(id, name.trim(), (description || "").trim(), creatorId, now, now);

      const uniqueMembers = new Set([creatorId, ...(memberIds || [])]);
      const ins = this.db.prepare("INSERT OR IGNORE INTO chat_members (chat_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)");
      for (const uid of uniqueMembers) {
        if (uid !== creatorId) {
          if (this.isBlockedEitherWay(creatorId, uid)) continue;
          const priv = this.getPrivacySettings(uid);
          if (!this.canViewerSeeScope(uid, creatorId, priv.groups_add_scope)) continue;
        }
        ins.run(id, uid, uid === creatorId ? "admin" : "member", now);
      }
    });
    return this.db.prepare("SELECT * FROM chats WHERE id = ?").get(id);
  }

  getMemberRole(chatId, userId) {
    const row = this.db.prepare("SELECT role FROM chat_members WHERE chat_id = ? AND user_id = ?").get(chatId, userId);
    return row ? row.role : null;
  }

  isGroupAdmin(chatId, userId) {
    const role = this.getMemberRole(chatId, userId);
    return role === "admin" || role === "owner";
  }

  addGroupMember(chatId, actorId, targetUserId) {
    const chat = this.db.prepare("SELECT * FROM chats WHERE id = ? AND type = 'group'").get(chatId);
    if (!chat) return { error: "المجموعة غير موجودة", statusCode: 404 };
    if (!this.isGroupAdmin(chatId, actorId)) return { error: "صلاحية المشرف مطلوبة لإضافة أعضاء", statusCode: 403 };
    if (this.isBlockedEitherWay(actorId, targetUserId)) return { error: "لا يمكن إضافة مستخدم محظور", statusCode: 403 };
    const priv = this.getPrivacySettings(targetUserId);
    if (!this.canViewerSeeScope(targetUserId, actorId, priv.groups_add_scope)) {
      return { error: "إعدادات خصوصية هذا المستخدم تمنع إضافته للمجموعات", statusCode: 403 };
    }
    this.db.prepare("INSERT OR IGNORE INTO chat_members (chat_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)")
      .run(chatId, targetUserId, Date.now());
    this.db.prepare("UPDATE chats SET updated_at = ? WHERE id = ?").run(Date.now(), chatId);
    return { ok: true, members: this.getChatMembers(chatId) };
  }

  removeGroupMember(chatId, actorId, targetUserId) {
    const chat = this.db.prepare("SELECT * FROM chats WHERE id = ? AND type = 'group'").get(chatId);
    if (!chat) return { error: "المجموعة غير موجودة", statusCode: 404 };
    if (!this.isGroupAdmin(chatId, actorId) && actorId !== targetUserId) {
      return { error: "صلاحية المشرف مطلوبة لإزالة الأعضاء", statusCode: 403 };
    }
    this.db.prepare("DELETE FROM chat_members WHERE chat_id = ? AND user_id = ?").run(chatId, targetUserId);
    this.db.prepare("UPDATE chats SET updated_at = ? WHERE id = ?").run(Date.now(), chatId);
    return { ok: true, members: this.getChatMembers(chatId) };
  }

  setGroupMemberRole(chatId, actorId, targetUserId, role) {
    if (!this.isGroupAdmin(chatId, actorId)) return { error: "صلاحية المشرف مطلوبة", statusCode: 403 };
    const safeRole = role === "admin" ? "admin" : "member";
    this.db.prepare("UPDATE chat_members SET role = ? WHERE chat_id = ? AND user_id = ?").run(safeRole, chatId, targetUserId);
    return { ok: true, members: this.getChatMembers(chatId) };
  }

  createGroupInvite(chatId, actorId) {
    const chat = this.db.prepare("SELECT * FROM chats WHERE id = ? AND type = 'group'").get(chatId);
    if (!chat) return { error: "المجموعة غير موجودة", statusCode: 404 };
    if (!this.isGroupAdmin(chatId, actorId)) return { error: "صلاحية المشرف مطلوبة لإنشاء رابط دعوة", statusCode: 403 };
    const code = crypto.randomBytes(6).toString("hex");
    const now = Date.now();
    const expiresAt = now + 7 * 24 * 60 * 60 * 1000;
    this.db.prepare("INSERT INTO group_invitations (code, chat_id, created_by, expires_at, revoked, created_at) VALUES (?, ?, ?, ?, 0, ?)")
      .run(code, chatId, actorId, expiresAt, now);
    return { ok: true, code, chatId, expiresAt };
  }

  joinGroupByInvite(code, userId) {
    const inv = this.db.prepare("SELECT * FROM group_invitations WHERE code = ? AND revoked = 0").get(code.trim());
    if (!inv) return { error: "رابط الدعوة غير صالح", statusCode: 404 };
    if (inv.expires_at > 0 && inv.expires_at < Date.now()) return { error: "انتهت صلاحية رابط الدعوة", statusCode: 410 };
    this.db.prepare("INSERT OR IGNORE INTO chat_members (chat_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)")
      .run(inv.chat_id, userId, Date.now());
    this.db.prepare("UPDATE chats SET updated_at = ? WHERE id = ?").run(Date.now(), inv.chat_id);
    return { ok: true, chat: this.db.prepare("SELECT * FROM chats WHERE id = ?").get(inv.chat_id) };
  }

  deleteGroup(chatId, actorId) {
    const chat = this.db.prepare("SELECT * FROM chats WHERE id = ? AND type = 'group'").get(chatId);
    if (!chat) return { error: "المجموعة غير موجودة", statusCode: 404 };
    if (!this.isGroupAdmin(chatId, actorId)) return { error: "المشرف فقط يمكنه حذف المجموعة", statusCode: 403 };
    this.db.prepare("DELETE FROM chats WHERE id = ?").run(chatId);
    return { ok: true };
  }

  getChatMembers(chatId) {
    return this.db.prepare(`
      SELECT cm.*, u.username, u.phone, u.display_name, u.avatar_color, u.avatar_url, u.public_key, u.last_seen, u.privacy_last_seen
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
        WHERE chat_id = ? AND sender_id != ? AND UPPER(status) != 'READ' AND deleted_for_all = 0
      `).get(chat.id, userId);

      let displayTitle = chat.name;
      let avatarColor = chat.avatar_color;
      let peer = null;
      if (chat.type === "direct") {
        peer = members.find(m => m.user_id !== userId) || members[0];
        if (peer) {
          const filteredPeer = this.getUserPublic(peer.user_id, userId);
          if (filteredPeer) {
            peer = { ...peer, ...filteredPeer, user_id: peer.user_id };
          }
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

  updateChatSettings(chatId, actorId, { disappearingSec, pinnedMessageId, name, description, onlyAdminsSend }) {
    const cur = this.db.prepare("SELECT * FROM chats WHERE id = ?").get(chatId);
    if (!cur) return null;
    // Enforce admin RBAC for group metadata changes
    if (cur.type === "group" && (name !== undefined || description !== undefined || onlyAdminsSend !== undefined)) {
      if (!this.isGroupAdmin(chatId, actorId)) return { error: "صلاحية المشرف مطلوبة لتعديل بيانات المجموعة", statusCode: 403 };
    }
    const nextPinned = pinnedMessageId === "" ? null : (pinnedMessageId !== undefined ? pinnedMessageId : cur.pinned_message_id);
    this.db.prepare(`
      UPDATE chats SET disappearing_sec = ?, pinned_message_id = ?, name = ?, description = ?, only_admins_send = ?, updated_at = ?
      WHERE id = ?
    `).run(
      disappearingSec !== undefined ? disappearingSec : cur.disappearing_sec,
      nextPinned,
      name !== undefined ? name.trim() : cur.name,
      description !== undefined ? description.trim() : cur.description,
      onlyAdminsSend !== undefined ? (onlyAdminsSend ? 1 : 0) : cur.only_admins_send,
      Date.now(), chatId
    );
    return this.db.prepare("SELECT * FROM chats WHERE id = ?").get(chatId);
  }

  // --- Durable Sync Events Log ---
  appendSyncEvent(userId, chatId, eventType, payload) {
    const eventId = crypto.randomUUID();
    const now = Date.now();
    const res = this.db.prepare(`
      INSERT INTO sync_events (event_id, user_id, chat_id, event_type, payload_json, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(eventId, userId, chatId || "", eventType, JSON.stringify(payload), now);
    return { seq: Number(res.lastInsertRowid), event_id: eventId, event: eventType, ...payload, server_seq: Number(res.lastInsertRowid) };
  }

  getSyncEventsSince(userId, sinceSeq = 0, limit = 200) {
    const rows = this.db.prepare(`
      SELECT seq, event_id, chat_id, event_type, payload_json, created_at
      FROM sync_events
      WHERE user_id = ? AND seq > ?
      ORDER BY seq ASC LIMIT ?
    `).all(userId, Number(sinceSeq || 0), Math.min(500, limit));
    return rows.map(r => ({
      seq: r.seq,
      server_seq: r.seq,
      event_id: r.event_id,
      event: r.event_type,
      chatId: r.chat_id,
      created_at: r.created_at,
      ...JSON.parse(r.payload_json || "{}")
    }));
  }

  getLatestSyncSeq(userId) {
    const row = this.db.prepare("SELECT MAX(seq) as maxSeq FROM sync_events WHERE user_id = ?").get(userId);
    return row && row.maxSeq ? Number(row.maxSeq) : 0;
  }

  // --- Messages (UUID v4 + Strict Idempotency + 3-Phase Delivery + Metadata) ---
  hydrateMessage(row) {
    if (!row) return null;
    const sender = this.getUserPublic(row.sender_id);
    const statusNorm = normalizeStatus(row.status);
    const metadata = JSON.parse(row.metadata_json || "{}");
    return {
      ...row,
      // Canonical v3 aliases alongside v2 fields for 100% backward compatibility
      message_id: row.id,
      conversation_id: row.chat_id,
      message_type: row.type,
      encrypted_payload: row.body,
      reply_to_message_id: row.reply_to_id,
      idempotency_key: row.idempotency_key || row.client_id || row.id,
      status: statusNorm,
      delivered_at: row.delivered_at || 0,
      read_at: row.read_at || 0,
      deleted_at: row.deleted_at || 0,
      edited_at: row.edited_at || 0,
      is_forwarded: row.is_forwarded === 1,
      metadata,
      sender_name: sender ? sender.display_name : "مستخدم",
      reactions: JSON.parse(row.reactions_json || "{}"),
      starred_by: JSON.parse(row.starred_by_json || "[]"),
      viewed_by: JSON.parse(row.viewed_by_json || "[]"),
      deleted_for: JSON.parse(row.deleted_for_json || "[]"),
      poll: row.poll_json ? JSON.parse(row.poll_json) : null
    };
  }

  createMessage(msg) {
    const chat = this.db.prepare("SELECT * FROM chats WHERE id = ?").get(msg.chatId);
    if (!chat) return { error: "المحادثة غير موجودة", statusCode: 404 };

    // Enforce blocking on direct chats & admin-only send on groups
    const members = this.getChatMembers(msg.chatId);
    if (chat.type === "direct") {
      const peer = members.find(m => m.user_id !== msg.senderId);
      if (peer && this.isBlockedEitherWay(msg.senderId, peer.user_id)) {
        return { error: "لا يمكن إرسال رسائل لهذا المستخدم (محظور)", statusCode: 403 };
      }
    }
    if (chat.type === "group" && chat.only_admins_send === 1 && !this.isGroupAdmin(msg.chatId, msg.senderId) && msg.type !== "system") {
      return { error: "الإرسال مقتصر على مشرفي المجموعة فقط", statusCode: 403 };
    }

    const idempotencyKey = (msg.idempotencyKey || msg.idempotency_key || msg.clientId || msg.client_id || "").trim() || null;

    return this.runInTransaction(() => {
      // Strict per-sender idempotency check
      if (idempotencyKey) {
        const dup = this.db.prepare(`
          SELECT * FROM messages WHERE sender_id = ? AND (idempotency_key = ? OR client_id = ?) LIMIT 1
        `).get(msg.senderId, idempotencyKey, idempotencyKey);
        if (dup) {
          return { message: this.hydrateMessage(dup), deduplicated: true, eventsByUser: new Map() };
        }
      }

      const now = Date.now();
      const candidateId = msg.messageId || msg.message_id || "";
      const id = UUID_RE.test(candidateId) ? candidateId : crypto.randomUUID();
      const expiresAt = msg.expiresAt || (chat.disappearing_sec > 0 ? now + chat.disappearing_sec * 1000 : 0);

      let pollJson = "";
      if (msg.type === "poll" && msg.poll) {
        pollJson = JSON.stringify({
          question: msg.poll.question,
          options: (msg.poll.options || []).map((text, idx) => ({ id: idx, text, votes: [] }))
        });
      }

      const metadataJson = typeof msg.metadata === "object" && msg.metadata !== null
        ? JSON.stringify(msg.metadata)
        : (typeof msg.metadataJson === "string" && msg.metadataJson ? msg.metadataJson : "{}");

      const bodyPayload = msg.encryptedPayload ?? msg.encrypted_payload ?? msg.body ?? "";
      const initialStatus = chat.type === "saved" ? "READ" : "SENT";
      const initDeliveredAt = chat.type === "saved" ? now : 0;
      const initReadAt = chat.type === "saved" ? now : 0;

      this.db.prepare(`
        INSERT INTO messages (
          id, client_id, idempotency_key, chat_id, sender_id, type, body, encrypted, iv, encryption_scheme,
          metadata_json, media_url, media_name, media_mime, media_size, media_duration,
          reply_to_id, forwarded_from_id, is_forwarded, view_once, expires_at, poll_json,
          status, delivered_at, read_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        id,
        msg.clientId || idempotencyKey || id,
        idempotencyKey || id,
        msg.chatId,
        msg.senderId,
        msg.type || msg.messageType || "text",
        bodyPayload,
        msg.encrypted ? 1 : 0,
        msg.iv || "",
        msg.encryptionScheme || (msg.encrypted ? "ecdh-aes-gcm-v1" : "none"),
        metadataJson,
        msg.mediaUrl || "",
        msg.mediaName || "",
        msg.mediaMime || "",
        msg.mediaSize || 0,
        msg.mediaDuration || 0,
        msg.replyToId || msg.replyToMessageId || null,
        msg.forwardedFromId || null,
        msg.isForwarded || msg.forwardedFromId ? 1 : 0,
        msg.viewOnce ? 1 : 0,
        expiresAt,
        pollJson,
        initialStatus,
        initDeliveredAt,
        initReadAt,
        now
      );

      this.db.prepare("UPDATE chats SET updated_at = ? WHERE id = ?").run(now, msg.chatId);

      // Durable offline delivery queue for every other chat member
      const insDel = this.db.prepare(`
        INSERT OR IGNORE INTO pending_deliveries (message_id, recipient_id, chat_id, status, created_at, delivered_at)
        VALUES (?, ?, ?, 'SENT', ?, 0)
      `);
      for (const m of members) {
        if (m.user_id !== msg.senderId) {
          insDel.run(id, m.user_id, msg.chatId, now);
        }
      }

      const hydrated = this.hydrateMessage(this.db.prepare("SELECT * FROM messages WHERE id = ?").get(id));

      // Record monotonic sync_events for every chat member (multi-device sync + offline replay)
      const eventsByUser = new Map();
      let maxSeq = 0;
      for (const m of members) {
        const ev = this.appendSyncEvent(m.user_id, msg.chatId, "message:new", { message: hydrated });
        eventsByUser.set(m.user_id, ev);
        if (ev.seq > maxSeq) maxSeq = ev.seq;
      }
      if (maxSeq > 0) {
        this.db.prepare("UPDATE messages SET server_seq = ? WHERE id = ?").run(maxSeq, id);
        hydrated.server_seq = maxSeq;
      }

      return { message: hydrated, deduplicated: false, eventsByUser };
    });
  }

  forwardMessage(sourceMessageId, actorId, targetChatId, { idempotencyKey = null } = {}) {
    const src = this.db.prepare("SELECT * FROM messages WHERE id = ?").get(sourceMessageId);
    if (!src || src.deleted_for_all === 1) return { error: "الرسالة المصدر غير موجودة أو محذوفة", statusCode: 404 };
    if (!this.isMember(src.chat_id, actorId) || !this.isMember(targetChatId, actorId)) {
      return { error: "غير مصرّح بإعادة التوجيه", statusCode: 403 };
    }
    return this.createMessage({
      chatId: targetChatId,
      senderId: actorId,
      idempotencyKey: idempotencyKey || crypto.randomUUID(),
      type: src.type,
      body: src.body,
      encrypted: false,
      metadataJson: src.metadata_json,
      mediaUrl: src.media_url,
      mediaName: src.media_name,
      mediaMime: src.media_mime,
      mediaSize: src.media_size,
      mediaDuration: src.media_duration,
      forwardedFromId: src.id,
      isForwarded: true
    });
  }

  getUndeliveredMessages(recipientId) {
    const rows = this.db.prepare(`
      SELECT m.* FROM pending_deliveries pd
      JOIN messages m ON m.id = pd.message_id
      WHERE pd.recipient_id = ? AND pd.status = 'SENT'
      ORDER BY m.created_at ASC
    `).all(recipientId);
    return rows.map(r => this.hydrateMessage(r));
  }

  /**
   * Recipient explicitly ACKs receipt of messages -> updates pending_deliveries & messages.status = 'DELIVERED'
   */
  ackDelivery(recipientId, messageIds) {
    if (!Array.isArray(messageIds) || messageIds.length === 0) return [];
    const now = Date.now();
    const notificationsBySender = new Map();

    this.runInTransaction(() => {
      for (const mid of messageIds) {
        const msg = this.db.prepare("SELECT * FROM messages WHERE id = ?").get(mid);
        if (!msg || msg.sender_id === recipientId) continue;

        this.db.prepare(`
          UPDATE pending_deliveries SET status = 'DELIVERED', delivered_at = ?
          WHERE message_id = ? AND recipient_id = ? AND status = 'SENT'
        `).run(now, mid, recipientId);

        const curOrder = STATUS_ORDER[normalizeStatus(msg.status)] || 0;
        if (curOrder < STATUS_ORDER.DELIVERED) {
          this.db.prepare("UPDATE messages SET status = 'DELIVERED', delivered_at = ? WHERE id = ?").run(now, mid);
        } else if (!msg.delivered_at) {
          this.db.prepare("UPDATE messages SET delivered_at = ? WHERE id = ?").run(now, mid);
        }

        const key = `${msg.sender_id}|${msg.chat_id}`;
        if (!notificationsBySender.has(key)) {
          notificationsBySender.set(key, { senderId: msg.sender_id, chatId: msg.chat_id, messageIds: [], deliveredAt: now });
        }
        notificationsBySender.get(key).messageIds.push(mid);
      }

      for (const info of notificationsBySender.values()) {
        const ev = this.appendSyncEvent(info.senderId, info.chatId, "message:status", {
          chatId: info.chatId,
          messageIds: info.messageIds,
          status: "DELIVERED",
          deliveredAt: info.deliveredAt
        });
        info.syncEvent = ev;
      }
    });

    return [...notificationsBySender.values()];
  }

  pruneExpiredMessages() {
    const now = Date.now();
    const expired = this.db.prepare("SELECT id, chat_id FROM messages WHERE expires_at > 0 AND expires_at <= ?").all(now);
    if (expired.length > 0) {
      this.db.prepare("DELETE FROM messages WHERE expires_at > 0 AND expires_at <= ?").run(now);
    }
    return expired;
  }

  getMessages(chatId, limit = 100, beforeTs = null, viewerId = null) {
    this.pruneExpiredMessages();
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
    return rows
      .reverse()
      .map(r => this.hydrateMessage(r))
      .filter(m => !viewerId || !m.deleted_for.includes(viewerId));
  }

  updateMessageStatus(messageId, status) {
    const next = normalizeStatus(status);
    const cur = this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId);
    if (!cur) return null;
    const now = Date.now();
    if ((STATUS_ORDER[next] || 0) > (STATUS_ORDER[normalizeStatus(cur.status)] || 0)) {
      const delAt = next === "DELIVERED" ? (cur.delivered_at || now) : (next === "READ" ? (cur.delivered_at || now) : cur.delivered_at);
      const readAt = next === "READ" ? (cur.read_at || now) : cur.read_at;
      this.db.prepare("UPDATE messages SET status = ?, delivered_at = ?, read_at = ? WHERE id = ?")
        .run(next, delAt, readAt, messageId);
    }
    return this.hydrateMessage(this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId));
  }

  markChatRead(chatId, readerId) {
    const now = Date.now();
    return this.runInTransaction(() => {
      const unread = this.db.prepare(`
        SELECT id, sender_id FROM messages WHERE chat_id = ? AND sender_id != ? AND UPPER(status) != 'READ'
      `).all(chatId, readerId);

      if (unread.length === 0) return { readIds: [], readAt: now, eventsBySender: new Map() };

      this.db.prepare(`
        UPDATE messages
        SET status = 'READ',
            delivered_at = CASE WHEN delivered_at = 0 THEN ? ELSE delivered_at END,
            read_at = ?
        WHERE chat_id = ? AND sender_id != ? AND UPPER(status) != 'READ'
      `).run(now, now, chatId, readerId);

      this.db.prepare(`
        UPDATE pending_deliveries SET status = 'DELIVERED', delivered_at = ?
        WHERE chat_id = ? AND recipient_id = ? AND status = 'SENT'
      `).run(now, chatId, readerId);

      const idsBySender = new Map();
      for (const r of unread) {
        if (!idsBySender.has(r.sender_id)) idsBySender.set(r.sender_id, []);
        idsBySender.get(r.sender_id).push(r.id);
      }

      const eventsBySender = new Map();
      for (const [sid, mids] of idsBySender.entries()) {
        const ev = this.appendSyncEvent(sid, chatId, "message:status", {
          chatId,
          messageIds: mids,
          status: "READ",
          readAt: now
        });
        eventsBySender.set(sid, ev);
      }
      // Also record sync event for reader's other linked devices so unread count clears across devices
      const readerSync = this.appendSyncEvent(readerId, chatId, "chat:read", { chatId, readAt: now });
      eventsBySender.set(readerId, readerSync);

      return { readIds: unread.map(r => r.id), readAt: now, eventsBySender };
    });
  }

  editMessage(messageId, userId, newBody, { iv = null, encrypted = null } = {}) {
    const cur = this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId);
    if (!cur || cur.sender_id !== userId || cur.deleted_for_all === 1) return null;
    const now = Date.now();
    this.runInTransaction(() => {
      this.db.prepare("INSERT INTO message_edit_history (id, message_id, previous_body, edited_at) VALUES (?, ?, ?, ?)")
        .run(crypto.randomUUID(), messageId, cur.body, now);
      this.db.prepare("UPDATE messages SET body = ?, iv = ?, encrypted = ?, edited_at = ? WHERE id = ?")
        .run(
          newBody,
          iv !== null ? iv : cur.iv,
          encrypted !== null ? (encrypted ? 1 : 0) : cur.encrypted,
          now,
          messageId
        );
    });
    const hydrated = this.hydrateMessage(this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId));
    for (const m of this.getChatMembers(cur.chat_id)) {
      this.appendSyncEvent(m.user_id, cur.chat_id, "message:updated", { message: hydrated });
    }
    return hydrated;
  }

  getEditHistory(messageId, actorId) {
    const cur = this.db.prepare("SELECT chat_id FROM messages WHERE id = ?").get(messageId);
    if (!cur || !this.isMember(cur.chat_id, actorId)) return null;
    return this.db.prepare("SELECT id, previous_body, edited_at FROM message_edit_history WHERE message_id = ? ORDER BY edited_at DESC").all(messageId);
  }

  deleteMessageForAll(messageId, userId) {
    const cur = this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId);
    if (!cur || (cur.sender_id !== userId && !this.isGroupAdmin(cur.chat_id, userId))) return null;
    const now = Date.now();
    this.db.prepare("UPDATE messages SET deleted_for_all = 1, deleted_at = ?, body = 'تم حذف هذه الرسالة', media_url = '', encrypted = 0, iv = '' WHERE id = ?")
      .run(now, messageId);
    const hydrated = this.hydrateMessage(this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId));
    for (const m of this.getChatMembers(cur.chat_id)) {
      this.appendSyncEvent(m.user_id, cur.chat_id, "message:updated", { message: hydrated });
    }
    return hydrated;
  }

  deleteMessageForMe(messageId, userId) {
    const cur = this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId);
    if (!cur || !this.isMember(cur.chat_id, userId)) return null;
    const arr = new Set(JSON.parse(cur.deleted_for_json || "[]"));
    arr.add(userId);
    this.db.prepare("UPDATE messages SET deleted_for_json = ? WHERE id = ?").run(JSON.stringify([...arr]), messageId);
    return { ok: true, messageId };
  }

  toggleReaction(messageId, userId, emoji) {
    const cur = this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId);
    if (!cur) return null;
    const reactions = JSON.parse(cur.reactions_json || "{}");
    if (reactions[userId] === emoji) delete reactions[userId];
    else reactions[userId] = emoji;
    this.db.prepare("UPDATE messages SET reactions_json = ? WHERE id = ?").run(JSON.stringify(reactions), messageId);
    const hydrated = this.hydrateMessage(this.db.prepare("SELECT * FROM messages WHERE id = ?").get(messageId));
    for (const m of this.getChatMembers(cur.chat_id)) {
      this.appendSyncEvent(m.user_id, cur.chat_id, "message:updated", { message: hydrated });
    }
    return hydrated;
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

  listStarredMessages(userId) {
    const rows = this.db.prepare(`
      SELECT m.* FROM messages m
      JOIN chat_members cm ON cm.chat_id = m.chat_id AND cm.user_id = ?
      WHERE m.deleted_for_all = 0 AND m.starred_by_json LIKE ?
      ORDER BY m.created_at DESC LIMIT 100
    `).all(userId, `%"${userId}"%`);
    return rows.map(r => this.hydrateMessage(r));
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

  searchMessages(userId, query, chatId = null) {
    const like = `%${query.trim()}%`;
    const rows = chatId
      ? this.db.prepare(`
          SELECT m.* FROM messages m
          JOIN chat_members cm ON cm.chat_id = m.chat_id AND cm.user_id = ?
          WHERE m.chat_id = ? AND m.deleted_for_all = 0 AND m.body LIKE ?
          ORDER BY m.created_at DESC LIMIT 50
        `).all(userId, chatId, like)
      : this.db.prepare(`
          SELECT m.* FROM messages m
          JOIN chat_members cm ON cm.chat_id = m.chat_id AND cm.user_id = ?
          WHERE m.deleted_for_all = 0 AND m.body LIKE ?
          ORDER BY m.created_at DESC LIMIT 50
        `).all(userId, like);
    return rows.map(r => this.hydrateMessage(r));
  }

  // --- Channels ---
  createChannel(ownerId, { name, description = "", avatarColor = "#1565C0" }) {
    const id = "ch_" + crypto.randomUUID().slice(0, 12).replace(/-/g, "");
    const now = Date.now();
    this.runInTransaction(() => {
      this.db.prepare(`
        INSERT INTO channels (id, name, description, owner_id, avatar_color, verified, created_at)
        VALUES (?, ?, ?, ?, ?, 0, ?)
      `).run(id, name.trim(), description.trim(), ownerId, avatarColor, now);
      this.db.prepare("INSERT OR IGNORE INTO channel_followers (channel_id, user_id, followed_at) VALUES (?, ?, ?)")
        .run(id, ownerId, now);
    });
    return this.getChannel(id, ownerId);
  }

  getChannel(channelId, viewerId) {
    const c = this.db.prepare("SELECT * FROM channels WHERE id = ?").get(channelId);
    if (!c) return null;
    const cnt = this.db.prepare("SELECT COUNT(*) as n FROM channel_followers WHERE channel_id = ?").get(channelId).n;
    const following = !!this.db.prepare("SELECT 1 FROM channel_followers WHERE channel_id = ? AND user_id = ?").get(channelId, viewerId);
    const lastPost = this.db.prepare("SELECT * FROM channel_posts WHERE channel_id = ? ORDER BY created_at DESC LIMIT 1").get(channelId);
    return { ...c, follower_count: cnt, is_following: following, is_owner: c.owner_id === viewerId, last_post: lastPost || null };
  }

  listChannels(viewerId) {
    const rows = this.db.prepare("SELECT id FROM channels ORDER BY created_at DESC").all();
    return rows.map(r => this.getChannel(r.id, viewerId));
  }

  followChannel(channelId, userId) {
    const c = this.db.prepare("SELECT id FROM channels WHERE id = ?").get(channelId);
    if (!c) return { error: "القناة غير موجودة", statusCode: 404 };
    this.db.prepare("INSERT OR IGNORE INTO channel_followers (channel_id, user_id, followed_at) VALUES (?, ?, ?)")
      .run(channelId, userId, Date.now());
    return { ok: true, channel: this.getChannel(channelId, userId) };
  }

  unfollowChannel(channelId, userId) {
    this.db.prepare("DELETE FROM channel_followers WHERE channel_id = ? AND user_id = ?").run(channelId, userId);
    return { ok: true, channel: this.getChannel(channelId, userId) };
  }

  postToChannel(channelId, authorId, { body = "", mediaUrl = "" }) {
    const c = this.db.prepare("SELECT * FROM channels WHERE id = ?").get(channelId);
    if (!c) return { error: "القناة غير موجودة", statusCode: 404 };
    if (c.owner_id !== authorId) return { error: "فقط مالك القناة يمكنه النشر", statusCode: 403 };
    const id = crypto.randomUUID();
    const now = Date.now();
    this.db.prepare("INSERT INTO channel_posts (id, channel_id, author_id, body, media_url, created_at) VALUES (?, ?, ?, ?, ?, ?)")
      .run(id, channelId, authorId, body.trim(), mediaUrl || "", now);
    return { ok: true, post: this.db.prepare("SELECT * FROM channel_posts WHERE id = ?").get(id) };
  }

  getChannelPosts(channelId, limit = 50) {
    return this.db.prepare("SELECT * FROM channel_posts WHERE channel_id = ? ORDER BY created_at DESC LIMIT ?")
      .all(channelId, limit).reverse();
  }

  // --- Scheduled Messages ---
  scheduleMessage({ chatId, senderId, body, sendAt }) {
    const id = "sch_" + crypto.randomUUID().slice(0, 12).replace(/-/g, "");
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

  // --- Statuses (24h Stories with Privacy & Delete) ---
  createStatus({ userId, type = "text", textContent = "", bgColor = "#0D47A1", mediaUrl = "", privacyScope = "everyone" }) {
    const id = "st_" + crypto.randomUUID().slice(0, 12).replace(/-/g, "");
    const now = Date.now();
    const expiresAt = now + 24 * 60 * 60 * 1000;
    this.db.prepare(`
      INSERT INTO statuses (id, user_id, type, text_content, bg_color, media_url, privacy_scope, created_at, expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(id, userId, type, textContent, bgColor, mediaUrl, privacyScope, now, expiresAt);
    return this.hydrateStatus(this.db.prepare("SELECT * FROM statuses WHERE id = ?").get(id));
  }

  deleteStatus(statusId, userId) {
    const res = this.db.prepare("DELETE FROM statuses WHERE id = ? AND user_id = ?").run(statusId, userId);
    return { ok: res.changes > 0 };
  }

  hydrateStatus(row) {
    if (!row) return null;
    const u = this.getUserPublic(row.user_id);
    return {
      ...row,
      user_name: u ? u.display_name : "مستخدم",
      user_avatar_color: u ? u.avatar_color : "#1565C0",
      viewers: JSON.parse(row.viewers_json || "[]")
    };
  }

  listActiveStatuses(viewerId = null) {
    const now = Date.now();
    this.db.prepare("DELETE FROM statuses WHERE expires_at <= ?").run(now);
    const rows = this.db.prepare("SELECT * FROM statuses WHERE expires_at > ? ORDER BY created_at DESC").all(now);
    return rows
      .filter(r => !viewerId || this.canViewerSeeScope(r.user_id, viewerId, r.privacy_scope || "everyone"))
      .map(r => this.hydrateStatus(r));
  }

  markStatusViewed(statusId, viewerId) {
    const row = this.db.prepare("SELECT * FROM statuses WHERE id = ?").get(statusId);
    if (!row) return null;
    const viewers = new Set(JSON.parse(row.viewers_json || "[]"));
    viewers.add(viewerId);
    this.db.prepare("UPDATE statuses SET viewers_json = ? WHERE id = ?").run(JSON.stringify([...viewers]), statusId);
    return this.hydrateStatus(this.db.prepare("SELECT * FROM statuses WHERE id = ?").get(statusId));
  }

  // --- Calls ---
  logCall({ callerId, calleeId, callType = "audio", status = "ringing" }) {
    const id = "call_" + crypto.randomUUID().slice(0, 12).replace(/-/g, "");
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
      const peer = this.getUserPublic(peerId, userId);
      return { ...r, direction: r.caller_id === userId ? "outgoing" : "incoming", peer_name: peer ? peer.display_name : "مستخدم" };
    });
  }

  // --- Notification Tokens (FCM) ---
  registerNotificationToken(userId, token, deviceId = "", platform = "android") {
    this.db.prepare(`
      INSERT OR REPLACE INTO notification_tokens (token, user_id, device_id, platform, updated_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(token.trim(), userId, deviceId || "", platform, Date.now());
    return { ok: true };
  }

  removeNotificationToken(token) {
    this.db.prepare("DELETE FROM notification_tokens WHERE token = ?").run(token.trim());
    return { ok: true };
  }

  getNotificationTokens(userId) {
    return this.db.prepare("SELECT token FROM notification_tokens WHERE user_id = ?").all(userId).map(r => r.token);
  }

  // --- Media Files Metadata ---
  recordMediaFile(uploaderId, meta) {
    this.db.prepare(`
      INSERT INTO media_files (id, uploader_id, stored_name, orig_name, mime_type, size_bytes, sha256, encrypted, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(meta.mediaId, uploaderId, meta.storedName, meta.originalName, meta.mimeType, meta.sizeBytes, meta.sha256, meta.encrypted ? 1 : 0, Date.now());
  }

  // --- Encrypted Backup Export & Metadata ---
  recordBackupMetadata(userId, { sha256, sizeBytes, messageCount }) {
    const id = crypto.randomUUID();
    const now = Date.now();
    this.db.prepare(`
      INSERT INTO backup_metadata (id, user_id, sha256, size_bytes, message_count, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(id, userId, sha256, sizeBytes, messageCount || 0, now);
    return this.db.prepare("SELECT * FROM backup_metadata WHERE id = ?").get(id);
  }

  listBackupMetadata(userId) {
    return this.db.prepare("SELECT * FROM backup_metadata WHERE user_id = ? ORDER BY created_at DESC LIMIT 20").all(userId);
  }

  exportUserBackup(userId) {
    const chats = this.getUserChats(userId);
    const messagesByChat = {};
    let totalMessages = 0;
    for (const c of chats) {
      const msgs = this.getMessages(c.id, 500, null, userId);
      messagesByChat[c.id] = msgs;
      totalMessages += msgs.length;
    }
    const payload = {
      format: "anees-whatsapp-backup-v3",
      exportedAt: Date.now(),
      note: "Private cryptographic identity keys are intentionally excluded from backups for security.",
      user: this.getUserPublic(userId),
      privacy: this.getPrivacySettings(userId),
      chats,
      messagesByChat
    };
    const sha256 = crypto.createHash("sha256").update(JSON.stringify(payload)).digest("hex");
    this.recordBackupMetadata(userId, { sha256, sizeBytes: Buffer.byteLength(JSON.stringify(payload)), messageCount: totalMessages });
    return { ...payload, checksumSha256: sha256 };
  }

  verifyIntegrity() {
    const r = this.db.prepare("PRAGMA integrity_check;").get();
    return r && (r.integrity_check === "ok" || Object.values(r)[0] === "ok");
  }

  close() {
    this.db.close();
  }
}

module.exports = { AneesDatabase, normalizePhone, computePhoneHmac, normalizeStatus, STATUS_ORDER };
