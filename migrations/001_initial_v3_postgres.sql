-- ============================================================================
-- Anees WhatsApp 3.0 — Production PostgreSQL 16+ Relational Schema Migration
-- Migration: 001_initial_v3_postgres.sql
-- Covers all 28+ core entities with UUID PKs, constraints, and composite indexes
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. USERS & PROFILES
CREATE TABLE IF NOT EXISTS users (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  phone             TEXT UNIQUE NOT NULL,
  phone_hmac        TEXT UNIQUE NOT NULL,
  username          TEXT UNIQUE NOT NULL,
  password_hash     TEXT NOT NULL,
  status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'deleted')),
  last_seen         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at        TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_users_phone_hmac ON users(phone_hmac);

CREATE TABLE IF NOT EXISTS user_profiles (
  user_id           UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  display_name      TEXT NOT NULL,
  about             TEXT NOT NULL DEFAULT 'أستخدم Anees WhatsApp',
  avatar_color      TEXT NOT NULL DEFAULT '#1565C0',
  avatar_media_id   UUID,
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. DEVICES, SESSIONS & PER-DEVICE CRYPTO KEYS
CREATE TABLE IF NOT EXISTS user_devices (
  device_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_name       TEXT NOT NULL,
  device_type       TEXT NOT NULL CHECK (device_type IN ('android', 'ios', 'web', 'desktop', 'companion')),
  is_primary        BOOLEAN NOT NULL DEFAULT FALSE,
  revoked           BOOLEAN NOT NULL DEFAULT FALSE,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_active_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_user_devices_user ON user_devices(user_id);

CREATE TABLE IF NOT EXISTS user_sessions (
  session_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id         UUID NOT NULL REFERENCES user_devices(device_id) ON DELETE CASCADE,
  access_token_hash TEXT UNIQUE NOT NULL,
  refresh_token_hash TEXT UNIQUE NOT NULL,
  expires_at        TIMESTAMPTZ NOT NULL,
  revoked_at        TIMESTAMPTZ,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id);

CREATE TABLE IF NOT EXISTS device_keys (
  device_id         UUID PRIMARY KEY REFERENCES user_devices(device_id) ON DELETE CASCADE,
  user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  identity_key_pub  TEXT NOT NULL,
  signed_prekey_id  INTEGER NOT NULL DEFAULT 1,
  signed_prekey_pub TEXT NOT NULL,
  signed_prekey_sig TEXT NOT NULL,
  one_time_prekeys  JSONB NOT NULL DEFAULT '[]'::jsonb,
  rotated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_device_keys_user ON device_keys(user_id);

-- 3. CONTACTS, BLOCKING & PRIVACY SETTINGS
CREATE TABLE IF NOT EXISTS contacts (
  owner_user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  contact_user_id   UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  nickname          TEXT DEFAULT '',
  is_favorite       BOOLEAN NOT NULL DEFAULT FALSE,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (owner_user_id, contact_user_id)
);

CREATE TABLE IF NOT EXISTS blocked_users (
  blocker_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  blocked_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (blocker_id, blocked_id)
);

CREATE TABLE IF NOT EXISTS privacy_settings (
  user_id             UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  last_seen_scope     TEXT NOT NULL DEFAULT 'everyone' CHECK (last_seen_scope IN ('everyone', 'contacts', 'nobody')),
  profile_photo_scope TEXT NOT NULL DEFAULT 'everyone' CHECK (profile_photo_scope IN ('everyone', 'contacts', 'nobody')),
  about_scope         TEXT NOT NULL DEFAULT 'everyone' CHECK (about_scope IN ('everyone', 'contacts', 'nobody')),
  groups_add_scope    TEXT NOT NULL DEFAULT 'everyone' CHECK (groups_add_scope IN ('everyone', 'contacts', 'nobody')),
  status_scope        TEXT NOT NULL DEFAULT 'everyone' CHECK (status_scope IN ('everyone', 'contacts', 'nobody')),
  read_receipts       BOOLEAN NOT NULL DEFAULT TRUE,
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. CONVERSATIONS & GROUPS
CREATE TABLE IF NOT EXISTS conversations (
  conversation_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  type              TEXT NOT NULL CHECK (type IN ('direct', 'group', 'saved')),
  disappearing_sec  INTEGER NOT NULL DEFAULT 0,
  pinned_message_id UUID,
  created_by        UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS conversation_members (
  conversation_id   UUID NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
  user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role              TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'admin', 'member')),
  folder            TEXT NOT NULL DEFAULT 'all',
  muted             BOOLEAN NOT NULL DEFAULT FALSE,
  locked            BOOLEAN NOT NULL DEFAULT FALSE,
  archived          BOOLEAN NOT NULL DEFAULT FALSE,
  joined_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (conversation_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_conv_members_user ON conversation_members(user_id);

CREATE TABLE IF NOT EXISTS groups (
  group_id          UUID PRIMARY KEY REFERENCES conversations(conversation_id) ON DELETE CASCADE,
  name              TEXT NOT NULL,
  description       TEXT NOT NULL DEFAULT '',
  avatar_media_id   UUID,
  only_admins_send  BOOLEAN NOT NULL DEFAULT FALSE,
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS group_members (
  group_id          UUID NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
  user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role              TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'admin', 'member')),
  added_by          UUID REFERENCES users(id) ON DELETE SET NULL,
  joined_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (group_id, user_id)
);

CREATE TABLE IF NOT EXISTS group_invitations (
  invite_code       TEXT PRIMARY KEY,
  group_id          UUID NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
  created_by        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at        TIMESTAMPTZ,
  revoked           BOOLEAN NOT NULL DEFAULT FALSE,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. MESSAGES (METADATA SEPARATED FROM ENCRYPTED PAYLOAD + IDEMPOTENCY)
CREATE TABLE IF NOT EXISTS messages (
  message_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  idempotency_key     TEXT NOT NULL,
  conversation_id     UUID NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
  sender_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  message_type        TEXT NOT NULL CHECK (message_type IN ('text', 'image', 'video', 'audio', 'voice', 'document', 'location', 'contact', 'poll', 'system')),
  encrypted_payload   BYTEA NOT NULL,
  encryption_iv       TEXT DEFAULT '',
  encryption_scheme   TEXT NOT NULL DEFAULT 'none' CHECK (encryption_scheme IN ('none', 'ecdh-aes-gcm-v1', 'double-ratchet-v1')),
  metadata_json       JSONB NOT NULL DEFAULT '{}'::jsonb,
  reply_to_message_id UUID REFERENCES messages(message_id) ON DELETE SET NULL,
  forwarded_from_id   UUID REFERENCES messages(message_id) ON DELETE SET NULL,
  view_once           BOOLEAN NOT NULL DEFAULT FALSE,
  status              TEXT NOT NULL DEFAULT 'SENT' CHECK (status IN ('PENDING', 'SENDING', 'SENT', 'DELIVERED', 'READ', 'FAILED')),
  server_seq          BIGSERIAL NOT NULL,
  expires_at          TIMESTAMPTZ,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  delivered_at        TIMESTAMPTZ,
  read_at             TIMESTAMPTZ,
  edited_at           TIMESTAMPTZ,
  deleted_at          TIMESTAMPTZ,
  UNIQUE (sender_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_messages_conv_created ON messages(conversation_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_messages_expires ON messages(expires_at) WHERE expires_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS message_status (
  message_id        UUID NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
  recipient_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status            TEXT NOT NULL DEFAULT 'SENT' CHECK (status IN ('SENT', 'DELIVERED', 'READ')),
  delivered_at      TIMESTAMPTZ,
  read_at           TIMESTAMPTZ,
  PRIMARY KEY (message_id, recipient_id)
);
CREATE INDEX IF NOT EXISTS idx_msg_status_undelivered ON message_status(recipient_id, status) WHERE status = 'SENT';

CREATE TABLE IF NOT EXISTS message_reactions (
  message_id        UUID NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
  user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  emoji             TEXT NOT NULL,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (message_id, user_id)
);

CREATE TABLE IF NOT EXISTS media_files (
  media_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  uploader_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  storage_key       TEXT UNIQUE NOT NULL,
  original_name     TEXT NOT NULL,
  mime_type         TEXT NOT NULL,
  size_bytes        BIGINT NOT NULL,
  sha256_checksum   TEXT NOT NULL,
  is_encrypted      BOOLEAN NOT NULL DEFAULT FALSE,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at        TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS message_attachments (
  attachment_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  message_id        UUID NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
  media_id          UUID NOT NULL REFERENCES media_files(media_id) ON DELETE CASCADE,
  duration_sec      INTEGER DEFAULT 0,
  width             INTEGER DEFAULT 0,
  height            INTEGER DEFAULT 0,
  thumbnail_key     TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS message_edit_history (
  edit_id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  message_id        UUID NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
  previous_payload  BYTEA NOT NULL,
  edited_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. DURABLE REAL-TIME SYNC EVENTS
CREATE TABLE IF NOT EXISTS sync_events (
  seq               BIGSERIAL PRIMARY KEY,
  event_id          UUID UNIQUE NOT NULL DEFAULT gen_random_uuid(),
  user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  conversation_id   UUID,
  event_type        TEXT NOT NULL,
  payload_json      JSONB NOT NULL,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sync_events_user_seq ON sync_events(user_id, seq);

-- 7. CHANNELS & STATUSES
CREATE TABLE IF NOT EXISTS channels (
  channel_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name              TEXT NOT NULL,
  description       TEXT NOT NULL DEFAULT '',
  owner_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  avatar_color      TEXT NOT NULL DEFAULT '#1565C0',
  verified          BOOLEAN NOT NULL DEFAULT FALSE,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS channel_followers (
  channel_id        UUID NOT NULL REFERENCES channels(channel_id) ON DELETE CASCADE,
  user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  muted             BOOLEAN NOT NULL DEFAULT FALSE,
  followed_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (channel_id, user_id)
);

CREATE TABLE IF NOT EXISTS channel_posts (
  post_id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  channel_id        UUID NOT NULL REFERENCES channels(channel_id) ON DELETE CASCADE,
  author_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body              TEXT NOT NULL DEFAULT '',
  media_id          UUID REFERENCES media_files(media_id) ON DELETE SET NULL,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS statuses (
  status_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status_type       TEXT NOT NULL DEFAULT 'text' CHECK (status_type IN ('text', 'image', 'video')),
  text_content      TEXT NOT NULL DEFAULT '',
  bg_color          TEXT NOT NULL DEFAULT '#0D47A1',
  media_id          UUID REFERENCES media_files(media_id) ON DELETE SET NULL,
  privacy_scope     TEXT NOT NULL DEFAULT 'everyone',
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at        TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS status_views (
  status_id         UUID NOT NULL REFERENCES statuses(status_id) ON DELETE CASCADE,
  viewer_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  viewed_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (status_id, viewer_id)
);

-- 8. CALLS, NOTIFICATIONS, BACKUPS & AUDIT EVENTS
CREATE TABLE IF NOT EXISTS calls (
  call_id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  caller_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  call_type         TEXT NOT NULL CHECK (call_type IN ('audio', 'video')),
  status            TEXT NOT NULL DEFAULT 'ringing' CHECK (status IN ('ringing', 'active', 'ended', 'missed', 'rejected')),
  duration_sec      INTEGER NOT NULL DEFAULT 0,
  started_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  ended_at          TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS call_participants (
  call_id           UUID NOT NULL REFERENCES calls(call_id) ON DELETE CASCADE,
  user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  joined_at         TIMESTAMPTZ,
  left_at           TIMESTAMPTZ,
  PRIMARY KEY (call_id, user_id)
);

CREATE TABLE IF NOT EXISTS notification_tokens (
  token             TEXT PRIMARY KEY,
  user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id         UUID NOT NULL REFERENCES user_devices(device_id) ON DELETE CASCADE,
  platform          TEXT NOT NULL DEFAULT 'android',
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS backup_metadata (
  backup_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  sha256_checksum   TEXT NOT NULL,
  size_bytes        BIGINT NOT NULL,
  message_count     INTEGER NOT NULL DEFAULT 0,
  storage_key       TEXT DEFAULT '',
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_events (
  event_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id           UUID REFERENCES users(id) ON DELETE SET NULL,
  action            TEXT NOT NULL,
  details_json      JSONB NOT NULL DEFAULT '{}'::jsonb,
  ip_address        TEXT DEFAULT '',
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_events_user_time ON audit_events(user_id, created_at DESC);
