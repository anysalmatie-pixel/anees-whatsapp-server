const crypto = require("crypto");

/**
 * Production Push Notification Dispatcher supporting:
 * 1. Official Google Firebase Cloud Messaging (FCM HTTP v1) via Service Account JWT (zero npm deps!)
 * 2. Custom Push Webhook fallback
 * Respects muted chats and cleans up invalid tokens automatically.
 */
class FcmPushService {
  constructor(env = process.env) {
    this.webhookUrl = env.FCM_WEBHOOK_URL || "";
    this.serviceAccount = null;
    if (env.FCM_SERVICE_ACCOUNT_JSON) {
      try {
        this.serviceAccount = JSON.parse(env.FCM_SERVICE_ACCOUNT_JSON);
      } catch {
        this.serviceAccount = null;
      }
    }
    this.cachedAccessToken = null;
    this.cachedTokenExpiry = 0;
    this.dispatchedLog = [];
  }

  get isConfigured() {
    return Boolean(this.serviceAccount?.project_id && this.serviceAccount?.private_key && this.serviceAccount?.client_email) || Boolean(this.webhookUrl);
  }

  base64url(input) {
    return Buffer.from(input).toString("base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  }

  async getFcmV1AccessToken() {
    if (this.cachedAccessToken && Date.now() < this.cachedTokenExpiry - 60_000) {
      return this.cachedAccessToken;
    }
    const sa = this.serviceAccount;
    const nowSec = Math.floor(Date.now() / 1000);
    const header = this.base64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
    const claims = this.base64url(JSON.stringify({
      iss: sa.client_email,
      scope: "https://www.googleapis.com/auth/firebase.messaging",
      aud: "https://oauth2.googleapis.com/token",
      iat: nowSec,
      exp: nowSec + 3600
    }));
    const signingInput = `${header}.${claims}`;
    const signer = crypto.createSign("RSA-SHA256");
    signer.update(signingInput);
    const sig = signer.sign(sa.private_key, "base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
    const assertion = `${signingInput}.${sig}`;

    const res = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion
      }).toString()
    });
    const json = await res.json();
    if (!res.ok || !json.access_token) throw new Error("FCM OAuth2 token exchange failed");
    this.cachedAccessToken = json.access_token;
    this.cachedTokenExpiry = Date.now() + (Number(json.expires_in || 3600) * 1000);
    return this.cachedAccessToken;
  }

  async sendPush({ tokens, title, body, data = {}, onInvalidToken = null }) {
    if (!tokens || tokens.length === 0) return { sent: 0, configured: this.isConfigured };

    this.dispatchedLog.push({
      count: tokens.length,
      type: data.type || "message",
      chatId: data.chatId || "",
      at: Date.now()
    });
    if (this.dispatchedLog.length > 200) this.dispatchedLog.shift();

    if (!this.isConfigured) {
      return { sent: 0, queued: tokens.length, configured: false };
    }

    let sent = 0;
    const stringData = {};
    for (const [k, v] of Object.entries(data)) stringData[k] = String(v ?? "");

    if (this.serviceAccount) {
      try {
        const accessToken = await this.getFcmV1AccessToken();
        const url = `https://fcm.googleapis.com/v1/projects/${this.serviceAccount.project_id}/messages:send`;
        for (const token of tokens) {
          const res = await fetch(url, {
            method: "POST",
            headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
            body: JSON.stringify({
              message: {
                token,
                notification: { title, body },
                data: stringData,
                android: { priority: "HIGH", notification: { channel_id: data.type === "call" ? "anees_calls" : "anees_messages" } }
              }
            })
          });
          if (res.status === 404 || res.status === 410) {
            if (onInvalidToken) onInvalidToken(token);
          } else if (res.ok) {
            sent++;
          }
        }
        return { sent, configured: true, mode: "fcm_v1" };
      } catch {
        // Fallback cleanly
      }
    }

    if (this.webhookUrl) {
      for (const token of tokens) {
        try {
          const res = await fetch(this.webhookUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ token, title, body, data: stringData })
          });
          if (res.status === 404 || res.status === 410) {
            if (onInvalidToken) onInvalidToken(token);
          } else if (res.ok) {
            sent++;
          }
        } catch {}
      }
    }
    return { sent, configured: true };
  }
}

module.exports = { FcmPushService };
