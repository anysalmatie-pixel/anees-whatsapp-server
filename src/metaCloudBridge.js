/**
 * Official Meta WhatsApp Business Cloud API Bridge (Graph API v21.0)
 * Documented, sanctioned integration allowing Anees WhatsApp users to send & receive
 * messages with official WhatsApp users via a Meta Developers Cloud API Phone Number.
 */
class MetaCloudBridge {
  constructor(env = process.env) {
    this.phoneId = (env.META_WA_PHONE_ID || "").trim();
    this.accessToken = (env.META_WA_ACCESS_TOKEN || "").trim();
    this.verifyToken = (env.META_WA_VERIFY_TOKEN || "anees_whatsapp_meta_verify_2026").trim();
    this.apiVersion = (env.META_WA_API_VERSION || "v21.0").trim();
  }

  get isConfigured() {
    return Boolean(this.phoneId && this.accessToken);
  }

  verifyWebhook(mode, token, challenge) {
    if (mode === "subscribe" && token === this.verifyToken && challenge) {
      return { ok: true, challenge };
    }
    return { ok: false };
  }

  parseIncomingWebhook(body) {
    const out = [];
    const entries = Array.isArray(body?.entry) ? body.entry : [];
    for (const entry of entries) {
      const changes = Array.isArray(entry?.changes) ? entry.changes : [];
      for (const ch of changes) {
        const val = ch?.value;
        const contacts = Array.isArray(val?.contacts) ? val.contacts : [];
        const nameByWaId = new Map();
        for (const c of contacts) {
          if (c?.wa_id) nameByWaId.set(c.wa_id, c?.profile?.name || `+${c.wa_id}`);
        }
        const messages = Array.isArray(val?.messages) ? val.messages : [];
        for (const m of messages) {
          const fromDigits = String(m.from || "").replace(/[^\d]/g, "");
          if (!fromDigits) continue;
          const text = m.type === "text"
            ? (m.text?.body || "")
            : `[رسالة ${m.type || "وسائط"} من واتساب الرسمي]`;
          out.push({
            externalId: m.id || "",
            fromPhone: `+${fromDigits}`,
            senderName: nameByWaId.get(fromDigits) || `+${fromDigits}`,
            text,
            timestamp: m.timestamp ? Number(m.timestamp) * 1000 : Date.now()
          });
        }
      }
    }
    return out;
  }

  async sendTextMessage(toPhone, text) {
    if (!this.isConfigured) {
      const err = new Error("جسر Meta WhatsApp Cloud API غير مهيأ بعد — أضف META_WA_PHONE_ID و META_WA_ACCESS_TOKEN في إعدادات Render");
      err.statusCode = 503;
      throw err;
    }
    const cleanTo = String(toPhone || "").replace(/[^\d]/g, "");
    if (cleanTo.length < 7) {
      const err = new Error("رقم هاتف المستلم غير صحيح");
      err.statusCode = 400;
      throw err;
    }
    const url = `https://graph.facebook.com/${this.apiVersion}/${this.phoneId}/messages`;
    const res = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.accessToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        messaging_product: "whatsapp",
        recipient_type: "individual",
        to: cleanTo,
        type: "text",
        text: { preview_url: false, body: String(text || "").slice(0, 4096) }
      })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const msg = data?.error?.message || `فشل الإرسال عبر Meta Cloud API (${res.status})`;
      const err = new Error(msg);
      err.statusCode = res.status;
      throw err;
    }
    return { ok: true, externalMessageId: data?.messages?.[0]?.id || "", to: `+${cleanTo}` };
  }
}

module.exports = { MetaCloudBridge };
