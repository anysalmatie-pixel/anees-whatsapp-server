/**
 * Pluggable Production OTP Delivery Provider:
 * Priority:
 *   1. Twilio real carrier SMS (SMS_PROVIDER=twilio)
 *   2. Custom SMS Webhook (SMS_PROVIDER=webhook)
 *   3. Official Meta WhatsApp Cloud API OTP (SMS_PROVIDER=meta OR automatic when META_WA_PHONE_ID + META_WA_ACCESS_TOKEN are set!)
 *   4. Graduation demo fallback (ONLY when no live provider is configured and ALLOW_DEMO_OTP !== "false")
 */
class SmsProvider {
  constructor(env = process.env, metaBridge = null) {
    this.provider = (env.SMS_PROVIDER || "").trim().toLowerCase();
    this.twilioSid = env.TWILIO_ACCOUNT_SID || "";
    this.twilioToken = env.TWILIO_AUTH_TOKEN || "";
    this.twilioFrom = env.TWILIO_FROM || "";
    this.webhookUrl = env.SMS_WEBHOOK_URL || "";
    this.webhookSecret = env.SMS_WEBHOOK_SECRET || "";
    this.metaBridge = metaBridge;
    this.isProductionStrict =
      this.provider === "twilio" ||
      this.provider === "webhook" ||
      this.provider === "meta" ||
      env.ALLOW_DEMO_OTP === "false";
  }

  async sendOtp(phone, code) {
    // 1. Real Carrier SMS via Twilio
    if (this.provider === "twilio" && this.twilioSid && this.twilioToken && this.twilioFrom) {
      const auth = Buffer.from(`${this.twilioSid}:${this.twilioToken}`).toString("base64");
      const form = new URLSearchParams({
        To: phone,
        From: this.twilioFrom,
        Body: `رمز التحقق الخاص بك في Anees WhatsApp هو: ${code} (صالح لمدة 5 دقائق). لا تشاركه مع أحد.`
      });
      const res = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${this.twilioSid}/Messages.json`, {
        method: "POST",
        headers: {
          Authorization: `Basic ${auth}`,
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: form.toString()
      });
      if (!res.ok) throw new Error(`فشل إرسال رسالة SMS عبر المزود (${res.status})`);
      return { deliveredVia: "twilio", exposeDemoCode: false };
    }

    // 2. Real Carrier SMS via Custom Webhook
    if (this.provider === "webhook" && this.webhookUrl) {
      const res = await fetch(this.webhookUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(this.webhookSecret ? { "X-SMS-Secret": this.webhookSecret } : {})
        },
        body: JSON.stringify({ phone, code, app: "Anees WhatsApp", expiresInSec: 300 })
      });
      if (!res.ok) throw new Error(`فشل إرسال رسالة SMS عبر Webhook (${res.status})`);
      return { deliveredVia: "webhook", exposeDemoCode: false };
    }

    // 3. Automatic Real OTP Delivery via Official Meta WhatsApp Cloud API (if configured!)
    if ((this.provider === "meta" || !this.provider) && this.metaBridge && this.metaBridge.isConfigured) {
      await this.metaBridge.sendTextMessage(
        phone,
        `🔐 رمز التحقق الخاص بك في Anees WhatsApp هو: *${code}*\nصالح لمدة 5 دقائق — لا تشاركه مع أحد.`
      );
      return { deliveredVia: "meta_whatsapp", exposeDemoCode: false };
    }

    if (this.isProductionStrict) {
      throw new Error("مزود SMS/OTP غير مهيأ في بيئة الإنتاج الصارمة");
    }

    // 4. Academic Demo Fallback (auto-disabled the instant Twilio / Webhook / Meta is configured)
    return { deliveredVia: "demo", exposeDemoCode: true };
  }
}

module.exports = { SmsProvider };
