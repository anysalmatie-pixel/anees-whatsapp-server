/**
 * Pluggable SMS Provider for Production OTP Delivery.
 * Supports Twilio REST API or custom Webhook via environment variables.
 * Never logs or leaks OTP codes when a live SMS provider or strict production mode is enabled.
 */
class SmsProvider {
  constructor(env = process.env) {
    this.provider = (env.SMS_PROVIDER || "").trim().toLowerCase();
    this.twilioSid = env.TWILIO_ACCOUNT_SID || "";
    this.twilioToken = env.TWILIO_AUTH_TOKEN || "";
    this.twilioFrom = env.TWILIO_FROM || "";
    this.webhookUrl = env.SMS_WEBHOOK_URL || "";
    this.webhookSecret = env.SMS_WEBHOOK_SECRET || "";
    // Strict safety: demo OTP is strictly OFF when real SMS provider is active or ALLOW_DEMO_OTP=false
    this.isProductionStrict = this.provider === "twilio" || this.provider === "webhook" || env.ALLOW_DEMO_OTP === "false";
  }

  async sendOtp(phone, code) {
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
      if (!res.ok) {
        throw new Error(`فشل إرسال رسالة SMS عبر المزود (${res.status})`);
      }
      return { deliveredVia: "twilio", exposeDemoCode: false };
    }

    if (this.provider === "webhook" && this.webhookUrl) {
      const res = await fetch(this.webhookUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(this.webhookSecret ? { "X-SMS-Secret": this.webhookSecret } : {})
        },
        body: JSON.stringify({ phone, code, app: "Anees WhatsApp", expiresInSec: 300 })
      });
      if (!res.ok) {
        throw new Error(`فشل إرسال رسالة SMS عبر Webhook (${res.status})`);
      }
      return { deliveredVia: "webhook", exposeDemoCode: false };
    }

    if (this.isProductionStrict) {
      throw new Error("مزود SMS غير مهيأ في بيئة الإنتاج الصارمة");
    }

    // Academic / Graduation Demo Fallback (explicitly disabled in strict production)
    return { deliveredVia: "demo", exposeDemoCode: true };
  }
}

module.exports = { SmsProvider };
