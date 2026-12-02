/**
 * Multi-Channel Production OTP Delivery Engine (matches Official WhatsApp verification channels):
 *   1. channel = "sms"      -> Twilio SMS / Custom SMS Webhook
 *   2. channel = "call"     -> Twilio Programmable Voice Call (reads 6 digits aloud slowly in Arabic!)
 *   3. channel = "email"    -> Brevo REST API (300 free/day) / Resend REST API / Free Gmail Apps Script HTTPS Webhook
 *   4. channel = "whatsapp" -> Official Meta WhatsApp Business Cloud API
 *
 * Automatically hides demoOtp whenever a live provider delivers the code OR ALLOW_DEMO_OTP=false.
 */
class SmsProvider {
  constructor(env = process.env, metaBridge = null) {
    this.provider = (env.SMS_PROVIDER || "").trim().toLowerCase();
    this.twilioSid = (env.TWILIO_ACCOUNT_SID || "").trim();
    this.twilioToken = (env.TWILIO_AUTH_TOKEN || "").trim();
    this.twilioFrom = (env.TWILIO_FROM || "").trim();
    this.smsWebhookUrl = (env.SMS_WEBHOOK_URL || "").trim();
    this.smsWebhookSecret = (env.SMS_WEBHOOK_SECRET || "").trim();

    // HTTPS Email providers (100% compatible with Render Free Tier where outbound SMTP ports are blocked)
    this.brevoApiKey = (env.BREVO_API_KEY || "").trim();
    this.resendApiKey = (env.RESEND_API_KEY || "").trim();
    this.emailWebhookUrl = (env.EMAIL_WEBHOOK_URL || "").trim();
    this.emailWebhookSecret = (env.EMAIL_WEBHOOK_SECRET || "").trim();
    this.emailFrom = (env.EMAIL_FROM || "noreply@aneeswhatsapp.app").trim();
    this.emailFromName = (env.EMAIL_FROM_NAME || "Anees WhatsApp").trim();

    this.metaBridge = metaBridge;
    this.isProductionStrict = env.ALLOW_DEMO_OTP === "false" || (env.RENDER === "true" && env.ALLOW_DEMO_OTP !== "true");
  }

  get availableChannels() {
    return {
      sms: Boolean((this.twilioSid && this.twilioToken && this.twilioFrom) || this.smsWebhookUrl),
      call: Boolean(this.twilioSid && this.twilioToken && this.twilioFrom),
      email: Boolean(this.brevoApiKey || this.resendApiKey || this.emailWebhookUrl),
      whatsapp: Boolean(this.metaBridge && this.metaBridge.isConfigured)
    };
  }

  buildOtpEmailHtml(code, phone) {
    return `
      <div dir="rtl" style="font-family:Arial,sans-serif;max-width:480px;margin:auto;padding:24px;border:1px solid #e5e7eb;border-radius:14px;background:#ffffff">
        <h2 style="color:#008069;margin-top:0">Anees WhatsApp — رمز التحقق</h2>
        <p style="color:#374151;font-size:15px">مرحباً، تم طلب رمز تحقق لحساب رقم الهاتف <strong>${phone}</strong>:</p>
        <div style="text-align:center;margin:22px 0;padding:16px;background:#e7f8f2;border-radius:10px;font-size:32px;font-weight:bold;letter-spacing:8px;color:#008069">
          ${code}
        </div>
        <p style="color:#6b7280;font-size:13px">هذا الرمز صالح لمدة <strong>5 دقائق</strong> فقط. لا تشاركه مع أي شخص.</p>
      </div>
    `.trim();
  }

  async sendEmailOtp(email, code, phone) {
    const cleanEmail = String(email || "").trim();
    if (!cleanEmail) {
      const err = new Error("لا يوجد بريد إلكتروني مرتبط بهذا الحساب بعد، أدخل بريدك الإلكتروني لاستلام رمز التحقق الحقيقي");
      err.statusCode = 400;
      err.needsEmail = true;
      throw err;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      const err = new Error("يرجى إدخال بريد إلكتروني صحيح");
      err.statusCode = 400;
      err.needsEmail = true;
      throw err;
    }
    const subject = `رمز التحقق في Anees WhatsApp: ${code}`;
    const html = this.buildOtpEmailHtml(code, phone);
    const text = `رمز التحقق الخاص بك في Anees WhatsApp هو: ${code} (صالح لمدة 5 دقائق). لا تشاركه مع أحد.`;

    // Option A: Brevo Transactional Email API (300 FREE emails/day, works with any Gmail sender)
    if (this.brevoApiKey) {
      const res = await fetch("https://api.brevo.com/v3/smtp/email", {
        method: "POST",
        headers: {
          "api-key": this.brevoApiKey,
          "Content-Type": "application/json",
          Accept: "application/json"
        },
        body: JSON.stringify({
          sender: { name: this.emailFromName, email: this.emailFrom },
          to: [{ email: cleanEmail }],
          subject,
          htmlContent: html,
          textContent: text
        })
      });
      if (!res.ok) throw new Error(`فشل إرسال البريد عبر Brevo (${res.status})`);
      return { deliveredVia: "email_brevo", channel: "email", exposeDemoCode: false };
    }

    // Option B: Resend API (100 FREE emails/day)
    if (this.resendApiKey) {
      const res = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${this.resendApiKey}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          from: `${this.emailFromName} <${this.emailFrom}>`,
          to: [cleanEmail],
          subject,
          html,
          text
        })
      });
      if (!res.ok) throw new Error(`فشل إرسال البريد عبر Resend (${res.status})`);
      return { deliveredVia: "email_resend", channel: "email", exposeDemoCode: false };
    }

    // Option C: Free Google Apps Script Gmail Webhook (5-line free HTTPS bridge on your Gmail!)
    if (this.emailWebhookUrl) {
      const res = await fetch(this.emailWebhookUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(this.emailWebhookSecret ? { "X-Email-Secret": this.emailWebhookSecret } : {})
        },
        body: JSON.stringify({ to: cleanEmail, subject, html, text, code, phone })
      });
      if (!res.ok) throw new Error(`فشل إرسال البريد عبر Webhook (${res.status})`);
      return { deliveredVia: "email_webhook", channel: "email", exposeDemoCode: false };
    }

    if (this.isProductionStrict) {
      throw new Error("مزود البريد الإلكتروني غير مهيأ (أضف BREVO_API_KEY أو RESEND_API_KEY أو EMAIL_WEBHOOK_URL في Render)");
    }
    return { deliveredVia: "email_demo", channel: "email", exposeDemoCode: true };
  }

  async sendVoiceCallOtp(phone, code) {
    if (this.twilioSid && this.twilioToken && this.twilioFrom) {
      const spacedDigits = String(code).split("").join("، ");
      const twiml = `<Response><Say language="ar-XA">مرحباً بك في أنيس واتساب. رمز التحقق الخاص بك هو: ${spacedDigits}. أكرر، رمز التحقق هو: ${spacedDigits}.</Say></Response>`;
      const auth = Buffer.from(`${this.twilioSid}:${this.twilioToken}`).toString("base64");
      const form = new URLSearchParams({
        To: phone,
        From: this.twilioFrom,
        Twiml: twiml
      });
      const res = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${this.twilioSid}/Calls.json`, {
        method: "POST",
        headers: {
          Authorization: `Basic ${auth}`,
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: form.toString()
      });
      if (!res.ok) throw new Error(`فشل إجراء مكالمة التحقق الصوتية (${res.status})`);
      return { deliveredVia: "twilio_call", channel: "call", exposeDemoCode: false };
    }

    if (this.isProductionStrict) {
      throw new Error("مزود المكالمات الصوتية غير مهيأ في بيئة الإنتاج (أضف مفاتيح Twilio في Render)");
    }
    return { deliveredVia: "call_demo", channel: "call", exposeDemoCode: true };
  }

  async sendOtp(phone, code, { channel = "sms", email = "" } = {}) {
    const ch = String(channel || "sms").trim().toLowerCase();

    // Channel 1: Email OTP
    if (ch === "email") {
      return this.sendEmailOtp(email, code, phone);
    }

    // Channel 2: Voice Call OTP ("اتصل بي")
    if (ch === "call") {
      return this.sendVoiceCallOtp(phone, code);
    }

    // Channel 3: Official Meta WhatsApp OTP
    if (ch === "whatsapp") {
      if (this.metaBridge && this.metaBridge.isConfigured) {
        await this.metaBridge.sendTextMessage(
          phone,
          `🔐 رمز التحقق الخاص بك في Anees WhatsApp هو: *${code}*\nصالح لمدة 5 دقائق — لا تشاركه مع أحد.`
        );
        return { deliveredVia: "meta_whatsapp", channel: "whatsapp", exposeDemoCode: false };
      }
      if (this.isProductionStrict) {
        throw new Error("جسر واتساب الرسمي غير مهيأ بعد في Render");
      }
      return { deliveredVia: "whatsapp_demo", channel: "whatsapp", exposeDemoCode: true };
    }

    // Channel 4: Real Carrier SMS (default "sms")
    if ((this.provider === "twilio" || !this.provider) && this.twilioSid && this.twilioToken && this.twilioFrom) {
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
      return { deliveredVia: "twilio_sms", channel: "sms", exposeDemoCode: false };
    }

    if (this.smsWebhookUrl) {
      const res = await fetch(this.smsWebhookUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(this.smsWebhookSecret ? { "X-SMS-Secret": this.smsWebhookSecret } : {})
        },
        body: JSON.stringify({ phone, code, channel: "sms", app: "Anees WhatsApp", expiresInSec: 300 })
      });
      if (!res.ok) throw new Error(`فشل إرسال رسالة SMS عبر Webhook (${res.status})`);
      return { deliveredVia: "sms_webhook", channel: "sms", exposeDemoCode: false };
    }

    // Auto-fallback to Meta WhatsApp if configured and no SMS provider set
    if (!this.provider && this.metaBridge && this.metaBridge.isConfigured) {
      await this.metaBridge.sendTextMessage(
        phone,
        `🔐 رمز التحقق الخاص بك في Anees WhatsApp هو: *${code}*\nصالح لمدة 5 دقائق — لا تشاركه مع أحد.`
      );
      return { deliveredVia: "meta_whatsapp", channel: "whatsapp", exposeDemoCode: false };
    }

    // Auto-fallback to real Email OTP if configured and account has/supplied an email
    if (!this.provider && this.availableChannels.email && email) {
      return this.sendEmailOtp(email, code, phone);
    }

    if (this.isProductionStrict || this.provider === "twilio" || this.provider === "webhook") {
      if (this.availableChannels.email && !email) {
        const err = new Error("أدخل بريدك الإلكتروني لاستلام رمز التحقق الحقيقي (خدمة SMS غير مفعّلة بعد على الخادم)");
        err.statusCode = 400;
        err.needsEmail = true;
        throw err;
      }
      throw new Error("مزود SMS غير مهيأ في بيئة الإنتاج الصارمة");
    }

    return { deliveredVia: "demo", channel: "sms", exposeDemoCode: true };
  }
}

module.exports = { SmsProvider };
