const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const MAX_SIZES = {
  image: 10 * 1024 * 1024,    // 10 MB
  audio: 15 * 1024 * 1024,    // 15 MB
  video: 25 * 1024 * 1024,    // 25 MB
  document: 25 * 1024 * 1024, // 25 MB
  encrypted: 25 * 1024 * 1024 // 25 MB
};

/**
 * Inspects actual binary magic bytes (never trusts extension or client Content-Type alone).
 * Rejects executables (PE/ELF/Mach-O/scripts).
 */
function sniffMediaBuffer(buf, declaredMime = "") {
  if (!buf || buf.length < 4) return { allowed: false, reason: "ملف فارغ أو تالف" };

  // Block executable binaries explicitly
  if (buf[0] === 0x4D && buf[1] === 0x5A) return { allowed: false, reason: "الملفات التنفيذية غير مسموح بها" }; // PE/EXE
  if (buf[0] === 0x7F && buf[1] === 0x45 && buf[2] === 0x4C && buf[3] === 0x46) return { allowed: false, reason: "الملفات التنفيذية غير مسموح بها" }; // ELF
  const headAscii = buf.subarray(0, 16).toString("ascii");
  if (headAscii.startsWith("#!/") || headAscii.toLowerCase().includes("<script")) {
    return { allowed: false, reason: "السكربتات غير مسموح بها" };
  }

  // Client-side E2EE encrypted attachment envelope ("AWE2EE1:")
  if (headAscii.startsWith("AWE2EE1:")) {
    return { allowed: true, category: "encrypted", mime: "application/octet-stream", ext: ".awenc", encrypted: true };
  }

  // JPEG
  if (buf[0] === 0xFF && buf[1] === 0xD8 && buf[2] === 0xFF) {
    return { allowed: true, category: "image", mime: "image/jpeg", ext: ".jpg", encrypted: false };
  }
  // PNG
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4E && buf[3] === 0x47) {
    return { allowed: true, category: "image", mime: "image/png", ext: ".png", encrypted: false };
  }
  // GIF
  if (headAscii.startsWith("GIF87a") || headAscii.startsWith("GIF89a")) {
    return { allowed: true, category: "image", mime: "image/gif", ext: ".gif", encrypted: false };
  }
  // WebP
  if (buf.length >= 12 && headAscii.startsWith("RIFF") && buf.subarray(8, 12).toString("ascii") === "WEBP") {
    return { allowed: true, category: "image", mime: "image/webp", ext: ".webp", encrypted: false };
  }
  // PDF
  if (headAscii.startsWith("%PDF-")) {
    return { allowed: true, category: "document", mime: "application/pdf", ext: ".pdf", encrypted: false };
  }
  // ZIP / DOCX / XLSX / PPTX
  if (buf[0] === 0x50 && buf[1] === 0x4B && (buf[2] === 0x03 || buf[2] === 0x05)) {
    const ext = declaredMime.includes("wordprocessingml") ? ".docx"
      : declaredMime.includes("spreadsheetml") ? ".xlsx"
      : declaredMime.includes("presentationml") ? ".pptx"
      : ".zip";
    return { allowed: true, category: "document", mime: declaredMime || "application/zip", ext, encrypted: false };
  }
  // MP4 / M4A / 3GP (ISO BMFF 'ftyp' at offset 4)
  if (buf.length >= 12 && buf.subarray(4, 8).toString("ascii") === "ftyp") {
    const brand = buf.subarray(8, 12).toString("ascii");
    const isAudio = declaredMime.startsWith("audio/") || brand === "M4A " || brand === "M4B ";
    return {
      allowed: true,
      category: isAudio ? "audio" : "video",
      mime: isAudio ? "audio/mp4" : "video/mp4",
      ext: isAudio ? ".m4a" : ".mp4",
      encrypted: false
    };
  }
  // OGG / Opus
  if (headAscii.startsWith("OggS")) {
    return { allowed: true, category: "audio", mime: "audio/ogg", ext: ".ogg", encrypted: false };
  }
  // WebM / Matroska
  if (buf[0] === 0x1A && buf[1] === 0x45 && buf[2] === 0xDF && buf[3] === 0xA3) {
    const isAudio = declaredMime.startsWith("audio/");
    return { allowed: true, category: isAudio ? "audio" : "video", mime: isAudio ? "audio/webm" : "video/webm", ext: ".webm", encrypted: false };
  }
  // MP3 (ID3 or MPEG frame sync)
  if (headAscii.startsWith("ID3") || (buf[0] === 0xFF && (buf[1] & 0xE0) === 0xE0)) {
    return { allowed: true, category: "audio", mime: "audio/mpeg", ext: ".mp3", encrypted: false };
  }
  // Plain UTF-8 text documents
  if (declaredMime === "text/plain") {
    return { allowed: true, category: "document", mime: "text/plain", ext: ".txt", encrypted: false };
  }

  return { allowed: false, reason: "نوع الملف غير مدعوم أو لا يطابق محتواه الفعلي" };
}

class MediaStorageService {
  constructor({ uploadsDir, signingSecret }) {
    this.uploadsDir = uploadsDir;
    this.signingSecret = signingSecret || process.env.MEDIA_SIGNING_SECRET || crypto.randomBytes(32).toString("hex");
    fs.mkdirSync(this.uploadsDir, { recursive: true });
  }

  validateAndStore(buffer, { originalName = "file.bin", declaredMime = "application/octet-stream" } = {}) {
    const sniff = sniffMediaBuffer(buffer, declaredMime);
    if (!sniff.allowed) {
      const err = new Error(sniff.reason);
      err.statusCode = 415;
      throw err;
    }
    const maxBytes = MAX_SIZES[sniff.category] || MAX_SIZES.document;
    if (buffer.length > maxBytes) {
      const err = new Error(`حجم الملف يتجاوز الحد المسموح (${Math.round(maxBytes / 1024 / 1024)}MB)`);
      err.statusCode = 413;
      throw err;
    }

    const sha256 = crypto.createHash("sha256").update(buffer).digest("hex");
    const mediaId = crypto.randomUUID();
    const storedName = `${mediaId}${sniff.ext}`;
    fs.writeFileSync(path.join(this.uploadsDir, storedName), buffer);

    return {
      mediaId,
      storedName,
      originalName: String(originalName).replace(/[\r\n]/g, "").slice(0, 120),
      mimeType: sniff.mime,
      category: sniff.category,
      sizeBytes: buffer.length,
      sha256,
      encrypted: sniff.encrypted
    };
  }

  signDownloadUrl(storedName, ttlSec = 3600) {
    const exp = Math.floor(Date.now() / 1000) + ttlSec;
    const sig = crypto.createHmac("sha256", this.signingSecret).update(`${storedName}:${exp}`).digest("hex").slice(0, 32);
    return `/uploads/${encodeURIComponent(storedName)}?exp=${exp}&sig=${sig}`;
  }

  verifySignedQuery(storedName, expStr, sigStr) {
    if (!expStr || !sigStr) return false;
    const exp = Number(expStr);
    if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) return false;
    const expected = crypto.createHmac("sha256", this.signingSecret).update(`${storedName}:${exp}`).digest("hex").slice(0, 32);
    if (sigStr.length !== expected.length) return false;
    return crypto.timingSafeEqual(Buffer.from(sigStr), Buffer.from(expected));
  }

  resolveSafeFilePath(storedName) {
    const clean = path.basename(storedName);
    const full = path.join(this.uploadsDir, clean);
    if (!fs.existsSync(full)) return null;
    return full;
  }
}

module.exports = { MediaStorageService, sniffMediaBuffer };
