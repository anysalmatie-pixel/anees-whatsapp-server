/**
 * Sliding-window Rate Limiter (IP & Phone protection against OTP/Auth/Upload abuse)
 */
class SlidingWindowRateLimiter {
  constructor({ enabled = true } = {}) {
    this.enabled = enabled;
    this.buckets = new Map();
    const cleanup = setInterval(() => this.prune(), 60_000);
    if (cleanup.unref) cleanup.unref();
  }

  check(bucketName, key, { limit, windowMs }) {
    if (!this.enabled) return { allowed: true, remaining: limit, retryAfterSec: 0 };
    const fullKey = `${bucketName}:${key}`;
    const now = Date.now();
    const cutoff = now - windowMs;
    const arr = (this.buckets.get(fullKey) || []).filter(ts => ts > cutoff);
    if (arr.length >= limit) {
      const oldest = arr[0];
      const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
      this.buckets.set(fullKey, arr);
      return { allowed: false, remaining: 0, retryAfterSec };
    }
    arr.push(now);
    this.buckets.set(fullKey, arr);
    return { allowed: true, remaining: Math.max(0, limit - arr.length), retryAfterSec: 0 };
  }

  prune() {
    const now = Date.now();
    for (const [k, arr] of this.buckets.entries()) {
      const recent = arr.filter(ts => now - ts < 3600_000);
      if (recent.length === 0) this.buckets.delete(k);
      else this.buckets.set(k, recent);
    }
  }
}

module.exports = { SlidingWindowRateLimiter };
