import crypto from 'node:crypto';

/**
 * Sliding-window IP rate limiter to prevent brute-force & bandwidth abuse.
 */
export class RateLimiter {
  constructor(windowMs = 60_000, maxRequests = 120) {
    this.windowMs = windowMs;
    this.maxRequests = maxRequests;
    this.hits = new Map();
  }

  check(key) {
    const now = Date.now();
    const cutoff = now - this.windowMs;
    let timestamps = this.hits.get(key);
    if (!timestamps) {
      timestamps = [];
      this.hits.set(key, timestamps);
    }
    while (timestamps.length > 0 && timestamps[0] <= cutoff) {
      timestamps.shift();
    }
    if (timestamps.length >= this.maxRequests) {
      return {
        allowed: false,
        remaining: 0,
        retryAfterSec: Math.max(1, Math.ceil((timestamps[0] + this.windowMs - now) / 1000))
      };
    }
    timestamps.push(now);
    return {
      allowed: true,
      remaining: this.maxRequests - timestamps.length,
      retryAfterSec: 0
    };
  }

  sweep() {
    const cutoff = Date.now() - this.windowMs;
    for (const [key, timestamps] of this.hits.entries()) {
      while (timestamps.length > 0 && timestamps[0] <= cutoff) {
        timestamps.shift();
      }
      if (timestamps.length === 0) {
        this.hits.delete(key);
      }
    }
  }
}

/**
 * Lightweight SHA-256 Proof-of-Work challenge for explicit claim gates.
 * Stops automated link-preview bots and casual scrapers without third-party CAPTCHAs.
 */
export function createPowChallenge(difficultyBits = 12) {
  return {
    nonce: crypto.randomBytes(16).toString('base64url'),
    difficultyBits,
    issuedAt: Date.now()
  };
}

export function verifyPowSolution(nonce, solution, difficultyBits) {
  if (difficultyBits <= 0) return true;
  if (typeof nonce !== 'string' || typeof solution !== 'string' || solution.length > 64) {
    return false;
  }
  const digest = crypto.createHash('sha256').update(`${nonce}:${solution}`).digest();
  return hasLeadingZeroBits(digest, difficultyBits);
}

export function hasLeadingZeroBits(buffer, bits) {
  const fullBytes = Math.floor(bits / 8);
  const remBits = bits % 8;
  for (let i = 0; i < fullBytes; i++) {
    if (buffer[i] !== 0) return false;
  }
  if (remBits > 0) {
    const mask = 0xff << (8 - remBits);
    if ((buffer[fullBytes] & mask) !== 0) return false;
  }
  return true;
}

/**
 * Constant-time token comparison.
 */
export function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Apply hardened HTTP security headers to every response.
 */
export function applySecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
  );
}
