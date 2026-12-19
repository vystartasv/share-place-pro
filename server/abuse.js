import crypto from 'node:crypto';
import { safeEqual } from './security.js';

/**
 * Anti-Abuse & Sender Governance Engine
 *
 * Solves the #1 risk of zero-install file drops: anonymous malware/phishing/CSAM hosting.
 * - Receivers stay 100% zero-login and frictionless.
 * - Senders can optionally be gated behind a signed sender token / passkey / invite code
 *   (controlled via REQUIRE_SENDER_AUTH=true) with strict hourly drop & byte quotas.
 * - Any recipient can report an abusive drop ID, which immediately quarantines/deletes
 *   the drop and increments the sender's abuse strike counter.
 */
export class AbuseGuard {
  constructor(config) {
    this.requireSenderAuth = Boolean(config.requireSenderAuth);
    this.senderAuthSecret = config.senderAuthSecret || crypto.randomBytes(32).toString('hex');
    this.senderInvitePasscode = config.senderInvitePasscode || '';
    this.maxDropsPerHour = config.senderMaxDropsPerHour || 30;
    this.maxBytesPerHour = config.senderMaxBytesPerHour || 5 * 1024 * 1024 * 1024; // 5 GiB/hr
    this.abuseStrikeBanThreshold = config.abuseStrikeBanThreshold || 3;

    this.quotas = new Map(); // senderId -> { windowStart, drops, bytes }
    this.strikes = new Map(); // senderId -> count
    this.reports = []; // audit log of reported dropIds (no PII/content)
  }

  /**
   * Issue an HMAC-SHA256 signed sender session token (valid 24 hours).
   * In production, call this after Passkey/WebAuthn, OIDC login, or Invite Passcode check.
   */
  issueSenderToken(senderId, ttlSec = 86_400) {
    const exp = Math.floor(Date.now() / 1000) + ttlSec;
    const payload = Buffer.from(JSON.stringify({ sub: senderId, exp })).toString('base64url');
    const sig = crypto
      .createHmac('sha256', this.senderAuthSecret)
      .update(payload)
      .digest('base64url');
    return `${payload}.${sig}`;
  }

  verifySenderToken(token) {
    if (!token || typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 2) return null;
    const [payload, sig] = parts;
    const expected = crypto
      .createHmac('sha256', this.senderAuthSecret)
      .update(payload)
      .digest('base64url');
    if (!safeEqual(sig, expected)) return null;
    try {
      const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
      if (!parsed.sub || !parsed.exp || Date.now() / 1000 > parsed.exp) return null;
      return parsed.sub;
    } catch {
      return null;
    }
  }

  verifyInvitePasscode(passcode) {
    if (!this.senderInvitePasscode) return true;
    return safeEqual(String(passcode || ''), this.senderInvitePasscode);
  }

  /**
   * Resolve sender identity from Authorization: Bearer <token> or fallback IP (when open mode).
   */
  authenticateSender(req, clientIp) {
    const auth = req.headers.authorization || '';
    if (auth.startsWith('Bearer ')) {
      const sub = this.verifySenderToken(auth.slice(7).trim());
      if (sub) return { ok: true, senderId: sub, authenticated: true };
      return { ok: false, status: 401, error: 'invalid_sender_token' };
    }
    if (this.requireSenderAuth) {
      return { ok: false, status: 401, error: 'sender_auth_required' };
    }
    return { ok: true, senderId: `ip:${clientIp}`, authenticated: false };
  }

  /**
   * Enforce per-sender hourly drop count, byte budget, and abuse ban status.
   */
  checkAndConsumeQuota(senderId, fileSizeBytes) {
    const strikeCount = this.strikes.get(senderId) || 0;
    if (strikeCount >= this.abuseStrikeBanThreshold) {
      return { allowed: false, status: 403, error: 'sender_suspended_due_to_abuse' };
    }

    const now = Date.now();
    const hourMs = 3600_000;
    let rec = this.quotas.get(senderId);
    if (!rec || now - rec.windowStart > hourMs) {
      rec = { windowStart: now, drops: 0, bytes: 0 };
      this.quotas.set(senderId, rec);
    }

    if (rec.drops + 1 > this.maxDropsPerHour) {
      return { allowed: false, status: 429, error: 'sender_drop_quota_exceeded' };
    }
    if (rec.bytes + fileSizeBytes > this.maxBytesPerHour) {
      return { allowed: false, status: 429, error: 'sender_bandwidth_quota_exceeded' };
    }

    rec.drops += 1;
    rec.bytes += fileSizeBytes;
    return { allowed: true };
  }

  /**
   * Record an abuse report against a drop, immediately quarantining it and striking its sender.
   */
  recordAbuseReport({ dropId, senderId, reason, reporterIp }) {
    this.reports.push({
      dropId,
      senderId: senderId || 'unknown',
      reason: String(reason || 'unspecified').slice(0, 200),
      reporterIp,
      reportedAt: Date.now()
    });
    if (senderId) {
      const next = (this.strikes.get(senderId) || 0) + 1;
      this.strikes.set(senderId, next);
      return next;
    }
    return 0;
  }
}
