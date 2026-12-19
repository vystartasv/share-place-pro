import crypto from 'node:crypto';
import { createPowChallenge, safeEqual } from './security.js';

const WORDLIST = [
  'amber', 'atlas', 'birch', 'cedar', 'cider', 'cloud', 'comet', 'coral',
  'crane', 'delta', 'ember', 'finch', 'fjord', 'flame', 'flint', 'frost',
  'grove', 'haven', 'ivory', 'jade', 'kayak', 'larch', 'lemon', 'lotus',
  'maple', 'marsh', 'melon', 'mocha', 'north', 'olive', 'omega', 'orbit',
  'otter', 'pearl', 'petal', 'pilot', 'plume', 'prism', 'pulse', 'quartz',
  'raven', 'ridge', 'river', 'robin', 'sable', 'sage', 'solar', 'spark',
  'spire', 'stone', 'storm', 'swift', 'terra', 'tiger', 'topaz', 'trail',
  'tulip', 'vapor', 'velvet', 'vivid', 'whale', 'willow', 'zephyr', 'zinc'
];

export function generateShortCode() {
  const num = crypto.randomInt(10, 100);
  const w1 = WORDLIST[crypto.randomInt(0, WORDLIST.length)];
  const w2 = WORDLIST[crypto.randomInt(0, WORDLIST.length)];
  return `${num}-${w1}-${w2}`;
}

/**
 * In-memory ephemeral drop registry (default for single-node dev/test).
 * Shares identical async interface with RedisDropStore (server/store-redis.js).
 */
export class DropStore {
  constructor(config, onExpire) {
    this.config = config;
    this.onExpire = onExpire;
    this.drops = new Map();
    this.shortCodes = new Map();
    this.claimTokens = new Map();
  }

  async activeDropCount() {
    return this.drops.size;
  }

  async createDrop({
    encryptedMeta,
    totalChunks,
    totalSize,
    chunkSize,
    ttlSeconds,
    maxDownloads,
    pinVerifier = null,
    enableShortCode = true
  }) {
    const id = crypto.randomBytes(12).toString('base64url');
    const uploadToken = crypto.randomBytes(24).toString('base64url');
    const clampedTtl = Math.min(
      Math.max(60, Number(ttlSeconds) || this.config.defaultTtlSeconds),
      this.config.maxTtlSeconds
    );
    const clampedMaxDl = Math.min(
      Math.max(1, Number(maxDownloads) || this.config.defaultMaxDownloads),
      this.config.maxDownloadsCap
    );

    let shortCode = null;
    if (enableShortCode) {
      for (let i = 0; i < 8; i++) {
        const candidate = generateShortCode();
        if (!this.shortCodes.has(candidate)) {
          shortCode = candidate;
          this.shortCodes.set(candidate, { dropId: id });
          break;
        }
      }
    }

    const now = Date.now();
    const drop = {
      id,
      uploadToken,
      encryptedMeta,
      totalChunks,
      totalSize,
      chunkSize,
      uploadedChunks: new Set(),
      uploadedChunkCount: 0,
      finalized: false,
      createdAt: now,
      expiresAt: now + clampedTtl * 1000,
      maxDownloads: clampedMaxDl,
      downloadsUsed: 0,
      pinVerifier,
      pinAttempts: 0,
      shortCode,
      powChallenge: createPowChallenge(this.config.powDifficultyBits)
    };

    this.drops.set(id, drop);
    return drop;
  }

  async getDrop(id) {
    const drop = this.drops.get(id);
    if (!drop) return null;
    if (Date.now() > drop.expiresAt) {
      await this.deleteDrop(id);
      return null;
    }
    return drop;
  }

  verifyUploadToken(drop, token) {
    return safeEqual(drop.uploadToken, token);
  }

  async markChunkUploaded(id, chunkIndex) {
    const drop = await this.getDrop(id);
    if (!drop) return null;
    drop.uploadedChunks.add(chunkIndex);
    drop.uploadedChunkCount = drop.uploadedChunks.size;
    if (drop.uploadedChunkCount >= drop.totalChunks) {
      drop.finalized = true;
    }
    return drop;
  }

  async resolveShortCode(rawCode) {
    const normalized = String(rawCode || '').trim().toLowerCase();
    const entry = this.shortCodes.get(normalized);
    if (!entry) return null;
    const drop = await this.getDrop(entry.dropId);
    if (!drop) {
      this.shortCodes.delete(normalized);
      return null;
    }
    return drop;
  }

  async issueClaimToken(id, pinVerifierAttempt = null) {
    const drop = await this.getDrop(id);
    if (!drop) return { error: 'not_found' };
    if (drop.downloadsUsed >= drop.maxDownloads) {
      await this.deleteDrop(id);
      return { error: 'exhausted' };
    }

    if (drop.pinVerifier) {
      if (!pinVerifierAttempt || !safeEqual(drop.pinVerifier, pinVerifierAttempt)) {
        drop.pinAttempts += 1;
        if (drop.pinAttempts >= this.config.maxCodeAttempts) {
          await this.deleteDrop(id);
          return { error: 'locked_out' };
        }
        return {
          error: 'invalid_pin',
          attemptsRemaining: this.config.maxCodeAttempts - drop.pinAttempts
        };
      }
    }

    drop.downloadsUsed += 1;
    drop.powChallenge = createPowChallenge(this.config.powDifficultyBits);

    const token = crypto.randomBytes(24).toString('base64url');
    this.claimTokens.set(token, {
      dropId: id,
      expiresAt: Date.now() + 15 * 60 * 1000,
      burnedAfterDownload: drop.downloadsUsed >= drop.maxDownloads
    });

    return {
      claimToken: token,
      downloadsRemaining: Math.max(0, drop.maxDownloads - drop.downloadsUsed),
      burnOnComplete: drop.downloadsUsed >= drop.maxDownloads
    };
  }

  async validateClaimToken(dropId, token) {
    const rec = this.claimTokens.get(token);
    if (!rec) return null;
    if (rec.dropId !== dropId || Date.now() > rec.expiresAt) {
      this.claimTokens.delete(token);
      return null;
    }
    return rec;
  }

  async completeClaim(dropId, token) {
    const rec = await this.validateClaimToken(dropId, token);
    if (!rec) return false;
    this.claimTokens.delete(token);
    if (rec.burnedAfterDownload) {
      await this.deleteDrop(dropId);
    }
    return true;
  }

  async deleteDrop(id) {
    const drop = this.drops.get(id);
    if (!drop) return false;
    this.drops.delete(id);
    if (drop.shortCode) {
      this.shortCodes.delete(drop.shortCode);
    }
    for (const [tok, rec] of this.claimTokens.entries()) {
      if (rec.dropId === id) this.claimTokens.delete(tok);
    }
    if (typeof this.onExpire === 'function') {
      this.onExpire(id);
    }
    return true;
  }

  sweepExpired() {
    const now = Date.now();
    for (const [id, drop] of this.drops.entries()) {
      if (now > drop.expiresAt) {
        this.deleteDrop(id);
      }
    }
    for (const [tok, rec] of this.claimTokens.entries()) {
      if (now > rec.expiresAt) {
        this.claimTokens.delete(tok);
      }
    }
  }

  close() {}
}
