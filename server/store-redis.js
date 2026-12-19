import crypto from 'node:crypto';
import { createPowChallenge, safeEqual } from './security.js';
import { RedisClient } from './redis-client.js';
import { generateShortCode } from './store.js';

export class RedisDropStore {
  constructor(config, onExpire) {
    this.config = config;
    this.onExpire = onExpire;
    this.redis = new RedisClient(config.redisUrl);
    this.prefix = 'sp:';
  }

  _dropKey(id) { return `${this.prefix}drop:${id}`; }
  _chunksKey(id) { return `${this.prefix}chunks:${id}`; }
  _codeKey(code) { return `${this.prefix}code:${code}`; }
  _claimKey(token) { return `${this.prefix}claim:${token}`; }

  async activeDropCount() {
    return -1;
  }

  async createDrop({
    encryptedMeta,
    spx1Header = null,
    senderId = null,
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
        const setRes = await this.redis.command('SET', this._codeKey(candidate), id, 'EX', clampedTtl, 'NX');
        if (setRes === 'OK') {
          shortCode = candidate;
          break;
        }
      }
    }

    const now = Date.now();
    const drop = {
      id,
      uploadToken,
      encryptedMeta,
      spx1Header,
      senderId,
      totalChunks,
      totalSize,
      chunkSize,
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

    await this.redis.command('SET', this._dropKey(id), JSON.stringify(drop), 'EX', clampedTtl);
    return drop;
  }

  async getDrop(id) {
    const raw = await this.redis.command('GET', this._dropKey(id));
    if (!raw) return null;
    const drop = JSON.parse(raw);
    if (Date.now() > drop.expiresAt) {
      await this.deleteDrop(id);
      return null;
    }
    return drop;
  }

  verifyUploadToken(drop, token) {
    return safeEqual(drop.uploadToken, token);
  }

  async _saveDrop(drop) {
    const ttlRem = Math.max(1, Math.ceil((drop.expiresAt - Date.now()) / 1000));
    await this.redis.command('SET', this._dropKey(drop.id), JSON.stringify(drop), 'EX', ttlRem);
  }

  async markChunkUploaded(id, chunkIndex) {
    const drop = await this.getDrop(id);
    if (!drop) return null;
    const ttlRem = Math.max(1, Math.ceil((drop.expiresAt - Date.now()) / 1000));
    await this.redis.command('SADD', this._chunksKey(id), String(chunkIndex));
    await this.redis.command('EXPIRE', this._chunksKey(id), String(ttlRem));
    const count = await this.redis.command('SCARD', this._chunksKey(id));
    drop.uploadedChunkCount = Number(count) || 0;
    if (drop.uploadedChunkCount >= drop.totalChunks) {
      drop.finalized = true;
    }
    await this._saveDrop(drop);
    return drop;
  }

  async resolveShortCode(rawCode) {
    const normalized = String(rawCode || '').trim().toLowerCase();
    const dropId = await this.redis.command('GET', this._codeKey(normalized));
    if (!dropId) return null;
    const drop = await this.getDrop(dropId);
    if (!drop) {
      await this.redis.command('DEL', this._codeKey(normalized));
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
        await this._saveDrop(drop);
        return {
          error: 'invalid_pin',
          attemptsRemaining: this.config.maxCodeAttempts - drop.pinAttempts
        };
      }
    }

    drop.downloadsUsed += 1;
    drop.powChallenge = createPowChallenge(this.config.powDifficultyBits);
    await this._saveDrop(drop);

    const token = crypto.randomBytes(24).toString('base64url');
    const claimRec = {
      dropId: id,
      expiresAt: Date.now() + 15 * 60 * 1000,
      burnedAfterDownload: drop.downloadsUsed >= drop.maxDownloads
    };
    await this.redis.command('SET', this._claimKey(token), JSON.stringify(claimRec), 'EX', 900);

    return {
      claimToken: token,
      downloadsRemaining: Math.max(0, drop.maxDownloads - drop.downloadsUsed),
      burnOnComplete: claimRec.burnedAfterDownload
    };
  }

  async validateClaimToken(dropId, token) {
    if (!token) return null;
    const raw = await this.redis.command('GET', this._claimKey(token));
    if (!raw) return null;
    const rec = JSON.parse(raw);
    if (rec.dropId !== dropId || Date.now() > rec.expiresAt) {
      await this.redis.command('DEL', this._claimKey(token));
      return null;
    }
    return rec;
  }

  async completeClaim(dropId, token) {
    const rec = await this.validateClaimToken(dropId, token);
    if (!rec) return false;
    await this.redis.command('DEL', this._claimKey(token));
    if (rec.burnedAfterDownload) {
      await this.deleteDrop(dropId);
    }
    return true;
  }

  async deleteDrop(id) {
    const raw = await this.redis.command('GET', this._dropKey(id));
    if (raw) {
      const drop = JSON.parse(raw);
      if (drop.shortCode) {
        await this.redis.command('DEL', this._codeKey(drop.shortCode));
      }
    }
    await this.redis.command('DEL', this._dropKey(id), this._chunksKey(id));
    if (typeof this.onExpire === 'function') {
      this.onExpire(id);
    }
    return true;
  }

  sweepExpired() {}

  close() {
    this.redis.close();
  }
}
