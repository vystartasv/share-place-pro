import crypto from 'node:crypto';

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function hmac(key, data) {
  return crypto.createHmac('sha256', key).update(data).digest();
}

function encodeRfc3986(str) {
  return encodeURIComponent(str).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function formatAmzDate(date = new Date()) {
  const iso = date.toISOString().replace(/[:-]|\.\d{3}/g, '');
  return { amzDate: iso, dateStamp: iso.slice(0, 8) };
}

function deriveSigningKey(secretAccessKey, dateStamp, region, service = 's3') {
  const kDate = hmac(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, service);
  return hmac(kService, 'aws4_request');
}

/**
 * Zero-dependency S3 / Cloudflare R2 / MinIO / Backblaze B2 storage adapter
 * using AWS Signature Version 4 (AWS4-HMAC-SHA256) presigned URLs.
 *
 * Clients upload and download encrypted chunks directly against object storage,
 * keeping API server bandwidth and memory flat.
 */
export class S3ChunkStorage {
  constructor(config) {
    this.endpoint = config.s3Endpoint;
    this.region = config.s3Region || 'auto';
    this.bucket = config.s3Bucket;
    this.accessKeyId = config.s3AccessKeyId;
    this.secretAccessKey = config.s3SecretAccessKey;
    this.prefix = config.s3KeyPrefix || 'drops';
    this.presignTtlSeconds = config.s3PresignTtlSeconds || 900;
    this.isPresigned = true;

    if (!this.endpoint || !this.bucket || !this.accessKeyId || !this.secretAccessKey) {
      throw new Error(
        'S3ChunkStorage requires S3_ENDPOINT, S3_BUCKET, S3_ACCESS_KEY_ID, and S3_SECRET_ACCESS_KEY'
      );
    }
  }

  _objectKey(dropId, chunkIndex) {
    if (!/^[A-Za-z0-9_-]{8,64}$/.test(dropId)) {
      throw new Error('Invalid dropId');
    }
    if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex > 100_000) {
      throw new Error('Invalid chunkIndex');
    }
    return `${this.prefix}/${dropId}/${chunkIndex}.bin`;
  }

  /**
   * Generate a path-style SigV4 presigned URL (compatible with Cloudflare R2, AWS S3, MinIO).
   */
  presignUrl(method, objectKey, expiresInSec = this.presignTtlSeconds, now = new Date()) {
    const base = new URL(this.endpoint);
    const { amzDate, dateStamp } = formatAmzDate(now);
    const credentialScope = `${dateStamp}/${this.region}/s3/aws4_request`;
    const canonicalUri = `/${encodeRfc3986(this.bucket)}/${objectKey
      .split('/')
      .map(encodeRfc3986)
      .join('/')}`;

    const queryParams = new Map([
      ['X-Amz-Algorithm', 'AWS4-HMAC-SHA256'],
      ['X-Amz-Credential', `${this.accessKeyId}/${credentialScope}`],
      ['X-Amz-Date', amzDate],
      ['X-Amz-Expires', String(expiresInSec)],
      ['X-Amz-SignedHeaders', 'host']
    ]);

    const sortedQuery = [...queryParams.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([k, v]) => `${encodeRfc3986(k)}=${encodeRfc3986(v)}`)
      .join('&');

    const canonicalHeaders = `host:${base.host}\n`;
    const canonicalRequest = [
      method.toUpperCase(),
      canonicalUri,
      sortedQuery,
      canonicalHeaders,
      'host',
      'UNSIGNED-PAYLOAD'
    ].join('\n');

    const stringToSign = [
      'AWS4-HMAC-SHA256',
      amzDate,
      credentialScope,
      sha256Hex(canonicalRequest)
    ].join('\n');

    const signingKey = deriveSigningKey(this.secretAccessKey, dateStamp, this.region, 's3');
    const signature = hmac(signingKey, stringToSign).toString('hex');

    return `${base.origin}${canonicalUri}?${sortedQuery}&X-Amz-Signature=${signature}`;
  }

  getPresignedUploadUrl(dropId, chunkIndex, expiresInSec = this.presignTtlSeconds) {
    return this.presignUrl('PUT', this._objectKey(dropId, chunkIndex), expiresInSec);
  }

  getPresignedDownloadUrl(dropId, chunkIndex, expiresInSec = this.presignTtlSeconds) {
    return this.presignUrl('GET', this._objectKey(dropId, chunkIndex), expiresInSec);
  }

  /**
   * Perform a signed server-side request (used for deleting expired/burned drop chunks).
   */
  async _signedFetch(method, pathname, queryString = '', body = '') {
    const base = new URL(this.endpoint);
    const { amzDate, dateStamp } = formatAmzDate();
    const payloadHash = sha256Hex(body);
    const credentialScope = `${dateStamp}/${this.region}/s3/aws4_request`;
    const canonicalHeaders =
      `host:${base.host}\n` +
      `x-amz-content-sha256:${payloadHash}\n` +
      `x-amz-date:${amzDate}\n`;
    const signedHeaders = 'host;x-amz-content-sha256;x-amz-date';

    const canonicalRequest = [
      method.toUpperCase(),
      pathname,
      queryString,
      canonicalHeaders,
      signedHeaders,
      payloadHash
    ].join('\n');

    const stringToSign = [
      'AWS4-HMAC-SHA256',
      amzDate,
      credentialScope,
      sha256Hex(canonicalRequest)
    ].join('\n');

    const signingKey = deriveSigningKey(this.secretAccessKey, dateStamp, this.region, 's3');
    const signature = hmac(signingKey, stringToSign).toString('hex');
    const authHeader = `AWS4-HMAC-SHA256 Credential=${this.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

    const fullUrl = `${base.origin}${pathname}${queryString ? `?${queryString}` : ''}`;
    return fetch(fullUrl, {
      method,
      headers: {
        'x-amz-content-sha256': payloadHash,
        'x-amz-date': amzDate,
        Authorization: authHeader
      },
      body: method === 'GET' || method === 'HEAD' || method === 'DELETE' ? undefined : body
    });
  }

  async deleteDrop(dropId) {
    try {
      const prefix = `${this.prefix}/${dropId}/`;
      const pathname = `/${encodeRfc3986(this.bucket)}`;
      const query = `list-type=2&prefix=${encodeRfc3986(prefix)}`;
      const listRes = await this._signedFetch('GET', pathname, query);
      if (!listRes.ok) return;
      const xml = await listRes.text();
      const keys = [...xml.matchAll(/<Key>([^<]+)<\/Key>/g)].map((m) => m[1]);
      await Promise.all(
        keys.map((key) => {
          const objPath = `/${encodeRfc3986(this.bucket)}/${key.split('/').map(encodeRfc3986).join('/')}`;
          return this._signedFetch('DELETE', objPath).catch(() => {});
        })
      );
    } catch {
      // Rely on bucket lifecycle TTL rule as backup if network blip occurs
    }
  }
}
