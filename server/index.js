import http from 'node:http';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from './config.js';
import { DropStore } from './store.js';
import { RedisDropStore } from './store-redis.js';
import { LocalChunkStorage } from './storage.js';
import { S3ChunkStorage } from './storage-s3.js';
import { SignalingHub } from './signaling.js';
import { AbuseGuard } from './abuse.js';
import { RateLimiter, applySecurityHeaders, verifyPowSolution } from './security.js';

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.webmanifest': 'application/manifest+json'
};

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

async function readJsonBody(req, maxBytes = 64 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      const err = new Error('Request body too large');
      err.statusCode = 413;
      throw err;
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    const err = new Error('Invalid JSON payload');
    err.statusCode = 400;
    throw err;
  }
}

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) {
    return fwd.split(',')[0].trim();
  }
  return req.socket.remoteAddress || 'unknown';
}

export function createSharePlaceServer(overrides = {}) {
  const config = loadConfig({
    requireSenderAuth: process.env.REQUIRE_SENDER_AUTH === 'true',
    senderAuthSecret: process.env.SENDER_AUTH_SECRET || '',
    senderInvitePasscode: process.env.SENDER_INVITE_PASSCODE || '',
    ...overrides
  });

  const storage =
    config.storageDriver === 's3'
      ? new S3ChunkStorage(config)
      : new LocalChunkStorage(config.storageDir);

  const signaling = new SignalingHub();
  const rateLimiter = new RateLimiter(config.rateLimitWindowMs, config.rateLimitMaxRequests);
  const abuseGuard = new AbuseGuard(config);

  const onExpire = (expiredDropId) => {
    storage.deleteDrop(expiredDropId);
    signaling.closeRoom(expiredDropId);
  };

  const store =
    config.storeDriver === 'redis'
      ? new RedisDropStore(config, onExpire)
      : new DropStore(config, onExpire);

  const sweepTimer = setInterval(() => {
    store.sweepExpired();
    rateLimiter.sweep();
  }, 30_000);
  sweepTimer.unref();

  const server = http.createServer(async (req, res) => {
    applySecurityHeaders(res);

    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;
    const method = req.method || 'GET';
    const clientIp = getClientIp(req);

    if (pathname.startsWith('/api/')) {
      const rl = rateLimiter.check(clientIp);
      res.setHeader('X-RateLimit-Remaining', String(rl.remaining));
      if (!rl.allowed) {
        res.setHeader('Retry-After', String(rl.retryAfterSec));
        return sendJson(res, 429, { error: 'rate_limited', retryAfterSec: rl.retryAfterSec });
      }
    }

    try {
      // Health check
      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          status: 'ok',
          protocol: 'SPX1',
          storeDriver: config.storeDriver,
          storageDriver: config.storageDriver,
          activeDrops: await store.activeDropCount()
        });
      }

      // Public runtime limits for frontend & mobile clips
      if (method === 'GET' && pathname === '/api/config') {
        return sendJson(res, 200, {
          protocol: 'SPX1',
          chunkSizeBytes: config.chunkSizeBytes,
          maxFileSizeBytes: config.maxFileSizeBytes,
          defaultTtlSeconds: config.defaultTtlSeconds,
          maxTtlSeconds: config.maxTtlSeconds,
          defaultMaxDownloads: config.defaultMaxDownloads,
          maxDownloadsCap: config.maxDownloadsCap,
          powDifficultyBits: config.powDifficultyBits,
          presignedStorage: Boolean(storage.isPresigned),
          requireSenderAuth: abuseGuard.requireSenderAuth
        });
      }

      // Sender token issuance (invite passcode / Passkey bridge)
      if (method === 'POST' && pathname === '/api/auth/sender-token') {
        const body = await readJsonBody(req);
        if (!abuseGuard.verifyInvitePasscode(body.passcode)) {
          return sendJson(res, 401, { error: 'invalid_passcode' });
        }
        const senderId = String(body.deviceId || `dev:${clientIp}`).slice(0, 64);
        const token = abuseGuard.issueSenderToken(senderId);
        return sendJson(res, 200, { token, senderId, expiresInSec: 86_400 });
      }

      // iOS App Clip Universal Links association
      if (method === 'GET' && pathname === '/.well-known/apple-app-site-association') {
        const appId = config.appleTeamId
          ? `${config.appleTeamId}.${config.appleBundleId}`
          : `TEAMID.${config.appleBundleId}`;
        return sendJson(res, 200, {
          appclips: { apps: [appId] },
          applinks: {
            details: [{ appIDs: [appId], components: [{ '/': '/c/*' }] }]
          }
        });
      }

      // Android Instant App Digital Asset Links
      if (method === 'GET' && pathname === '/.well-known/assetlinks.json') {
        return sendJson(res, 200, [
          {
            relation: ['delegate_permission/common.handle_all_urls'],
            target: {
              namespace: 'android_app',
              package_name: config.androidPackageName,
              sha256_cert_fingerprints: config.androidSha256Cert ? [config.androidSha256Cert] : []
            }
          }
        ]);
      }

      // Create a new SPX1 encrypted drop
      if (method === 'POST' && pathname === '/api/drops') {
        const auth = abuseGuard.authenticateSender(req, clientIp);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });

        const body = await readJsonBody(req);
        const totalSize = Number(body.totalSize);
        const totalChunks = Number(body.totalChunks);
        const chunkSize = Number(body.chunkSize) || config.chunkSizeBytes;

        if (!body.encryptedMeta || typeof body.encryptedMeta !== 'string') {
          return sendJson(res, 400, { error: 'encryptedMeta_required' });
        }
        if (!Number.isInteger(totalChunks) || totalChunks < 1 || totalChunks > 10_000) {
          return sendJson(res, 400, { error: 'invalid_totalChunks' });
        }
        if (!Number.isFinite(totalSize) || totalSize < 0 || totalSize > config.maxFileSizeBytes) {
          return sendJson(res, 413, { error: 'file_too_large' });
        }
        if (chunkSize > config.chunkSizeBytes + 1024) {
          return sendJson(res, 400, { error: 'chunk_size_exceeds_limit' });
        }

        const quota = abuseGuard.checkAndConsumeQuota(auth.senderId, totalSize);
        if (!quota.allowed) {
          return sendJson(res, quota.status, { error: quota.error });
        }

        const drop = await store.createDrop({
          encryptedMeta: body.encryptedMeta,
          spx1Header: typeof body.spx1Header === 'string' ? body.spx1Header : null,
          senderId: auth.senderId,
          totalChunks,
          totalSize,
          chunkSize,
          ttlSeconds: body.ttlSeconds,
          maxDownloads: body.maxDownloads,
          pinVerifier: typeof body.pinVerifier === 'string' ? body.pinVerifier : null,
          enableShortCode: body.enableShortCode !== false
        });
        drop.spx1Header = typeof body.spx1Header === 'string' ? body.spx1Header : null;
        drop.senderId = auth.senderId;

        return sendJson(res, 201, {
          id: drop.id,
          uploadToken: drop.uploadToken,
          shortCode: drop.shortCode,
          expiresAt: drop.expiresAt,
          maxDownloads: drop.maxDownloads,
          chunkSize: drop.chunkSize,
          presignedStorage: Boolean(storage.isPresigned)
        });
      }

      // Resolve human-friendly short code
      if (method === 'POST' && pathname === '/api/codes/resolve') {
        const body = await readJsonBody(req);
        const drop = await store.resolveShortCode(body.code);
        if (!drop) {
          return sendJson(res, 404, { error: 'code_not_found' });
        }
        return sendJson(res, 200, {
          id: drop.id,
          requiresPin: Boolean(drop.pinVerifier)
        });
      }

      // Drop-scoped routes: /api/drops/:id/...
      const dropMatch = pathname.match(/^\/api\/drops\/([A-Za-z0-9_-]{8,64})(?:\/(.*))?$/);
      if (dropMatch) {
        const dropId = dropMatch[1];
        const sub = dropMatch[2] || '';

        // GET /api/drops/:id -> Safe inspection (NEVER burns download count!)
        if (method === 'GET' && sub === '') {
          const drop = await store.getDrop(dropId);
          if (!drop) return sendJson(res, 404, { error: 'not_found' });
          return sendJson(res, 200, {
            id: drop.id,
            protocol: 'SPX1',
            spx1Header: drop.spx1Header || null,
            encryptedMeta: drop.encryptedMeta,
            totalChunks: drop.totalChunks,
            uploadedChunks: drop.uploadedChunkCount ?? drop.uploadedChunks?.size ?? 0,
            finalized: drop.finalized,
            totalSize: drop.totalSize,
            chunkSize: drop.chunkSize,
            expiresAt: drop.expiresAt,
            downloadsRemaining: Math.max(0, drop.maxDownloads - drop.downloadsUsed),
            requiresPin: Boolean(drop.pinVerifier),
            powChallenge: drop.powChallenge
          });
        }

        // DELETE /api/drops/:id -> Sender manually revokes drop
        if (method === 'DELETE' && sub === '') {
          const drop = await store.getDrop(dropId);
          if (!drop) return sendJson(res, 404, { error: 'not_found' });
          const token = req.headers['x-upload-token'];
          if (!store.verifyUploadToken(drop, String(token || ''))) {
            return sendJson(res, 403, { error: 'forbidden' });
          }
          await store.deleteDrop(dropId);
          return sendJson(res, 200, { deleted: true });
        }

        // POST /api/drops/:id/report -> Instant abuse quarantine & sender strike
        if (method === 'POST' && sub === 'report') {
          const drop = await store.getDrop(dropId);
          if (!drop) return sendJson(res, 404, { error: 'not_found' });
          const body = await readJsonBody(req);
          const strikes = abuseGuard.recordAbuseReport({
            dropId,
            senderId: drop.senderId,
            reason: body.reason,
            reporterIp: clientIp
          });
          await store.deleteDrop(dropId);
          return sendJson(res, 200, { quarantined: true, senderStrikes: strikes });
        }

        // S3/R2 Direct Upload Presign: POST /api/drops/:id/chunks/:index/presign
        const presignMatch = sub.match(/^chunks\/(\d+)\/(presign|ack)$/);
        if (presignMatch && method === 'POST') {
          const chunkIndex = Number.parseInt(presignMatch[1], 10);
          const action = presignMatch[2];
          const drop = await store.getDrop(dropId);
          if (!drop) return sendJson(res, 404, { error: 'not_found' });
          const token = req.headers['x-upload-token'];
          if (!store.verifyUploadToken(drop, String(token || ''))) {
            return sendJson(res, 403, { error: 'forbidden' });
          }
          if (chunkIndex < 0 || chunkIndex >= drop.totalChunks) {
            return sendJson(res, 400, { error: 'invalid_chunk_index' });
          }

          if (action === 'presign') {
            if (!storage.isPresigned) {
              return sendJson(res, 400, { error: 'presign_not_enabled_for_local_storage' });
            }
            const uploadUrl = storage.getPresignedUploadUrl(dropId, chunkIndex);
            return sendJson(res, 200, { chunkIndex, uploadUrl, method: 'PUT' });
          }

          // action === 'ack' -> Client finished direct S3/R2 PUT
          const updated = await store.markChunkUploaded(dropId, chunkIndex);
          signaling.broadcast(dropId, 'chunk-ready', {
            chunkIndex,
            uploadedChunks: updated.uploadedChunkCount,
            totalChunks: updated.totalChunks,
            finalized: updated.finalized
          });
          return sendJson(res, 200, {
            chunkIndex,
            uploadedChunks: updated.uploadedChunkCount,
            finalized: updated.finalized
          });
        }

        // Direct chunk upload/download: /api/drops/:id/chunks/:index
        const chunkMatch = sub.match(/^chunks\/(\d+)$/);
        if (chunkMatch && method === 'PUT') {
          const chunkIndex = Number.parseInt(chunkMatch[1], 10);
          const drop = await store.getDrop(dropId);
          if (!drop) return sendJson(res, 404, { error: 'not_found' });
          const token = req.headers['x-upload-token'];
          if (!store.verifyUploadToken(drop, String(token || ''))) {
            return sendJson(res, 403, { error: 'forbidden' });
          }
          if (chunkIndex < 0 || chunkIndex >= drop.totalChunks) {
            return sendJson(res, 400, { error: 'invalid_chunk_index' });
          }
          if (storage.isPresigned) {
            return sendJson(res, 400, { error: 'use_presign_endpoint_for_s3' });
          }

          const maxChunkBytes = drop.chunkSize + 4096;
          const bytesWritten = await storage.writeChunk(dropId, chunkIndex, req, maxChunkBytes);
          const updated = await store.markChunkUploaded(dropId, chunkIndex);

          signaling.broadcast(dropId, 'chunk-ready', {
            chunkIndex,
            uploadedChunks: updated.uploadedChunkCount,
            totalChunks: updated.totalChunks,
            finalized: updated.finalized
          });

          return sendJson(res, 200, {
            chunkIndex,
            bytesWritten,
            uploadedChunks: updated.uploadedChunkCount,
            finalized: updated.finalized
          });
        }

        if (chunkMatch && method === 'GET') {
          const chunkIndex = Number.parseInt(chunkMatch[1], 10);
          const claimToken =
            req.headers['x-claim-token'] || url.searchParams.get('claim') || '';
          const claim = await store.validateClaimToken(dropId, String(claimToken));
          if (!claim) {
            return sendJson(res, 403, { error: 'invalid_or_expired_claim_token' });
          }

          if (storage.isPresigned) {
            const downloadUrl = storage.getPresignedDownloadUrl(dropId, chunkIndex);
            if (url.searchParams.get('mode') === 'url') {
              return sendJson(res, 200, { chunkIndex, downloadUrl });
            }
            res.writeHead(302, { Location: downloadUrl, 'Cache-Control': 'no-store' });
            return res.end();
          }

          if (!(await storage.hasChunk(dropId, chunkIndex))) {
            return sendJson(res, 404, { error: 'chunk_not_ready' });
          }
          const size = await storage.getChunkSize(dropId, chunkIndex);
          res.writeHead(200, {
            'Content-Type': 'application/octet-stream',
            'Content-Length': String(size),
            'Cache-Control': 'no-store'
          });
          storage.createChunkReadStream(dropId, chunkIndex).pipe(res);
          return;
        }

        // POST /api/drops/:id/claim -> Explicit Claim Gate (PoW + optional PIN)
        if (method === 'POST' && sub === 'claim') {
          const drop = await store.getDrop(dropId);
          if (!drop) return sendJson(res, 404, { error: 'not_found' });

          const body = await readJsonBody(req);
          const powOk = verifyPowSolution(
            drop.powChallenge.nonce,
            body.powSolution,
            drop.powChallenge.difficultyBits
          );
          if (!powOk) {
            return sendJson(res, 400, {
              error: 'invalid_pow',
              powChallenge: drop.powChallenge
            });
          }

          const result = await store.issueClaimToken(dropId, body.pinVerifier || null);
          if (result.error === 'invalid_pin') {
            return sendJson(res, 401, {
              error: 'invalid_pin',
              attemptsRemaining: result.attemptsRemaining,
              powChallenge: drop.powChallenge
            });
          }
          if (result.error === 'locked_out') {
            return sendJson(res, 423, { error: 'locked_out_and_burned' });
          }
          if (result.error) {
            return sendJson(res, 410, { error: result.error });
          }

          return sendJson(res, 200, {
            claimToken: result.claimToken,
            downloadsRemaining: result.downloadsRemaining,
            burnOnComplete: result.burnOnComplete,
            totalChunks: drop.totalChunks,
            uploadedChunks: drop.uploadedChunkCount ?? 0,
            finalized: drop.finalized
          });
        }

        // POST /api/drops/:id/complete -> Receiver confirms download finished
        if (method === 'POST' && sub === 'complete') {
          const claimToken = req.headers['x-claim-token'] || '';
          const ok = await store.completeClaim(dropId, String(claimToken));
          if (!ok) return sendJson(res, 403, { error: 'invalid_claim_token' });
          return sendJson(res, 200, { completed: true });
        }

        // GET /api/drops/:id/events -> SSE live chunk & WebRTC signaling
        if (method === 'GET' && sub === 'events') {
          const drop = await store.getDrop(dropId);
          if (!drop) return sendJson(res, 404, { error: 'not_found' });
          const role = url.searchParams.get('role') === 'sender' ? 'sender' : 'receiver';
          signaling.subscribe(dropId, role, res);
          return;
        }

        // POST /api/drops/:id/signal -> WebRTC SDP/ICE relay
        if (method === 'POST' && sub === 'signal') {
          const drop = await store.getDrop(dropId);
          if (!drop) return sendJson(res, 404, { error: 'not_found' });
          const body = await readJsonBody(req);
          const fromRole = body.from === 'sender' ? 'sender' : 'receiver';
          const delivered = signaling.relaySignal(dropId, fromRole, body.signal);
          return sendJson(res, 200, { delivered });
        }
      }

      // SPA / Static files
      if (method === 'GET' || method === 'HEAD') {
        const relPath =
          pathname === '/' || pathname.startsWith('/c/')
            ? 'index.html'
            : pathname.replace(/^\/+/, '');
        const safePath = path.resolve(config.publicDir, relPath);
        if (!safePath.startsWith(config.publicDir)) {
          return sendJson(res, 403, { error: 'forbidden' });
        }
        try {
          const stat = await fsp.stat(safePath);
          if (!stat.isFile()) throw new Error('Not a file');
          const ext = path.extname(safePath);
          res.writeHead(200, {
            'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
            'Cache-Control': ext === '.html' || relPath === 'sw.js' ? 'no-cache' : 'public, max-age=3600'
          });
          if (method === 'HEAD') return res.end();
          fs.createReadStream(safePath).pipe(res);
          return;
        } catch {
          return sendJson(res, 404, { error: 'not_found' });
        }
      }

      return sendJson(res, 405, { error: 'method_not_allowed' });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(res, status, { error: err.message || 'internal_error' });
    }
  });

  server.on('close', () => {
    clearInterval(sweepTimer);
    store.close();
  });

  return { server, config, store, storage, abuseGuard };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const { server, config } = createSharePlaceServer();
  server.listen(config.port, config.host, () => {
    console.log(
      `Share Place (SPX1) running at http://${config.host}:${config.port} [store=${config.storeDriver}, storage=${config.storageDriver}]`
    );
  });
}
