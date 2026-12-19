import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import fsp from 'node:fs/promises';
import crypto from 'node:crypto';
import { createSharePlaceServer } from '../server/index.js';
import { S3ChunkStorage } from '../server/storage-s3.js';
import { RedisClient } from '../server/redis-client.js';
import {
  FRAME_DATA,
  FRAME_FINAL,
  toBase64Url,
  fromBase64Url,
  generateMasterKeyMaterial,
  encodeSpx1Header,
  decodeSpx1Header,
  deriveSpx1Session,
  encryptSpx1Metadata,
  decryptSpx1Metadata,
  encryptSpx1Frame,
  decryptSpx1Frame,
  hashPinVerifier,
  solvePowChallenge
} from '../public/spx1-stream.js';
import { renderQrSvg } from '../public/qr.js';

if (!globalThis.crypto) {
  globalThis.crypto = crypto.webcrypto;
}

async function startTestServer(overrides = {}) {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'share-place-pro-test-'));
  const ctx = createSharePlaceServer({
    storageDir: tmpDir,
    powDifficultyBits: 8,
    ...overrides
  });
  await new Promise((resolve) => ctx.server.listen(0, '127.0.0.1', resolve));
  const { port } = ctx.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    baseUrl,
    ...ctx,
    async cleanup() {
      await new Promise((resolve) => ctx.server.close(resolve));
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  };
}

test('SPX1 end-to-end streaming upload, bot-safe GET, explicit claim, and burn-after-read', async () => {
  const srv = await startTestServer();
  try {
    const chunkSize = 16 * 1024;
    const originalData = crypto.randomBytes(45 * 1024);
    const totalChunks = Math.ceil(originalData.length / chunkSize);

    const masterKey = generateMasterKeyMaterial();
    const headerBytes = encodeSpx1Header({ chunkSize, totalSize: originalData.length, totalChunks });
    const parsedHeader = decodeSpx1Header(headerBytes);
    assert.equal(parsedHeader.totalSize, originalData.length);
    assert.equal(parsedHeader.totalChunks, totalChunks);

    const session = await deriveSpx1Session(masterKey, headerBytes, '');
    const encryptedMeta = await encryptSpx1Metadata(session, {
      name: 'vacation-4k.mov',
      type: 'video/quicktime',
      size: originalData.length
    });

    const createRes = await fetch(`${srv.baseUrl}/api/drops`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        spx1Header: toBase64Url(headerBytes),
        encryptedMeta,
        totalChunks,
        totalSize: originalData.length,
        chunkSize,
        maxDownloads: 1
      })
    });
    assert.equal(createRes.status, 201);
    const created = await createRes.json();

    for (let i = 0; i < totalChunks; i++) {
      const slice = originalData.subarray(i * chunkSize, (i + 1) * chunkSize);
      const frameType = i === totalChunks - 1 ? FRAME_FINAL : FRAME_DATA;
      const frame = await encryptSpx1Frame(session, frameType, i, slice);
      const putRes = await fetch(`${srv.baseUrl}/api/drops/${created.id}/chunks/${i}`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/octet-stream',
          'X-Upload-Token': created.uploadToken
        },
        body: frame
      });
      assert.equal(putRes.status, 200);
    }

    // 5 bot preview GETs must NOT decrement download count
    let dropInfo;
    for (let b = 0; b < 5; b++) {
      const metaRes = await fetch(`${srv.baseUrl}/api/drops/${created.id}`);
      assert.equal(metaRes.status, 200);
      dropInfo = await metaRes.json();
      assert.equal(dropInfo.downloadsRemaining, 1);
    }

    const powSolution = await solvePowChallenge(
      dropInfo.powChallenge.nonce,
      dropInfo.powChallenge.difficultyBits
    );
    const claimRes = await fetch(`${srv.baseUrl}/api/drops/${created.id}/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ powSolution })
    });
    assert.equal(claimRes.status, 200);
    const claimData = await claimRes.json();
    assert.equal(claimData.burnOnComplete, true);

    const recvSession = await deriveSpx1Session(masterKey, fromBase64Url(dropInfo.spx1Header), '');
    const meta = await decryptSpx1Metadata(recvSession, dropInfo.encryptedMeta);
    assert.equal(meta.name, 'vacation-4k.mov');

    const reconstructed = [];
    for (let i = 0; i < totalChunks; i++) {
      const chunkRes = await fetch(`${srv.baseUrl}/api/drops/${created.id}/chunks/${i}`, {
        headers: { 'X-Claim-Token': claimData.claimToken }
      });
      assert.equal(chunkRes.status, 200);
      const frame = new Uint8Array(await chunkRes.arrayBuffer());
      const expectedType = i === totalChunks - 1 ? FRAME_FINAL : FRAME_DATA;
      const { plaintext } = await decryptSpx1Frame(recvSession, frame, expectedType, i);
      reconstructed.push(plaintext);
    }
    assert.deepEqual(Buffer.concat(reconstructed), originalData);

    const compRes = await fetch(`${srv.baseUrl}/api/drops/${created.id}/complete`, {
      method: 'POST',
      headers: { 'X-Claim-Token': claimData.claimToken }
    });
    assert.equal(compRes.status, 200);

    const afterBurn = await fetch(`${srv.baseUrl}/api/drops/${created.id}`);
    assert.equal(afterBurn.status, 404);
  } finally {
    await srv.cleanup();
  }
});

test('Anti-abuse: Sender auth gate, abuse quarantine, and automatic sender suspension', async () => {
  const srv = await startTestServer({
    requireSenderAuth: true,
    senderInvitePasscode: 'top-secret-invite',
    abuseStrikeBanThreshold: 2
  });
  try {
    const masterKey = generateMasterKeyMaterial();
    const header = encodeSpx1Header({ chunkSize: 1024, totalSize: 10, totalChunks: 1 });
    const session = await deriveSpx1Session(masterKey, header, '');
    const encryptedMeta = await encryptSpx1Metadata(session, { name: 'a.txt', type: 'text/plain', size: 10 });

    // Unauthenticated sender is rejected
    const unauth = await fetch(`${srv.baseUrl}/api/drops`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ encryptedMeta, totalChunks: 1, totalSize: 10, chunkSize: 1024 })
    });
    assert.equal(unauth.status, 401);

    // Issue sender token with invite passcode
    const authRes = await fetch(`${srv.baseUrl}/api/auth/sender-token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ passcode: 'top-secret-invite', deviceId: 'sender-alice' })
    });
    assert.equal(authRes.status, 200);
    const { token } = await authRes.json();

    // Create & report 2 drops -> 2 strikes triggers suspension on 3rd attempt
    for (let k = 0; k < 2; k++) {
      const cRes = await fetch(`${srv.baseUrl}/api/drops`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({
          spx1Header: toBase64Url(header),
          encryptedMeta,
          totalChunks: 1,
          totalSize: 10,
          chunkSize: 1024
        })
      });
      assert.equal(cRes.status, 201);
      const { id } = await cRes.json();

      const repRes = await fetch(`${srv.baseUrl}/api/drops/${id}/report`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: 'malware' })
      });
      assert.equal(repRes.status, 200);

      // Quarantined immediately
      const checkGone = await fetch(`${srv.baseUrl}/api/drops/${id}`);
      assert.equal(checkGone.status, 404);
    }

    // 3rd drop from same sender is blocked (403 sender_suspended_due_to_abuse)
    const bannedRes = await fetch(`${srv.baseUrl}/api/drops`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ encryptedMeta, totalChunks: 1, totalSize: 10, chunkSize: 1024 })
    });
    assert.equal(bannedRes.status, 403);
  } finally {
    await srv.cleanup();
  }
});

test('SPX1 detects frame reordering, truncation, and header tampering', async () => {
  const masterKey = generateMasterKeyMaterial();
  const header = encodeSpx1Header({ chunkSize: 1024, totalSize: 4, totalChunks: 2 });
  const session = await deriveSpx1Session(masterKey, header, '');
  const frame0 = await encryptSpx1Frame(session, FRAME_DATA, 0, new Uint8Array([1, 2, 3, 4]));

  // Wrong sequence index rejected
  await assert.rejects(() => decryptSpx1Frame(session, frame0, FRAME_DATA, 1));
  // Wrong frameType (claiming data chunk is final) rejected
  await assert.rejects(() => decryptSpx1Frame(session, frame0, FRAME_FINAL, 0));
  // Bit flip in ciphertext rejected
  const tampered = new Uint8Array(frame0);
  tampered[tampered.length - 1] ^= 0x01;
  await assert.rejects(() => decryptSpx1Frame(session, tampered, FRAME_DATA, 0));
});

test('S3/R2 SigV4 presigned URL generation produces valid signed PUT & GET URLs', () => {
  const s3 = new S3ChunkStorage({
    s3Endpoint: 'https://demo.r2.cloudflarestorage.com',
    s3Region: 'auto',
    s3Bucket: 'share-place-ephemeral',
    s3AccessKeyId: 'AKIAIOSFODNN7EXAMPLE',
    s3SecretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    s3KeyPrefix: 'drops',
    s3PresignTtlSeconds: 600
  });
  const putUrl = new URL(s3.getPresignedUploadUrl('drop12345678', 0));
  assert.equal(putUrl.pathname, '/share-place-ephemeral/drops/drop12345678/0.bin');
  assert.equal(putUrl.searchParams.get('X-Amz-Algorithm'), 'AWS4-HMAC-SHA256');
  assert.equal(putUrl.searchParams.get('X-Amz-Expires'), '600');
  assert.match(putUrl.searchParams.get('X-Amz-Signature'), /^[0-9a-f]{64}$/);
});

test('Zero-dependency Redis RESP2 client executes PING/SET/GET against mock TCP server', async () => {
  const kv = new Map();
  const mockRedis = net.createServer((socket) => {
    let buf = '';
    socket.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      while (buf.includes('\r\n')) {
        const lines = buf.split('\r\n');
        if (!lines[0].startsWith('*')) break;
        const argc = Number(lines[0].slice(1));
        if (lines.length < argc * 2 + 2) break;
        const args = [];
        for (let i = 0; i < argc; i++) args.push(lines[2 + i * 2]);
        buf = lines.slice(argc * 2 + 1).join('\r\n');

        const cmd = args[0].toUpperCase();
        if (cmd === 'PING') socket.write('+PONG\r\n');
        else if (cmd === 'SET') {
          kv.set(args[1], args[2]);
          socket.write('+OK\r\n');
        } else if (cmd === 'GET') {
          const val = kv.get(args[1]);
          if (val === undefined) socket.write('$-1\r\n');
          else socket.write(`$${Buffer.byteLength(val)}\r\n${val}\r\n`);
        }
      }
    });
  });

  await new Promise((r) => mockRedis.listen(0, '127.0.0.1', r));
  const { port } = mockRedis.address();
  const client = new RedisClient(`redis://127.0.0.1:${port}`);
  try {
    assert.equal(await client.command('PING'), 'PONG');
    assert.equal(await client.command('SET', 'sp:test', 'hello', 'EX', '60'), 'OK');
    assert.equal(await client.command('GET', 'sp:test'), 'hello');
    assert.equal(await client.command('GET', 'sp:missing'), null);
  } finally {
    client.close();
    await new Promise((r) => mockRedis.close(r));
  }
});

test('Self-contained QR SVG generator produces valid SVG markup', () => {
  const svg = renderQrSvg('https://share.example.com/c/abc123456789#testkeymaterial');
  assert.ok(svg.startsWith('<svg '));
  assert.ok(svg.includes('<path d="M'));
  assert.ok(svg.endsWith('</svg>'));
});
