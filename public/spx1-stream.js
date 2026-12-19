/**
 * SPX1 — Share Place Streaming Encryption Protocol (v1)
 * Reference implementation for Web Browsers (Web Crypto API) & Node.js 18+.
 *
 * Wire format:
 *   - 52-byte big-endian Header ("SPX1" magic, version, flags, chunkSize, totalSize, totalChunks, salt[16], baseNonce[12])
 *   - Frame: 1B frameType (0x01=meta, 0x02=data, 0x03=final) + 4B seqIndex + 4B cipherLen + AES-256-GCM(ciphertext||tag)
 *   - Per-frame IV = baseNonce XOR (frameType at byte 7, seqIndex BE at bytes 8..11)
 *   - Per-frame AAD = headerBytes(52B) || framePrefix(9B)
 */

export const SPX1_MAGIC = new Uint8Array([0x53, 0x50, 0x58, 0x31]); // "SPX1"
export const SPX1_VERSION = 0x01;
export const SPX1_HEADER_SIZE = 52;
export const SPX1_FRAME_PREFIX_SIZE = 9;

export const FRAME_META = 0x01;
export const FRAME_DATA = 0x02;
export const FRAME_FINAL = 0x03;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function toBase64Url(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(arr).toString('base64url');
  }
  let binary = '';
  for (let i = 0; i < arr.length; i++) binary += String.fromCharCode(arr[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(str) {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(str, 'base64url'));
  }
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export function generateMasterKeyMaterial() {
  const raw = new Uint8Array(32);
  globalThis.crypto.getRandomValues(raw);
  return toBase64Url(raw);
}

/**
 * Build a 52-byte SPX1 stream header.
 */
export function encodeSpx1Header({ chunkSize, totalSize, totalChunks, hasPin = false, salt, baseNonce }) {
  const buf = new ArrayBuffer(SPX1_HEADER_SIZE);
  const u8 = new Uint8Array(buf);
  const view = new DataView(buf);

  u8.set(SPX1_MAGIC, 0);
  view.setUint8(4, SPX1_VERSION);
  view.setUint8(5, hasPin ? 0x01 : 0x00);
  view.setUint16(6, 0, false);
  view.setUint32(8, chunkSize >>> 0, false);
  view.setBigUint64(12, BigInt(totalSize), false);
  view.setUint32(20, totalChunks >>> 0, false);

  const headerSalt = salt || globalThis.crypto.getRandomValues(new Uint8Array(16));
  const headerNonce = baseNonce || globalThis.crypto.getRandomValues(new Uint8Array(12));
  u8.set(headerSalt, 24);
  u8.set(headerNonce, 40);

  return u8;
}

/**
 * Parse and validate a 52-byte SPX1 stream header.
 */
export function decodeSpx1Header(headerBytes) {
  const u8 = headerBytes instanceof Uint8Array ? headerBytes : new Uint8Array(headerBytes);
  if (u8.length !== SPX1_HEADER_SIZE) {
    throw new Error(`Invalid SPX1 header length: ${u8.length}`);
  }
  for (let i = 0; i < 4; i++) {
    if (u8[i] !== SPX1_MAGIC[i]) throw new Error('Invalid SPX1 magic');
  }
  const view = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  const version = view.getUint8(4);
  if (version !== SPX1_VERSION) {
    throw new Error(`Unsupported SPX1 version: ${version}`);
  }
  const flags = view.getUint8(5);
  return {
    version,
    hasPin: (flags & 0x01) !== 0,
    chunkSize: view.getUint32(8, false),
    totalSize: Number(view.getBigUint64(12, false)),
    totalChunks: view.getUint32(20, false),
    salt: u8.slice(24, 40),
    baseNonce: u8.slice(40, 52),
    rawHeader: u8.slice(0, SPX1_HEADER_SIZE)
  };
}

/**
 * Derive the AES-256-GCM CryptoKey for an SPX1 stream via HKDF-SHA256.
 */
export async function deriveSpx1Session(masterKeyB64, headerBytes, pin = '') {
  const parsed = decodeSpx1Header(headerBytes);
  const rawKey = fromBase64Url(masterKeyB64);
  const baseKey = await globalThis.crypto.subtle.importKey(
    'raw',
    rawKey,
    { name: 'HKDF' },
    false,
    ['deriveKey']
  );

  const prefixBytes = textEncoder.encode('SPX1:');
  const pinBytes = textEncoder.encode(pin || '');
  const fullSalt = new Uint8Array(prefixBytes.length + parsed.salt.length + pinBytes.length);
  fullSalt.set(prefixBytes, 0);
  fullSalt.set(parsed.salt, prefixBytes.length);
  fullSalt.set(pinBytes, prefixBytes.length + parsed.salt.length);

  const aesKey = await globalThis.crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: fullSalt,
      info: textEncoder.encode('SPX1-AES256-GCM-KEY')
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  return { aesKey, header: parsed };
}

function buildFrameIv(baseNonce, frameType, seqIndex) {
  const iv = new Uint8Array(baseNonce);
  iv[7] ^= frameType & 0xff;
  iv[8] ^= (seqIndex >>> 24) & 0xff;
  iv[9] ^= (seqIndex >>> 16) & 0xff;
  iv[10] ^= (seqIndex >>> 8) & 0xff;
  iv[11] ^= seqIndex & 0xff;
  return iv;
}

function buildFramePrefix(frameType, seqIndex, cipherLen) {
  const buf = new ArrayBuffer(SPX1_FRAME_PREFIX_SIZE);
  const view = new DataView(buf);
  view.setUint8(0, frameType & 0xff);
  view.setUint32(1, seqIndex >>> 0, false);
  view.setUint32(5, cipherLen >>> 0, false);
  return new Uint8Array(buf);
}

function buildFrameAad(rawHeader, framePrefix) {
  const aad = new Uint8Array(SPX1_HEADER_SIZE + SPX1_FRAME_PREFIX_SIZE);
  aad.set(rawHeader, 0);
  aad.set(framePrefix, SPX1_HEADER_SIZE);
  return aad;
}

/**
 * Encrypt one SPX1 frame (prefix + AES-256-GCM ciphertext).
 */
export async function encryptSpx1Frame(session, frameType, seqIndex, plainBytes) {
  const plain = plainBytes instanceof Uint8Array ? plainBytes : new Uint8Array(plainBytes);
  const cipherLen = plain.length + 16; // AES-GCM 128-bit auth tag
  const prefix = buildFramePrefix(frameType, seqIndex, cipherLen);
  const iv = buildFrameIv(session.header.baseNonce, frameType, seqIndex);
  const aad = buildFrameAad(session.header.rawHeader, prefix);

  const cipher = new Uint8Array(
    await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      session.aesKey,
      plain
    )
  );

  const frame = new Uint8Array(SPX1_FRAME_PREFIX_SIZE + cipher.length);
  frame.set(prefix, 0);
  frame.set(cipher, SPX1_FRAME_PREFIX_SIZE);
  return frame;
}

/**
 * Decrypt and authenticate one SPX1 frame. Verifies expected frameType and seqIndex.
 */
export async function decryptSpx1Frame(session, frameBytes, expectedType, expectedSeqIndex) {
  const u8 = frameBytes instanceof Uint8Array ? frameBytes : new Uint8Array(frameBytes);
  if (u8.length < SPX1_FRAME_PREFIX_SIZE + 16) {
    throw new Error('Truncated SPX1 frame');
  }
  const view = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  const frameType = view.getUint8(0);
  const seqIndex = view.getUint32(1, false);
  const cipherLen = view.getUint32(5, false);

  if (expectedType !== undefined && frameType !== expectedType) {
    throw new Error(`Unexpected SPX1 frameType: got ${frameType}, expected ${expectedType}`);
  }
  if (expectedSeqIndex !== undefined && seqIndex !== expectedSeqIndex) {
    throw new Error(`Unexpected SPX1 seqIndex: got ${seqIndex}, expected ${expectedSeqIndex}`);
  }
  if (u8.length !== SPX1_FRAME_PREFIX_SIZE + cipherLen) {
    throw new Error(`SPX1 frame length mismatch: got ${u8.length - SPX1_FRAME_PREFIX_SIZE}, header says ${cipherLen}`);
  }

  const prefix = u8.subarray(0, SPX1_FRAME_PREFIX_SIZE);
  const cipher = u8.subarray(SPX1_FRAME_PREFIX_SIZE);
  const iv = buildFrameIv(session.header.baseNonce, frameType, seqIndex);
  const aad = buildFrameAad(session.header.rawHeader, prefix);

  const plain = await globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    session.aesKey,
    cipher
  );
  return { frameType, seqIndex, plaintext: new Uint8Array(plain) };
}

export async function encryptSpx1Metadata(session, metaObj) {
  const plain = textEncoder.encode(JSON.stringify(metaObj));
  const frame = await encryptSpx1Frame(session, FRAME_META, 0, plain);
  return toBase64Url(frame);
}

export async function decryptSpx1Metadata(session, metaFrameB64) {
  const frameBytes = fromBase64Url(metaFrameB64);
  const { plaintext } = await decryptSpx1Frame(session, frameBytes, FRAME_META, 0);
  return JSON.parse(textDecoder.decode(plaintext));
}

export async function hashPinVerifier(pin) {
  if (!pin) return null;
  const digest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    textEncoder.encode(`share-place-pin-v1:${pin}`)
  );
  return toBase64Url(new Uint8Array(digest));
}

export async function solvePowChallenge(nonce, difficultyBits) {
  if (!difficultyBits || difficultyBits <= 0) return '0';
  const fullBytes = Math.floor(difficultyBits / 8);
  const remBits = difficultyBits % 8;
  const mask = remBits > 0 ? 0xff << (8 - remBits) : 0;

  for (let counter = 0; counter < 5_000_000; counter++) {
    const candidate = counter.toString(36);
    const digest = new Uint8Array(
      await globalThis.crypto.subtle.digest('SHA-256', textEncoder.encode(`${nonce}:${candidate}`))
    );
    let ok = true;
    for (let i = 0; i < fullBytes; i++) {
      if (digest[i] !== 0) {
        ok = false;
        break;
      }
    }
    if (ok && remBits > 0 && (digest[fullBytes] & mask) !== 0) {
      ok = false;
    }
    if (ok) return candidate;
  }
  throw new Error('Failed to solve PoW challenge');
}
