import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

function envInt(name, fallback) {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

export function loadConfig(overrides = {}) {
  return {
    rootDir,
    publicDir: path.join(rootDir, 'public'),
    port: envInt('PORT', 3000),
    host: process.env.HOST || '0.0.0.0',
    publicBaseUrl: (process.env.PUBLIC_BASE_URL || '').replace(/\/+$/, ''),
    maxFileSizeBytes: envInt('MAX_FILE_SIZE_BYTES', 2 * 1024 * 1024 * 1024), // 2 GiB
    chunkSizeBytes: envInt('CHUNK_SIZE_BYTES', 2 * 1024 * 1024), // 2 MiB
    defaultTtlSeconds: envInt('DEFAULT_TTL_SECONDS', 3600), // 1 hour
    maxTtlSeconds: envInt('MAX_TTL_SECONDS', 86400), // 24 hours
    defaultMaxDownloads: envInt('DEFAULT_MAX_DOWNLOADS', 3),
    maxDownloadsCap: envInt('MAX_DOWNLOADS_CAP', 25),
    rateLimitWindowMs: envInt('RATE_LIMIT_WINDOW_MS', 60_000),
    rateLimitMaxRequests: envInt('RATE_LIMIT_MAX_REQUESTS', 120),
    maxCodeAttempts: envInt('MAX_CODE_ATTEMPTS', 3),
    powDifficultyBits: envInt('POW_DIFFICULTY_BITS', 12),

    // Metadata Store: "memory" (default) | "redis"
    storeDriver: (process.env.STORE_DRIVER || 'memory').toLowerCase(),
    redisUrl: process.env.REDIS_URL || 'redis://127.0.0.1:6379',

    // Chunk Storage: "local" (default) | "s3" (Cloudflare R2, AWS S3, MinIO, Backblaze B2)
    storageDriver: (process.env.STORAGE_DRIVER || 'local').toLowerCase(),
    storageDir: path.resolve(rootDir, process.env.STORAGE_DIR || './data/chunks'),
    s3Endpoint: (process.env.S3_ENDPOINT || '').replace(/\/+$/, ''),
    s3Region: process.env.S3_REGION || 'auto',
    s3Bucket: process.env.S3_BUCKET || '',
    s3AccessKeyId: process.env.S3_ACCESS_KEY_ID || '',
    s3SecretAccessKey: process.env.S3_SECRET_ACCESS_KEY || '',
    s3KeyPrefix: (process.env.S3_KEY_PREFIX || 'drops').replace(/^\/+|\/+$/g, ''),
    s3PresignTtlSeconds: envInt('S3_PRESIGN_TTL_SECONDS', 900),

    // Optional Mobile App Clip / Instant App Universal Links
    appleTeamId: process.env.APPLE_TEAM_ID || '',
    appleBundleId: process.env.APPLE_BUNDLE_ID || 'com.example.shareplace.Clip',
    androidPackageName: process.env.ANDROID_PACKAGE_NAME || 'com.example.shareplace',
    androidSha256Cert: process.env.ANDROID_SHA256_CERT || '',
    ...overrides
  };
}
