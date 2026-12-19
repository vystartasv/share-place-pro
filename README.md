# Share Place Pro — Seamless Cross-Platform Ephemeral Drops (SPX1)

A zero-dependency Node.js 18+ + cross-platform native bridge project implementing a **seamless, abuse-resistant, end-to-end encrypted file drop** across **iOS (App Clip → Camera Roll)**, **Android (Instant App / PWA Share Sheet)**, and **Desktop/Web**.

## Architecture Highlights

1. **Custom Binary Streaming Protocol (`protocol/SPX1.md`, `public/spx1-stream.js`)**
   - 52-byte self-describing binary header + 9-byte per-frame prefix + AES-256-GCM ciphertext.
   - Constant `O(1)` memory (~4 MB) even for multi-gigabyte 4K videos via Service Worker streaming (`public/sw.js`).
   - Every frame binds the full stream header, frame type (`META` / `DATA` / `FINAL`), and sequence index into AES-GCM AAD—immediately catching truncation, reordering, or tampering.

2. **Seamless Native Mobile Experience (`mobile/`)**
   - **iOS App Clip (`mobile/ios-app-clip/SPX1Crypto.swift`, `SharePlaceClipView.swift`):** Triggered automatically by scanning a QR code or tapping an NFC tag on `/c/:id` Universal Links (`/.well-known/apple-app-site-association`), streams SPX1 chunks directly to disk, and saves photos/videos straight into the iOS Camera Roll (`PHPhotoLibrary`) with zero App Store install.
   - **Android Instant App & PWA (`mobile/android-instant/SPX1Receiver.kt`, `public/manifest.json`):** Speaks the exact same `SPX1` wire format and registers `share_target` for native Android Share Sheet sending.

3. **Layered Anti-Abuse & Governance (`server/abuse.js`, `server/security.js`)**
   - **Authenticated Sender Gate (`REQUIRE_SENDER_AUTH=true`):** Receivers stay 100% zero-login, while senders authenticate via signed HMAC session tokens (backed by invite passcode, Passkey, or OIDC) with strict hourly drop and byte quotas.
   - **Bot-Safe Explicit Claim Gate:** `GET /c/:id` and `GET /api/drops/:id` never burn downloads (safe for iMessage/WhatsApp/Slack link previews); `POST /api/drops/:id/claim` requires a client-solved SHA-256 Proof-of-Work challenge and enforces 3-strike PIN burn.
   - **Instant Abuse Quarantine (`POST /api/drops/:id/report`):** Any recipient can immediately quarantine/delete an abusive drop and increment the sender's strike counter (auto-suspending repeat offenders).

4. **Production Scaling Included (`server/storage-s3.js`, `server/store-redis.js`, `deploy/`)**
   - **Cloudflare R2 / AWS S3 SigV4 Adapter:** Pure-Node `AWS4-HMAC-SHA256` presigned `PUT`/`GET` URLs so encrypted chunks flow directly between clients and object storage with zero egress shock on R2.
   - **Zero-Dependency Redis Store:** Native RESP2 TCP/TLS client (`server/redis-client.js`) using Redis `EX` TTLs for multi-node horizontal scaling.
   - **TLS Reverse Proxy:** Ready-to-deploy `deploy/Caddyfile` (automatic Let's Encrypt HTTPS), `deploy/nginx.conf` (TLS 1.3 + SSE streaming), and `docker-compose.prod.yml`.

## Quick Start (Local Dev)

Requires **Node.js 18+** (zero `npm install` needed):

```bash
npm start
# Open http://localhost:3000
```

Run the full automated test suite:

```bash
npm test
```

## Production Deployment (Docker + Redis + R2/S3 + Auto-HTTPS)

```bash
cp .env.example .env
# Fill in DOMAIN, S3_ENDPOINT, S3_BUCKET, S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY, SENDER_AUTH_SECRET
docker compose -f docker-compose.prod.yml up --build -d
```
