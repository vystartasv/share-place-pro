# SPX1 — Share Place Streaming Encryption Protocol (v1)

`SPX1` is a self-describing, cross-platform binary streaming protocol designed for zero-knowledge file transfers across Web (Web Crypto + Service Workers), iOS (`CryptoKit` + `URLSession` App Clips), Android (`javax.crypto` Instant Apps), and WebRTC DataChannels.

## Design Goals
1. **Constant `O(1)` memory:** Encrypt and decrypt multi-gigabyte videos in fixed-size frames (default 2 MiB) without buffering the full file in RAM.
2. **Live relay streaming:** Receivers can begin decrypting and writing Frame 0 to disk/Camera Roll while the sender is still uploading Frame 1.
3. **Strict integrity:** Every frame binds its index, type, length, and stream header via AES-256-GCM Additional Authenticated Data (AAD), immediately catching bit flips, reordering, truncation, or cross-drop splicing.
4. **Identical wire format across platforms:** Exact big-endian binary layout implemented in JS (`public/spx1-stream.js`), Swift (`mobile/ios-app-clip/SPX1Crypto.swift`), and Kotlin (`mobile/android-instant/SPX1Receiver.kt`).

## 1. Key Schedule (HKDF-SHA256)
- **Master Secret (`IKM`):** 32 random bytes, encoded as `base64url` in the URL `#fragment` (never transmitted to the server).
- **HKDF Salt:** `UTF8("SPX1:") || HeaderSalt(16B) || UTF8(optionalPIN)`
- **Encryption Key (`K_enc`):** `HKDF-Expand(PRK, info="SPX1-AES256-GCM-KEY", len=32)`

## 2. Stream Header (52 bytes, big-endian)
| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | 4 | `magic` | ASCII `"SPX1"` (`0x53 0x50 0x58 0x31`) |
| `4` | 1 | `version` | `0x01` |
| `5` | 1 | `flags` | Bit 0: `HAS_PIN` (`0x01`); Bits 1–7 reserved (`0x00`) |
| `6` | 2 | `reserved` | `0x0000` |
| `8` | 4 | `chunkSize` | Plaintext max bytes per data frame (`uint32` BE, e.g. `2097152`) |
| `12` | 8 | `totalSize` | Plaintext file size in bytes (`uint64` BE) |
| `20` | 4 | `totalChunks` | Number of data frames (`uint32` BE) |
| `24` | 16 | `salt` | Random 128-bit per-stream HKDF salt |
| `40` | 12 | `baseNonce` | Random 96-bit base nonce for per-frame IV derivation |

## 3. Frame Layout (Metadata + Data Frames)
Each frame consists of a 9-byte prefix followed by AES-256-GCM ciphertext (`plaintextLen + 16` bytes):

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `frameType` | `0x01` = Encrypted JSON Metadata, `0x02` = Data Chunk, `0x03` = Final Data Chunk |
| `1` | 4 | `seqIndex` | `0` for metadata; `0 .. totalChunks-1` for data chunks (`uint32` BE) |
| `5` | 4 | `cipherLen` | Length of `ciphertext || tag` in bytes (`uint32` BE) |
| `9` | `cipherLen` | `payload` | AES-256-GCM ciphertext with 16-byte authentication tag |

### Per-Frame IV Derivation (96-bit)
Copy `baseNonce` (12 bytes), then XOR:
- `iv[7] ^= frameType`
- `iv[8..11] ^= seqIndex` (big-endian `uint32`)

### Per-Frame AAD
`AAD = HeaderBytes[0..51] || FramePrefix[0..8]` (61 bytes total).

Because `HeaderBytes` and `FramePrefix` (including `frameType = 0x03` on the final frame) are authenticated on every chunk, an attacker or malicious server cannot drop the last chunk, reorder chunks, or alter the declared file size without immediate authentication failure.
