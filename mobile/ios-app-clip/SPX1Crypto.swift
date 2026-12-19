import Foundation
import CryptoKit

/// Native Apple CryptoKit implementation of the SPX1 Streaming Encryption Protocol (v1).
/// Wire-compatible with `public/spx1-stream.js` (Web/Node) and `SPX1Receiver.kt` (Android).
public struct SPX1Header {
    public static let size = 52
    public static let magic = Data([0x53, 0x50, 0x58, 0x31]) // "SPX1"

    public let version: UInt8
    public let hasPin: Bool
    public let chunkSize: UInt32
    public let totalSize: UInt64
    public let totalChunks: UInt32
    public let salt: Data      // 16 bytes
    public let baseNonce: Data // 12 bytes
    public let rawHeader: Data // 52 bytes

    public init(rawData: Data) throws {
        guard rawData.count == Self.size else {
            throw SPX1Error.invalidHeader("Expected 52 bytes, got \(rawData.count)")
        }
        guard rawData.prefix(4) == Self.magic else {
            throw SPX1Error.invalidHeader("Bad SPX1 magic")
        }
        let version = rawData[4]
        guard version == 0x01 else {
            throw SPX1Error.invalidHeader("Unsupported version \(version)")
        }
        self.version = version
        self.hasPin = (rawData[5] & 0x01) != 0
        self.chunkSize = rawData.readUInt32BE(at: 8)
        self.totalSize = rawData.readUInt64BE(at: 12)
        self.totalChunks = rawData.readUInt32BE(at: 20)
        self.salt = rawData.subdata(in: 24..<40)
        self.baseNonce = rawData.subdata(in: 40..<52)
        self.rawHeader = rawData
    }
}

public enum SPX1FrameType: UInt8 {
    case metadata = 0x01
    case data = 0x02
    case finalData = 0x03
}

public enum SPX1Error: Error {
    case invalidHeader(String)
    case invalidKey
    case invalidFrame(String)
}

public final class SPX1Session {
    public let header: SPX1Header
    private let key: SymmetricKey

    public init(masterKeyBase64Url: String, headerData: Data, pin: String = "") throws {
        self.header = try SPX1Header(rawData: headerData)
        guard let rawKey = Data(base64UrlEncoded: masterKeyBase64Url) else {
            throw SPX1Error.invalidKey
        }
        var fullSalt = Data("SPX1:".utf8)
        fullSalt.append(header.salt)
        fullSalt.append(Data(pin.utf8))

        self.key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: rawKey),
            salt: fullSalt,
            info: Data("SPX1-AES256-GCM-KEY".utf8),
            outputByteCount: 32
        )
    }

    private func deriveNonce(frameType: SPX1FrameType, seqIndex: UInt32) throws -> AES.GCM.Nonce {
        var bytes = [UInt8](header.baseNonce)
        bytes[7] ^= frameType.rawValue
        bytes[8] ^= UInt8((seqIndex >> 24) & 0xff)
        bytes[9] ^= UInt8((seqIndex >> 16) & 0xff)
        bytes[10] ^= UInt8((seqIndex >> 8) & 0xff)
        bytes[11] ^= UInt8(seqIndex & 0xff)
        return try AES.GCM.Nonce(data: Data(bytes))
    }

    /// Decrypt and authenticate a single SPX1 frame (9-byte prefix + AES-256-GCM ciphertext + 16-byte tag).
    public func decryptFrame(_ frameData: Data, expectedType: SPX1FrameType, expectedSeq: UInt32) throws -> Data {
        guard frameData.count >= 9 + 16 else {
            throw SPX1Error.invalidFrame("Truncated frame")
        }
        let fType = frameData[0]
        let seq = frameData.readUInt32BE(at: 1)
        let cipherLen = Int(frameData.readUInt32BE(at: 5))

        guard fType == expectedType.rawValue, seq == expectedSeq else {
            throw SPX1Error.invalidFrame("Frame ordering or type mismatch")
        }
        guard frameData.count == 9 + cipherLen else {
            throw SPX1Error.invalidFrame("Frame length mismatch")
        }

        let prefix = frameData.subdata(in: 0..<9)
        let cipherAndTag = frameData.subdata(in: 9..<frameData.count)
        let ciphertext = cipherAndTag.prefix(cipherAndTag.count - 16)
        let tag = cipherAndTag.suffix(16)

        let nonce = try deriveNonce(frameType: expectedType, seqIndex: seq)
        var aad = header.rawHeader
        aad.append(prefix)

        let sealed = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
        return try AES.GCM.open(sealed, using: key, authenticating: aad)
    }
}

private extension Data {
    func readUInt32BE(at offset: Int) -> UInt32 {
        (UInt32(self[offset]) << 24) |
        (UInt32(self[offset + 1]) << 16) |
        (UInt32(self[offset + 2]) << 8) |
        UInt32(self[offset + 3])
    }

    func readUInt64BE(at offset: Int) -> UInt64 {
        (UInt64(readUInt32BE(at: offset)) << 32) | UInt64(readUInt32BE(at: offset + 4))
    }

    init?(base64UrlEncoded input: String) {
        var b64 = input.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem > 0 { b64 += String(repeating: "=", count: 4 - rem) }
        self.init(base64Encoded: b64)
    }
}
