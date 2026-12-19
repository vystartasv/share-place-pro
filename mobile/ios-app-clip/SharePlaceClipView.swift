import SwiftUI
import Photos
import CryptoKit

/// iOS App Clip Receiver (<15 MB) triggered automatically by QR code or NFC Universal Link:
///   https://your-domain.com/c/<dropId>#<masterKeyBase64Url>
///
/// Streams SPX1 encrypted chunks directly to a temporary file (constant RAM) and saves
/// photos/videos straight into the user's Camera Roll via PHPhotoLibrary.
struct SharePlaceClipView: View {
    let invocationURL: URL
    @State private var statusText = "Ready to unlock encrypted drop"
    @State private var progress: Double = 0
    @State private var pinInput = ""
    @State private var requiresPin = false
    @State private var isDownloading = false

    var body: some View {
        VStack(spacing: 20) {
            Image(systemName: "arrow.down.circle.fill")
                .font(.system(size: 48))
                .foregroundStyle(.blue)

            Text("Share Place")
                .font(.title2.bold())

            Text(statusText)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)

            if requiresPin {
                SecureField("Enter Receiver PIN", text: $pinInput)
                    .textFieldStyle(.roundedBorder)
                    .keyboardType(.numberPad)
            }

            if isDownloading {
                ProgressView(value: progress)
                    .progressViewStyle(.linear)
            } else {
                Button("Unlock & Save to iPhone") {
                    Task { await claimAndStreamDrop() }
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(28)
    }

    private func claimAndStreamDrop() async {
        guard let components = URLComponents(url: invocationURL, resolvingAgainstBaseURL: false),
              let keyB64 = components.fragment, !keyB64.isEmpty else {
            statusText = "Missing decryption key in link."
            return
        }
        let dropId = invocationURL.lastPathComponent
        guard let baseOrigin = components.scheme.flatMap({ s in components.host.map { "\(s)://\($0)" } }) else {
            return
        }

        isDownloading = true
        defer { isDownloading = false }

        do {
            // 1. Safe GET drop metadata (does not burn download count)
            let infoURL = URL(string: "\(baseOrigin)/api/drops/\(dropId)")!
            let (infoData, _) = try await URLSession.shared.data(from: infoURL)
            let info = try JSONDecoder().decode(DropInfo.self, from: infoData)
            requiresPin = info.requiresPin

            guard let headerB64 = info.spx1Header,
                  let headerData = decodeBase64Url(headerB64) else {
                statusText = "Invalid SPX1 stream header."
                return
            }

            // 2. Solve lightweight PoW bot-gate & issue explicit POST /claim
            statusText = "Verifying drop..."
            let powSolution = solvePow(nonce: info.powChallenge.nonce, bits: info.powChallenge.difficultyBits)
            var claimReq = URLRequest(url: URL(string: "\(baseOrigin)/api/drops/\(dropId)/claim")!)
            claimReq.httpMethod = "POST"
            claimReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
            let pinVerifier = pinInput.isEmpty ? nil : hashPinVerifier(pinInput)
            claimReq.httpBody = try JSONEncoder().encode(ClaimRequest(powSolution: powSolution, pinVerifier: pinVerifier))

            let (claimData, _) = try await URLSession.shared.data(for: claimReq)
            let claim = try JSONDecoder().decode(ClaimResponse.self, from: claimData)

            // 3. Derive SPX1 session & decrypt metadata
            let session = try SPX1Session(masterKeyBase64Url: keyB64, headerData: headerData, pin: pinInput)
            guard let metaFrame = decodeBase64Url(info.encryptedMeta) else { return }
            let metaJson = try session.decryptFrame(metaFrame, expectedType: .metadata, expectedSeq: 0)
            let meta = try JSONDecoder().decode(FileMeta.self, from: metaJson)

            // 4. Stream encrypted chunks directly to temp file (O(1) RAM even for 4K video)
            let tempFile = FileManager.default.temporaryDirectory.appendingPathComponent(meta.name)
            FileManager.default.createFile(atPath: tempFile.path, contents: nil)
            let handle = try FileHandle(forWritingTo: tempFile)
            defer { try? handle.close() }

            for idx in 0..<info.totalChunks {
                var chunkReq = URLRequest(url: URL(string: "\(baseOrigin)/api/drops/\(dropId)/chunks/\(idx)")!)
                chunkReq.setValue(claim.claimToken, forHTTPHeaderField: "X-Claim-Token")
                let (frameData, _) = try await URLSession.shared.data(for: chunkReq)
                let fType: SPX1FrameType = (idx == info.totalChunks - 1) ? .finalData : .data
                let plain = try session.decryptFrame(frameData, expectedType: fType, expectedSeq: UInt32(idx))
                try handle.write(contentsOf: plain)
                progress = Double(idx + 1) / Double(info.totalChunks)
                statusText = "Decrypting \(meta.name) (\(Int(progress * 100))%)"
            }

            // 5. Save directly to iOS Camera Roll if image or video
            if meta.type.hasPrefix("image/") || meta.type.hasPrefix("video/") {
                try await saveToPhotos(fileURL: tempFile, isVideo: meta.type.hasPrefix("video/"))
                statusText = "Saved \(meta.name) directly to Photos!"
            } else {
                statusText = "Decrypted \(meta.name) — ready to open in Files."
            }

            // 6. Notify server to burn drop if this was the final download
            var doneReq = URLRequest(url: URL(string: "\(baseOrigin)/api/drops/\(dropId)/complete")!)
            doneReq.httpMethod = "POST"
            doneReq.setValue(claim.claimToken, forHTTPHeaderField: "X-Claim-Token")
            _ = try? await URLSession.shared.data(for: doneReq)
        } catch {
            statusText = "Failed: \(error.localizedDescription)"
        }
    }

    private func saveToPhotos(fileURL: URL, isVideo: Bool) async throws {
        try await PHPhotoLibrary.shared().performChanges {
            if isVideo {
                PHAssetChangeRequest.creationRequestForAssetFromVideo(atFileURL: fileURL)
            } else {
                PHAssetChangeRequest.creationRequestForAssetFromImage(atFileURL: fileURL)
            }
        }
    }

    private func hashPinVerifier(_ pin: String) -> String {
        let digest = SHA256.hash(data: Data("share-place-pin-v1:\(pin)".utf8))
        return Data(digest).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func solvePow(nonce: String, bits: Int) -> String {
        guard bits > 0 else { return "0" }
        let fullBytes = bits / 8
        let remBits = bits % 8
        let mask: UInt8 = remBits > 0 ? (0xff << (8 - remBits)) : 0
        for counter in 0..<5_000_000 {
            let candidate = String(counter, radix: 36)
            let digest = Array(SHA256.hash(data: Data("\(nonce):\(candidate)".utf8)))
            var ok = true
            for i in 0..<fullBytes where digest[i] != 0 { ok = false; break }
            if ok && remBits > 0 && (digest[fullBytes] & mask) != 0 { ok = false }
            if ok { return candidate }
        }
        return "0"
    }

    private func decodeBase64Url(_ str: String) -> Data? {
        var b64 = str.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem > 0 { b64 += String(repeating: "=", count: 4 - rem) }
        return Data(base64Encoded: b64)
    }
}

private struct DropInfo: Decodable {
    let id: String
    let spx1Header: String?
    let encryptedMeta: String
    let totalChunks: Int
    let requiresPin: Bool
    let powChallenge: PowChallenge
}
private struct PowChallenge: Decodable { let nonce: String; let difficultyBits: Int }
private struct ClaimRequest: Encodable { let powSolution: String; let pinVerifier: String? }
private struct ClaimResponse: Decodable { let claimToken: String }
private struct FileMeta: Decodable { let name: String; let type: String; let size: Int64 }
