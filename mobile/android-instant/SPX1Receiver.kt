package com.example.shareplace

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Android Instant App / Kotlin implementation of the SPX1 Streaming Encryption Protocol (v1).
 * Wire-compatible with `public/spx1-stream.js` (Web/Node) and `SPX1Crypto.swift` (iOS).
 */
class SPX1Receiver(masterKeyBase64Url: String, private val headerBytes: ByteArray, pin: String = "") {
    private val aesKey: SecretKeySpec
    private val baseNonce: ByteArray

    init {
        require(headerBytes.size == 52) { "Expected 52-byte SPX1 header" }
        require(String(headerBytes, 0, 4) == "SPX1") { "Invalid SPX1 magic" }
        require(headerBytes[4].toInt() == 1) { "Unsupported SPX1 version" }

        val salt = headerBytes.copyOfRange(24, 40)
        baseNonce = headerBytes.copyOfRange(40, 52)

        val ikm = Base64.getUrlDecoder().decode(masterKeyBase64Url)
        val fullSalt = "SPX1:".toByteArray() + salt + pin.toByteArray()
        val derivedKey = hkdfSha256(ikm, fullSalt, "SPX1-AES256-GCM-KEY".toByteArray(), 32)
        aesKey = SecretKeySpec(derivedKey, "AES")
    }

    fun decryptFrame(frameBytes: ByteArray, expectedType: Int, expectedSeq: Int): ByteArray {
        require(frameBytes.size >= 25) { "Truncated SPX1 frame" }
        val buf = ByteBuffer.wrap(frameBytes).order(ByteOrder.BIG_ENDIAN)
        val frameType = buf.get().toInt() and 0xff
        val seqIndex = buf.int
        val cipherLen = buf.int

        require(frameType == expectedType && seqIndex == expectedSeq) { "Frame type/sequence mismatch" }
        require(frameBytes.size == 9 + cipherLen) { "Frame length mismatch" }

        val iv = baseNonce.copyOf()
        iv[7] = (iv[7].toInt() xor frameType).toByte()
        iv[8] = (iv[8].toInt() xor ((seqIndex ushr 24) and 0xff)).toByte()
        iv[9] = (iv[9].toInt() xor ((seqIndex ushr 16) and 0xff)).toByte()
        iv[10] = (iv[10].toInt() xor ((seqIndex ushr 8) and 0xff)).toByte()
        iv[11] = (iv[11].toInt() xor (seqIndex and 0xff)).toByte()

        val aad = headerBytes + frameBytes.copyOfRange(0, 9)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, aesKey, GCMParameterSpec(128, iv))
        cipher.updateAAD(aad)
        return cipher.doFinal(frameBytes, 9, cipherLen)
    }

    private fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt, "HmacSHA256"))
        val prk = mac.doFinal(ikm)

        mac.init(SecretKeySpec(prk, "HmacSHA256"))
        mac.update(info)
        mac.update(1.toByte())
        return mac.doFinal().copyOf(length)
    }
}
