package com.averixor.securegenerator

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class HistoryRecord(
    val id: String,
    val version: Int,
    val createdAt: String,
    val updatedAt: String,
    val type: String,
    val login: String?,
    val password: String?,
    val domain: String?,
    val title: String?,
    val note: String?,
    val tombstone: Boolean,
    val deviceId: String,
    val conflictOf: String?,
    val origin: String
) {
    fun toJson(): JSONObject = JSONObject()
        .put("id", id)
        .put("version", version)
        .put("createdAt", createdAt)
        .put("updatedAt", updatedAt)
        .put("type", type)
        .put("login", login)
        .put("password", password)
        .put("domain", domain)
        .put("title", title)
        .put("note", note)
        .put("tombstone", tombstone)
        .put("deviceId", deviceId)
        .put("conflictOf", conflictOf)
        .put("origin", origin)

    companion object {
        fun fromJson(json: JSONObject) = HistoryRecord(
            id = json.getString("id"),
            version = json.getInt("version"),
            createdAt = json.getString("createdAt"),
            updatedAt = json.getString("updatedAt"),
            type = json.getString("type"),
            login = json.optStringOrNull("login"),
            password = json.optStringOrNull("password"),
            domain = json.optStringOrNull("domain"),
            title = json.optStringOrNull("title"),
            note = json.optStringOrNull("note"),
            tombstone = json.getBoolean("tombstone"),
            deviceId = json.getString("deviceId"),
            conflictOf = json.optStringOrNull("conflictOf"),
            origin = json.getString("origin")
        )
    }
}

private fun JSONObject.optStringOrNull(key: String): String? =
    if (!has(key) || isNull(key)) null else getString(key)

object VaultCrypto {
    private const val HEADER_SIZE = 44
    private const val TAG_SIZE = 16

    fun deriveKek(password: String, salt: ByteArray, memoryKiB: Int, iterations: Int, parallelism: Int): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withSalt(salt)
            .withMemoryAsKB(memoryKiB)
            .withIterations(iterations)
            .withParallelism(parallelism)
            .build()
        val generator = Argon2BytesGenerator()
        generator.init(params)
        val out = ByteArray(32)
        generator.generateBytes(password.toByteArray(Charsets.UTF_8), out)
        return out
    }

    fun encrypt(key: ByteArray, plaintext: ByteArray, aad: ByteArray): Triple<ByteArray, ByteArray, ByteArray> {
        val nonce = Csprng.bytes(12)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val sealed = cipher.doFinal(plaintext)
        val ciphertext = sealed.copyOfRange(0, sealed.size - TAG_SIZE)
        val tag = sealed.copyOfRange(sealed.size - TAG_SIZE, sealed.size)
        return Triple(nonce, ciphertext, tag)
    }

    fun decrypt(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, tag: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext + tag)
    }

    fun seal(vaultKey: ByteArray, record: HistoryRecord): ByteArray {
        val (nonce, ciphertext, tag) = encrypt(
            vaultKey,
            record.toJson().toString().toByteArray(Charsets.UTF_8),
            "${record.id}|${record.version}".toByteArray(Charsets.UTF_8)
        )
        val envelope = ByteArray(HEADER_SIZE + ciphertext.size + TAG_SIZE)
        envelope[0] = 'S'.code.toByte()
        envelope[1] = 'G'.code.toByte()
        envelope[2] = '1'.code.toByte()
        envelope[3] = 0
        envelope[4] = 1
        envelope[5] = 1
        envelope[6] = 0
        envelope[7] = 0
        val uuid = uuidBytes(record.id)
        System.arraycopy(uuid, 0, envelope, 8, 16)
        ByteBuffer.wrap(envelope, 24, 4).order(ByteOrder.BIG_ENDIAN).putInt(record.version)
        System.arraycopy(nonce, 0, envelope, 28, 12)
        ByteBuffer.wrap(envelope, 40, 4).order(ByteOrder.BIG_ENDIAN).putInt(ciphertext.size)
        System.arraycopy(ciphertext, 0, envelope, HEADER_SIZE, ciphertext.size)
        System.arraycopy(tag, 0, envelope, HEADER_SIZE + ciphertext.size, TAG_SIZE)
        return envelope
    }

    fun open(vaultKey: ByteArray, envelope: ByteArray): HistoryRecord {
        require(envelope.size >= HEADER_SIZE + TAG_SIZE) { "Envelope is truncated." }
        require(
            envelope[0] == 'S'.code.toByte() &&
                envelope[1] == 'G'.code.toByte() &&
                envelope[2] == '1'.code.toByte() &&
                envelope[3] == 0.toByte() &&
                envelope[4] == 1.toByte() &&
                envelope[5] == 1.toByte() &&
                envelope[6] == 0.toByte() &&
                envelope[7] == 0.toByte()
        ) { "Unsupported envelope format." }
        val id = bytesUuid(envelope.copyOfRange(8, 24))
        val version = ByteBuffer.wrap(envelope, 24, 4).order(ByteOrder.BIG_ENDIAN).int
        val cipherLength = ByteBuffer.wrap(envelope, 40, 4).order(ByteOrder.BIG_ENDIAN).int
        require(cipherLength >= 0 && HEADER_SIZE + cipherLength + TAG_SIZE == envelope.size) { "Envelope length mismatch." }
        val nonce = envelope.copyOfRange(28, 40)
        val ciphertext = envelope.copyOfRange(HEADER_SIZE, HEADER_SIZE + cipherLength)
        val tag = envelope.copyOfRange(HEADER_SIZE + cipherLength, HEADER_SIZE + cipherLength + TAG_SIZE)
        val plaintext = decrypt(vaultKey, nonce, ciphertext, tag, "$id|$version".toByteArray(Charsets.UTF_8))
        val record = HistoryRecord.fromJson(JSONObject(String(plaintext, Charsets.UTF_8)))
        require(record.id.equals(id, ignoreCase = true) && record.version == version) {
            "Envelope header does not match payload."
        }
        return record
    }

    fun deterministicConflictId(localId: String, incomingHash: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("sg-conflict|${localId.lowercase()}|${incomingHash.lowercase()}".toByteArray(Charsets.UTF_8))
        val guidBytes = digest.copyOfRange(0, 16)
        guidBytes[6] = ((guidBytes[6].toInt() and 0x0F) or 0x50).toByte()
        guidBytes[8] = ((guidBytes[8].toInt() and 0x3F) or 0x80).toByte()
        return bytesUuid(guidBytes)
    }

    fun sha256Hex(data: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }

    fun uuidBytes(id: String): ByteArray {
        val uuid = UUID.fromString(id)
        val buffer = ByteBuffer.allocate(16).order(ByteOrder.BIG_ENDIAN)
        buffer.putLong(uuid.mostSignificantBits)
        buffer.putLong(uuid.leastSignificantBits)
        return buffer.array()
    }

    fun bytesUuid(bytes: ByteArray): String {
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
        return UUID(buffer.long, buffer.long).toString()
    }
}
