package com.averixor.securegenerator

import android.content.Context
import android.util.Base64
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.time.Instant
import java.util.UUID

data class AndroidSettings(
    val language: String = "uk",
    val theme: String = "system",
    val autoLockSeconds: Int = 300,
    val clipboardClearSeconds: Int = 30,
    val lastHubHost: String = "",
    val lastHubPort: Int = 17843
)

class VaultRepository(private val context: Context) {
    private val root = File(context.filesDir, "vault")
    private val recordsDir = File(root, "records")
    private val headerFile = File(root, "vault.json")
    private val prefs = context.getSharedPreferences("sg", Context.MODE_PRIVATE)
    private var vaultKey: ByteArray? = null
    private var kek: ByteArray? = null
    var deviceId: String
        private set

    fun hasKek(): Boolean = kek != null

    fun exportKek(): ByteArray = kek?.copyOf() ?: error("Master password session is missing.")

    fun rememberKek(value: ByteArray) {
        kek?.fill(0)
        kek = value.copyOf()
    }

    init {
        root.mkdirs()
        recordsDir.mkdirs()
        deviceId = prefs.getString("deviceId", null) ?: UUID.randomUUID().toString().also {
            prefs.edit().putString("deviceId", it).apply()
        }
    }

    fun readSettings(): AndroidSettings = AndroidSettings(
        language = normalizeLanguage(prefs.getString("language", "uk")),
        theme = prefs.getString("theme", "system") ?: "system",
        autoLockSeconds = prefs.getInt("autoLockSeconds", 300).coerceAtLeast(30),
        clipboardClearSeconds = prefs.getInt("clipboardClearSeconds", 30).coerceAtLeast(5),
        lastHubHost = prefs.getString("lastHubHost", "") ?: "",
        lastHubPort = prefs.getInt("lastHubPort", 17843).coerceIn(1, 65535)
    )

    fun saveSettings(settings: AndroidSettings) {
        prefs.edit()
            .putString("language", settings.language)
            .putString("theme", settings.theme)
            .putInt("autoLockSeconds", settings.autoLockSeconds.coerceAtLeast(30))
            .putInt("clipboardClearSeconds", settings.clipboardClearSeconds.coerceAtLeast(5))
            .putString("lastHubHost", settings.lastHubHost)
            .putInt("lastHubPort", settings.lastHubPort.coerceIn(1, 65535))
            .apply()
    }

    fun saveHubEndpoint(host: String, port: Int) {
        saveSettings(readSettings().copy(lastHubHost = host.trim(), lastHubPort = port.coerceIn(1, 65535)))
    }

    fun exists(): Boolean = headerFile.exists()
    fun isUnlocked(): Boolean = vaultKey != null

    @Synchronized
    fun create(masterPassword: String) {
        check(!exists()) { "Vault already exists" }
        val salt = Csprng.bytes(16)
        val derived = VaultCrypto.deriveKek(masterPassword, salt, 65536, 3, 1)
        val key = Csprng.bytes(32)
        val (nonce, ciphertext, tag) = VaultCrypto.encrypt(derived, key, "vault-key|1".toByteArray(Charsets.UTF_8))
        val header = JSONObject()
            .put("protocol", "secure-generator/1")
            .put("formatVersion", 1)
            .put(
                "kdf",
                JSONObject()
                    .put("alg", "argon2id")
                    .put("saltB64", b64(salt))
                    .put("memoryKiB", 65536)
                    .put("iterations", 3)
                    .put("parallelism", 1)
                    .put("hashLength", 32)
            )
            .put(
                "wrappedVaultKey",
                JSONObject()
                    .put("nonceB64", b64(nonce))
                    .put("ciphertextB64", b64(ciphertext))
                    .put("tagB64", b64(tag))
            )
            .put("createdAt", Instant.now().toString())
        atomicWrite(headerFile, header.toString(2).toByteArray(Charsets.UTF_8))
        vaultKey = key
        rememberKek(derived)
        derived.fill(0)
        persistQueue(emptySet())
    }

    fun unlock(masterPassword: String) {
        val header = JSONObject(headerFile.readText(Charsets.UTF_8))
        if (header.getInt("formatVersion") != 1) error("Unsupported vault format")
        val kdf = header.getJSONObject("kdf")
        val derived = VaultCrypto.deriveKek(
            masterPassword,
            unb64(kdf.getString("saltB64")),
            kdf.getInt("memoryKiB"),
            kdf.getInt("iterations"),
            kdf.getInt("parallelism")
        )
        try {
            val wrapped = header.getJSONObject("wrappedVaultKey")
            val openedKey = VaultCrypto.decrypt(
                derived,
                unb64(wrapped.getString("nonceB64")),
                unb64(wrapped.getString("ciphertextB64")),
                unb64(wrapped.getString("tagB64")),
                "vault-key|1".toByteArray(Charsets.UTF_8)
            )
            vaultKey?.fill(0)
            vaultKey = openedKey
            rememberKek(derived)
        } finally {
            derived.fill(0)
        }
    }

    @Synchronized
    fun adoptHubVaultKey(hubKey: ByteArray) {
        val localKey = vaultKey ?: error("locked")
        val localKek = kek ?: error("Unlock with the master password before pairing.")
        if (localKey.contentEquals(hubKey)) {
            return
        }
        // Decrypt and reseal every record into memory before modifying anything on disk.
        val opened = recordsDir.listFiles()?.filter { it.extension == "bin" }?.map { file ->
            VaultCrypto.open(localKey, file.readBytes())
        } ?: emptyList()
        val resealed = opened.map { record ->
            record.id to VaultCrypto.seal(hubKey, record)
        }
        val header = JSONObject(headerFile.readText(Charsets.UTF_8))
        val wrapped = VaultCrypto.encrypt(localKek, hubKey, "vault-key|1".toByteArray(Charsets.UTF_8))
        header.put(
            "wrappedVaultKey",
            JSONObject()
                .put("nonceB64", b64(wrapped.first))
                .put("ciphertextB64", b64(wrapped.second))
                .put("tagB64", b64(wrapped.third))
        )
        val newNames = resealed.map { "${it.first}.bin" }.toSet()
        resealed.forEach { (id, envelope) ->
            atomicWrite(recordFile(id), envelope)
        }
        recordsDir.listFiles()?.filter { it.extension == "bin" && it.name !in newNames }?.forEach { it.delete() }
        atomicWrite(headerFile, header.toString(2).toByteArray(Charsets.UTF_8))
        vaultKey?.fill(0)
        vaultKey = hubKey.copyOf()
        persistQueue(opened.map { it.id }.toSet())
    }

    fun unlockWithKey(key: ByteArray) {
        vaultKey?.fill(0)
        vaultKey = key.copyOf()
    }

    fun exportKey(): ByteArray = vaultKey?.copyOf() ?: error("locked")

    @Synchronized
    fun lock() {
        vaultKey?.fill(0)
        vaultKey = null
        kek?.fill(0)
        kek = null
    }

    @Synchronized
    fun generate(
        mode: GenerateMode,
        domain: String?,
        words: List<String>,
        length: Int,
        passwordOptions: PasswordOptions = PasswordOptions(length = length),
        loginOptions: LoginOptions = LoginOptions()
    ): HistoryRecord {
        val key = vaultKey ?: error("locked")
        val generator = CredentialGenerator(words)
        val (login, password) = generator.generate(mode, passwordOptions.copy(length = length), loginOptions)
        val now = Instant.now().toString()
        val type = when (mode) {
            GenerateMode.LOGIN -> "login"
            GenerateMode.PASSWORD -> "password"
            GenerateMode.PAIR -> "pair"
        }
        val record = HistoryRecord(
            id = UUID.randomUUID().toString(),
            version = 1,
            createdAt = now,
            updatedAt = now,
            type = type,
            login = login,
            password = password,
            domain = domain?.ifBlank { null },
            title = null,
            note = null,
            tombstone = false,
            deviceId = deviceId,
            conflictOf = null,
            origin = "generated"
        )
        // Store encrypted envelope before returning to UI/clipboard.
        atomicWrite(recordFile(record.id), VaultCrypto.seal(key, record))
        enqueue(record.id)
        return record
    }

    fun list(query: String, onUnreadable: () -> Unit = {}): List<HistoryRecord> {
        val key = vaultKey ?: error("locked")
        return recordsDir.listFiles()?.filter { it.extension == "bin" }?.mapNotNull { file ->
            runCatching { VaultCrypto.open(key, file.readBytes()) }.onFailure { onUnreadable() }.getOrNull()
        }?.filter { !it.tombstone }
            ?.filter {
                query.isBlank() || listOf(it.login, it.password, it.domain, it.title, it.note, it.type)
                    .filterNotNull()
                    .joinToString("\n")
                    .contains(query, ignoreCase = true)
            }
            ?.sortedByDescending { it.createdAt }
            ?: error("History unavailable")
    }

    @Synchronized
    fun updateMetadata(id: String, domain: String?, title: String?, note: String?): HistoryRecord {
        val key = vaultKey ?: error("locked")
        val file = recordFile(id)
        val current = VaultCrypto.open(key, file.readBytes())
        val updated = current.copy(
            domain = domain?.ifBlank { null },
            title = title?.ifBlank { null },
            note = note?.ifBlank { null },
            version = current.version + 1,
            updatedAt = Instant.now().toString(),
            deviceId = deviceId,
            origin = "edited"
        )
        atomicWrite(file, VaultCrypto.seal(key, updated))
        enqueue(updated.id)
        return updated
    }

    @Synchronized
    fun delete(id: String) {
        val key = vaultKey ?: error("locked")
        val file = recordFile(id)
        val current = VaultCrypto.open(key, file.readBytes())
        val tombstone = current.copy(
            tombstone = true,
            login = null,
            password = null,
            note = null,
            version = current.version + 1,
            updatedAt = Instant.now().toString(),
            deviceId = deviceId
        )
        atomicWrite(file, VaultCrypto.seal(key, tombstone))
        enqueue(tombstone.id)
    }

    fun pendingIds(): Set<String> = readQueue()
    fun pendingCount(): Int = readQueue().size

    @Synchronized
    fun markSynced(sent: Map<String, Int>) {
        if (sent.isEmpty() || vaultKey == null) return
        val remaining = readQueue().toMutableSet()
        val current = versionVector()
        remaining.removeAll { id -> sent[id] != null && sent[id] == current[id] }
        persistQueue(remaining)
    }

    fun versionVector(): Map<String, Int> {
        val key = vaultKey ?: error("locked")
        return recordsDir.listFiles()?.filter { it.extension == "bin" }?.mapNotNull { file ->
            runCatching { VaultCrypto.open(key, file.readBytes()) }.getOrNull()
        }?.associate { it.id to it.version } ?: emptyMap()
    }

    fun readEnvelope(id: String): ByteArray = recordFile(id).readBytes()

    fun recordIds(): List<String> =
        recordsDir.listFiles()?.filter { it.extension == "bin" }?.map { it.nameWithoutExtension } ?: emptyList()

    @Synchronized
    fun applyEnvelope(envelope: ByteArray) {
        val key = vaultKey ?: error("locked")
        val incoming = VaultCrypto.open(key, envelope)
        val file = recordFile(incoming.id)
        if (!file.exists()) {
            atomicWrite(file, envelope)
            return
        }
        val localBytes = file.readBytes()
        val local = VaultCrypto.open(key, localBytes)
        if (local.tombstone && !incoming.tombstone) {
            return
        }
        if (incoming.tombstone && !local.tombstone) {
            atomicWrite(file, envelope)
            return
        }
        if (incoming.version > local.version) {
            atomicWrite(file, envelope)
        } else if (incoming.version == local.version) {
            val localHash = VaultCrypto.sha256Hex(localBytes)
            val incomingHash = VaultCrypto.sha256Hex(envelope)
            if (localHash != incomingHash && !samePayload(local, incoming)) {
                val conflictId = VaultCrypto.deterministicConflictId(local.id, incomingHash)
                val conflictFile = recordFile(conflictId)
                if (!conflictFile.exists()) {
                    val copy = incoming.copy(id = conflictId, conflictOf = local.id, origin = "conflict", version = 1)
                    atomicWrite(conflictFile, VaultCrypto.seal(key, copy))
                    enqueue(copy.id)
                }
            }
        }
    }

    @Synchronized
    fun restoreBackup(bytes: ByteArray, masterPassword: String) {
        require(bytes.size >= 13 && String(bytes.copyOfRange(0, 4), Charsets.UTF_8) == "SGB1") { "Not a Secure Generator backup." }
        require(bytes[4].toInt() == 1) { "Unsupported backup format." }
        var offset = 5
        val headerLen = readInt(bytes, offset)
        offset += 4
        require(headerLen > 0 && headerLen <= 1_048_576 && offset + headerLen + 4 <= bytes.size) { "Backup header is truncated or invalid." }
        val header = bytes.copyOfRange(offset, offset + headerLen)
        offset += headerLen
        val count = readInt(bytes, offset)
        offset += 4
        require(count in 0..1_000_000) { "Backup record count is invalid." }
        val parsed = JSONObject(String(header, Charsets.UTF_8))
        if (parsed.getInt("formatVersion") != 1) error("Unsupported vault format")
        val kdf = parsed.getJSONObject("kdf")
        val derived = VaultCrypto.deriveKek(
            masterPassword,
            unb64(kdf.getString("saltB64")),
            kdf.getInt("memoryKiB"),
            kdf.getInt("iterations"),
            kdf.getInt("parallelism")
        )
        try {
            val wrapped = parsed.getJSONObject("wrappedVaultKey")
            val restoredKey = VaultCrypto.decrypt(
                derived,
                unb64(wrapped.getString("nonceB64")),
                unb64(wrapped.getString("ciphertextB64")),
                unb64(wrapped.getString("tagB64")),
                "vault-key|1".toByteArray(Charsets.UTF_8)
            )
            val envelopes = mutableListOf<Pair<String, ByteArray>>()
            repeat(count) {
                require(offset + 2 <= bytes.size) { "Backup record entry is truncated." }
                val idLen = ((bytes[offset].toInt() and 0xff) shl 8) or (bytes[offset + 1].toInt() and 0xff)
                offset += 2
                require(idLen > 0 && offset + idLen + 4 <= bytes.size) { "Backup record ID is truncated." }
                val id = String(bytes.copyOfRange(offset, offset + idLen), Charsets.UTF_8)
                offset += idLen
                val canonicalId = UUID.fromString(id).toString()
                val envLen = readInt(bytes, offset)
                offset += 4
                require(envLen >= 60 && offset + envLen <= bytes.size) { "Backup envelope is truncated." }
                val envelope = bytes.copyOfRange(offset, offset + envLen)
                offset += envLen
                val opened = VaultCrypto.open(restoredKey, envelope)
                require(opened.id.equals(canonicalId, ignoreCase = true)) { "Backup entry ID does not match envelope header." }
                envelopes += canonicalId to envelope
            }
            require(offset == bytes.size) { "Backup contains unexpected trailing data." }

            val restoredNames = envelopes.map { "${it.first}.bin" }.toSet()
            require(restoredNames.size == envelopes.size) { "Duplicate backup entry" }
            envelopes.forEach { (id, envelope) ->
                atomicWrite(recordFile(id), envelope)
            }
            recordsDir.listFiles()?.filter { it.extension == "bin" && it.name !in restoredNames }?.forEach { it.delete() }
            atomicWrite(headerFile, header)
            vaultKey?.fill(0)
            vaultKey = restoredKey
            rememberKek(derived)
            persistQueue(emptySet())
        } finally {
            derived.fill(0)
        }
    }

    @Synchronized
    fun exportBackup(): ByteArray {
        val header = headerFile.readBytes()
        val files = recordsDir.listFiles()?.filter { it.extension == "bin" } ?: emptyList()
        val out = ByteArrayOutputStream()
        out.write("SGB1".toByteArray(Charsets.UTF_8))
        out.write(1)
        writeInt(out, header.size)
        out.write(header)
        writeInt(out, files.size)
        files.forEach { file ->
            val id = file.nameWithoutExtension.toByteArray(Charsets.UTF_8)
            out.write(byteArrayOf((id.size shr 8).toByte(), id.size.toByte()))
            out.write(id)
            val envelope = file.readBytes()
            writeInt(out, envelope.size)
            out.write(envelope)
        }
        return out.toByteArray()
    }

    private fun recordFile(id: String): File {
        val canonical = UUID.fromString(id).toString()
        return File(recordsDir, "$canonical.bin")
    }

    private fun enqueue(id: String) {
        val queue = readQueue().toMutableSet()
        queue += id
        persistQueue(queue)
    }

    private fun persistQueue(queue: Set<String>) {
        val key = vaultKey ?: return
        val (nonce, ciphertext, tag) = VaultCrypto.encrypt(
            key,
            queue.joinToString(",").toByteArray(Charsets.UTF_8),
            "queue|1".toByteArray(Charsets.UTF_8)
        )
        atomicWrite(File(root, "queue.bin"), nonce + ciphertext + tag)
    }

    private fun readQueue(): Set<String> {
        val key = vaultKey ?: return emptySet()
        val file = File(root, "queue.bin")
        if (!file.exists()) return emptySet()
        return runCatching {
            val blob = file.readBytes()
            if (blob.size < 28) return emptySet()
            val nonce = blob.copyOfRange(0, 12)
            val tag = blob.copyOfRange(blob.size - 16, blob.size)
            val ciphertext = blob.copyOfRange(12, blob.size - 16)
            val text = String(VaultCrypto.decrypt(key, nonce, ciphertext, tag, "queue|1".toByteArray(Charsets.UTF_8)), Charsets.UTF_8)
            text.split(",").filter { it.isNotBlank() }.toSet()
        }.getOrElse { emptySet() }
    }

    private fun atomicWrite(target: File, data: ByteArray) {
        val temp = File(target.parentFile, ".${target.name}.${UUID.randomUUID()}.tmp")
        java.io.FileOutputStream(temp).use { stream ->
            stream.write(data)
            stream.fd.sync()
        }
        try {
            android.system.Os.rename(temp.absolutePath, target.absolutePath)
        } catch (ex: android.system.ErrnoException) {
            temp.delete()
            throw ex
        }
    }

    private fun samePayload(local: HistoryRecord, incoming: HistoryRecord): Boolean {
        return local.version == incoming.version &&
            local.tombstone == incoming.tombstone &&
            local.type == incoming.type &&
            local.login == incoming.login &&
            local.password == incoming.password &&
            local.domain == incoming.domain &&
            local.title == incoming.title &&
            local.note == incoming.note &&
            local.conflictOf == incoming.conflictOf
    }

    private fun b64(data: ByteArray) = Base64.encodeToString(data, Base64.NO_WRAP)
    private fun unb64(data: String) = Base64.decode(data, Base64.NO_WRAP)

    private fun readInt(bytes: ByteArray, offset: Int): Int {
        require(offset + 4 <= bytes.size) { "Unexpected end of backup data." }
        return ((bytes[offset].toInt() and 0xff) shl 24) or
            ((bytes[offset + 1].toInt() and 0xff) shl 16) or
            ((bytes[offset + 2].toInt() and 0xff) shl 8) or
            (bytes[offset + 3].toInt() and 0xff)
    }

    private fun writeInt(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 24) and 0xff)
        out.write((value ushr 16) and 0xff)
        out.write((value ushr 8) and 0xff)
        out.write(value and 0xff)
    }
}
