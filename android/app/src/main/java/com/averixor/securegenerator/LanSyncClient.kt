package com.averixor.securegenerator

import android.content.Context
import android.content.SharedPreferences
import android.util.Base64
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.json.JSONArray
import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

object LanSyncClient {
    private const val MAX_FRAME = 1_048_576

    private fun securePrefs(app: SecureGeneratorApp): SharedPreferences {
        val masterKey = MasterKey.Builder(app).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build()
        val encrypted = EncryptedSharedPreferences.create(
            app,
            "sg-pair-enc",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
        // Migrate legacy plaintext pairing keys into EncryptedSharedPreferences and erase plaintext copies.
        val legacy = app.getSharedPreferences("sg-pair", Context.MODE_PRIVATE)
        if (legacy.contains("ed25519") || legacy.contains("x25519") || legacy.contains("hubPin")) {
            val editor = encrypted.edit()
            legacy.getString("ed25519", null)?.let { if (!encrypted.contains("ed25519")) editor.putString("ed25519", it) }
            legacy.getString("x25519", null)?.let { if (!encrypted.contains("x25519")) editor.putString("x25519", it) }
            legacy.getString("hubPin", null)?.let { if (!encrypted.contains("hubPin")) editor.putString("hubPin", it) }
            editor.apply()
            legacy.edit().clear().apply()
        }
        return encrypted
    }

    fun pairAndSync(
        app: SecureGeneratorApp,
        host: String,
        port: Int,
        token: String,
        confirmSas: (sas: String, certificatePin: String) -> Boolean
    ): String {
        return try {
            val s = uiStrings(app.vault.readSettings().language)
            if (!app.vault.isUnlocked()) {
                return s.unlockFirst
            }
            if (!app.vault.hasKek()) {
                return s.pairNeedPassword
            }
            val prefs = securePrefs(app)
            val privateKey = loadOrCreatePrivate(prefs)
            val publicKey = privateKey.generatePublicKey().encoded
            val ed25519 = loadOrCreateEd25519(prefs)
            val nonce = Csprng.bytes(16)
            // First pairing establishes the hub pin after explicit SAS + fingerprint confirmation.
            open(host, port, expectedPin = null, requirePin = false).use { socket ->
                val output = DataOutputStream(socket.outputStream)
                val input = DataInputStream(socket.inputStream)
                val hello = JSONObject()
                    .put("type", "pairHello")
                    .put("token", token.trim())
                    .put("deviceId", app.vault.deviceId)
                    .put("name", android.os.Build.MODEL)
                    .put("platform", "android")
                    .put("x25519PublicB64", b64(publicKey))
                    .put("ed25519PublicB64", b64(ed25519.generatePublicKey().encoded))
                    .put("certificatePinSha256", "")
                    .put("nonceB64", b64(nonce))
                writeFrame(output, hello.toString())
                val challenge = JSONObject(readFrame(input))
                if (challenge.optString("type") != "pairChallenge") {
                    return challenge.optString("message", s.pairingFailed)
                }
                val remotePublic = unb64(challenge.getString("x25519PublicB64"))
                val responderNonce = unb64(challenge.getString("nonceB64"))
                require(remotePublic.size == 32 && responderNonce.size == 16) { s.pairingFailed }
                val shared = agree(privateKey, remotePublic)
                val sas = computeSas(shared, nonce, responderNonce)
                if (sas != challenge.optString("sas")) {
                    return s.sasMismatch
                }
                val hubPin = challenge.optString("certificatePinSha256")
                if (!confirmSas(sas, hubPin)) {
                    writeFrame(output, JSONObject().put("type", "pairConfirm").put("confirmed", false).put("sas", sas).toString())
                    return s.pairingCancelled
                }
                writeFrame(output, JSONObject().put("type", "pairConfirm").put("confirmed", true).put("sas", sas).toString())
                val complete = JSONObject(readFrame(input))
                if (complete.optString("type") != "pairComplete") {
                    return complete.optString("message", s.pairingFailed)
                }
                val vaultKey = unwrap(
                    shared,
                    nonce,
                    responderNonce,
                    unb64(complete.getString("wrapNonceB64")),
                    unb64(complete.getString("wrapCiphertextB64")),
                    unb64(complete.getString("wrapTagB64"))
                )
                try {
                    app.vault.adoptHubVaultKey(vaultKey)
                    val pinned = complete.optString("certificatePinSha256")
                    require(pinned.isNotBlank()) { "Hub did not provide certificate pin." }
                    prefs.edit().putString("hubPin", pinned.lowercase()).apply()
                } finally {
                    vaultKey.fill(0)
                }
                val sync = sync(app, host, port)
                "${s.paired} $sync"
            }
        } catch (ex: Exception) {
            "${uiStrings(app.vault.readSettings().language).pairingFailed}: ${ex.javaClass.simpleName}: ${ex.message ?: ""}"
        }
    }

    fun hasHubPin(app: SecureGeneratorApp): Boolean {
        return try {
            !securePrefs(app).getString("hubPin", null).isNullOrBlank()
        } catch (_: Exception) {
            false
        }
    }

    fun sync(app: SecureGeneratorApp, host: String, port: Int): String {
        return try {
            val s = uiStrings(app.vault.readSettings().language)
            if (!app.vault.isUnlocked()) {
                return s.unlockFirst
            }
            val prefs = securePrefs(app)
            val ed25519 = loadOrCreateEd25519(prefs)
            val pin = prefs.getString("hubPin", null)
            if (pin.isNullOrBlank()) {
                return s.pairFirst
            }
            open(host, port, expectedPin = pin, requirePin = true).use { socket ->
                val output = DataOutputStream(socket.outputStream)
                val input = DataInputStream(socket.inputStream)
                val versions = app.vault.versionVector()
                val unixMs = System.currentTimeMillis()
                val versionsJson = JSONObject()
                versions.toSortedMap().forEach { (id, version) -> versionsJson.put(id, version) }
                val hello = JSONObject()
                    .put("type", "hello")
                    .put("deviceId", app.vault.deviceId)
                    .put("unixMs", unixMs)
                    .put("signatureB64", b64(sign(ed25519, helloPayload(app.vault.deviceId, unixMs, versions))))
                    .put("versions", versionsJson)
                    .put("platform", "android")
                    .put("ed25519PublicB64", b64(ed25519.generatePublicKey().encoded))
                writeFrame(output, hello.toString())
                val ack = JSONObject(readFrame(input))
                if (ack.optString("type") != "helloAck") {
                    return ack.optString("message", s.syncHelloFailed)
                }

                val outgoingIds = linkedSetOf<String>()
                outgoingIds.addAll(app.vault.pendingIds())
                val needed = ack.optJSONArray("ids")
                if (needed != null) {
                    for (i in 0 until needed.length()) {
                        outgoingIds.add(needed.getString(i))
                    }
                }
                val localIds = app.vault.recordIds().toSet()
                val localVersions = app.vault.versionVector()
                val records = JSONArray()
                val sent = mutableMapOf<String, Int>()
                outgoingIds.filter { it in localIds }.forEach { id ->
                    val envelope = app.vault.readEnvelope(id)
                    records.put(
                        JSONObject()
                            .put("id", id)
                            .put("version", localVersions[id] ?: 1)
                            .put("contentHash", VaultCrypto.sha256Hex(envelope))
                            .put("envelopeB64", b64(envelope))
                    )
                    sent[id] = localVersions.getValue(id)
                }
                writeFrame(output, JSONObject().put("type", "push").put("records", records).toString())

                val remotePush = JSONObject(readFrame(input))
                require(remotePush.optString("type") == "push") { s.syncFailed }
                val remoteRecords = remotePush.optJSONArray("records")
                if (remoteRecords != null) {
                    for (i in 0 until remoteRecords.length()) {
                        val item = remoteRecords.getJSONObject(i)
                        val envelope = unb64(item.getString("envelopeB64"))
                        val expectedHash = item.optString("contentHash", "")
                        if (expectedHash.isNotBlank()) {
                            require(VaultCrypto.sha256Hex(envelope).equals(expectedHash, ignoreCase = true)) {
                                s.hashMismatch
                            }
                        }
                        app.vault.applyEnvelope(envelope)
                    }
                }

                val done = JSONObject(readFrame(input))
                require(done.optString("type") == "ack") { s.syncFailed }
                val accepted = done.optJSONArray("accepted") ?: JSONArray()
                val acknowledged = (0 until accepted.length()).associate {
                    val item = accepted.getJSONObject(it)
                    item.getString("id") to item.getInt("version")
                }
                check(sent.all { (id, version) -> acknowledged[id] == version }) { s.syncFailed }
                app.vault.markSynced(sent)
                "${s.syncDone} ${app.vault.list("").size} / ${app.vault.pendingCount()}"
            }
        } catch (ex: Exception) {
            "${uiStrings(app.vault.readSettings().language).syncFailed}: ${ex.javaClass.simpleName}: ${ex.message ?: ""}"
        }
    }

    private fun helloPayload(deviceId: String, unixMs: Long, versions: Map<String, Int>): ByteArray {
        val canonical = versions.toSortedMap().entries.joinToString("") { "${it.key}=${it.value};" }
        val hash = VaultCrypto.sha256Hex(canonical.toByteArray(Charsets.UTF_8))
        return "$deviceId|$unixMs|$hash".toByteArray(Charsets.UTF_8)
    }

    private fun sign(privateKey: Ed25519PrivateKeyParameters, data: ByteArray): ByteArray {
        val signer = Ed25519Signer()
        signer.init(true, privateKey)
        signer.update(data, 0, data.size)
        return signer.generateSignature()
    }

    private fun loadOrCreateEd25519(prefs: SharedPreferences): Ed25519PrivateKeyParameters {
        val stored = prefs.getString("ed25519", null)
        if (stored != null) {
            return Ed25519PrivateKeyParameters(unb64(stored), 0)
        }
        val key = Ed25519PrivateKeyParameters(SecureRandom())
        prefs.edit().putString("ed25519", b64(key.encoded)).apply()
        return key
    }

    private fun loadOrCreatePrivate(prefs: SharedPreferences): X25519PrivateKeyParameters {
        val stored = prefs.getString("x25519", null)
        if (stored != null) {
            return X25519PrivateKeyParameters(unb64(stored), 0)
        }
        val key = X25519PrivateKeyParameters(SecureRandom())
        prefs.edit().putString("x25519", b64(key.encoded)).apply()
        return key
    }

    private fun agree(privateKey: X25519PrivateKeyParameters, remotePublic: ByteArray): ByteArray {
        val agreement = X25519Agreement()
        agreement.init(privateKey)
        val shared = ByteArray(agreement.agreementSize)
        agreement.calculateAgreement(X25519PublicKeyParameters(remotePublic, 0), shared, 0)
        return shared
    }

    private fun hkdf(ikm: ByteArray, salt: ByteArray, info: String, length: Int): ByteArray {
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(ikm, salt, info.toByteArray(Charsets.UTF_8)))
        val out = ByteArray(length)
        hkdf.generateBytes(out, 0, length)
        return out
    }

    private fun computeSas(shared: ByteArray, initiatorNonce: ByteArray, responderNonce: ByteArray): String {
        val salt = initiatorNonce + responderNonce
        val prk = hkdf(shared, salt, "sg-pair-v1", 32)
        val sasBytes = hkdf(prk, salt, "sas", 4)
        val value = ((sasBytes[0].toInt() and 0xff) shl 24) or
            ((sasBytes[1].toInt() and 0xff) shl 16) or
            ((sasBytes[2].toInt() and 0xff) shl 8) or
            (sasBytes[3].toInt() and 0xff)
        val unsigned = value.toLong() and 0xffffffffL
        return "%06d".format(unsigned % 1_000_000L)
    }

    private fun unwrap(
        shared: ByteArray,
        initiatorNonce: ByteArray,
        responderNonce: ByteArray,
        nonce: ByteArray,
        ciphertext: ByteArray,
        tag: ByteArray
    ): ByteArray {
        val salt = initiatorNonce + responderNonce
        val prk = hkdf(shared, salt, "sg-pair-v1", 32)
        val wrapKey = hkdf(prk, salt, "vault-transfer", 32)
        return try {
            VaultCrypto.decrypt(wrapKey, nonce, ciphertext, tag, "vault-transfer|1".toByteArray(Charsets.UTF_8))
        } finally {
            wrapKey.fill(0)
            prk.fill(0)
        }
    }

    private fun open(host: String, port: Int, expectedPin: String?, requirePin: Boolean): SSLSocket {
        val trust = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                if (!requirePin && expectedPin.isNullOrEmpty()) return
                require(!expectedPin.isNullOrEmpty()) { "Missing certificate pin." }
                val pin = MessageDigest.getInstance("SHA-256").digest(chain[0].publicKey.encoded)
                    .joinToString("") { "%02x".format(it) }
                require(pin.equals(expectedPin, ignoreCase = true)) { "Certificate pin mismatch" }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
        val context = SSLContext.getInstance("TLS")
        context.init(null, trust, SecureRandom())
        val socket = context.socketFactory.createSocket(host, port) as SSLSocket
        socket.enabledProtocols = socket.supportedProtocols.filter { it == "TLSv1.2" || it == "TLSv1.3" }.toTypedArray()
        socket.soTimeout = 30_000
        socket.startHandshake()
        return socket
    }

    private fun writeFrame(output: DataOutputStream, json: String) {
        val bytes = json.toByteArray(Charsets.UTF_8)
        require(bytes.size <= MAX_FRAME) { "Frame exceeds 1 MiB." }
        output.writeInt(bytes.size)
        output.write(bytes)
        output.flush()
    }

    private fun readFrame(input: DataInputStream): String {
        val length = input.readInt()
        require(length in 1..MAX_FRAME) { "Invalid frame length." }
        val bytes = ByteArray(length)
        input.readFully(bytes)
        return String(bytes, Charsets.UTF_8)
    }

    private fun b64(data: ByteArray) = Base64.encodeToString(data, Base64.NO_WRAP)
    private fun unb64(data: String) = Base64.decode(data, Base64.NO_WRAP)
}
