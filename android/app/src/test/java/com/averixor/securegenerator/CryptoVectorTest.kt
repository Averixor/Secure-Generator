package com.averixor.securegenerator

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class CryptoVectorTest {
    @Test
    fun allLevels() {
        val generator = CredentialGenerator(emptyList())
        val sizes = listOf(5, 8, 10)
        for (l in Difficulty.values()) for (p in Difficulty.values()) {
            val (login, password) = generator.generate(GenerateMode.PAIR, p.password(), l.login())
            assertEquals(sizes[l.ordinal], login!!.length)
            assertEquals(sizes[p.ordinal], password!!.length)
            for (value in listOf(login, password)) {
                assertTrue(value.any { it.isLowerCase() } && value.any { it.isUpperCase() })
                assertTrue(value.any { it.isDigit() } && value.any { !it.isLetterOrDigit() })
            }
        }
    }

    @Test
    fun passwordConstraints() {
        val words = File("../../protocol/wordlists/english.txt").readLines().filter { it.isNotBlank() }
        val generator = CredentialGenerator(words)
        val password = generator.generatePassword(PasswordOptions())
        assertEquals(20, password.length)
        var failed = false
        try {
            generator.generatePassword(PasswordOptions(length = 4, minUpper = 2, minLower = 2, minDigits = 2, minSymbols = 2))
        } catch (_: GeneratorException) {
            failed = true
        }
        assertTrue(failed)
    }

    @Test
    fun opensWindowsEnvelope() {
        val json = File("../../protocol/vectors/crypto-v1.json").readText()
        val envelopeHex = Regex("\"envelopeHex\": \"([0-9a-f]+)\"").find(json)!!.groupValues[1]
        val keyHex = Regex("\"vaultKeyHex\": \"([0-9a-f]+)\"").find(json)!!.groupValues[1]
        val record = VaultCrypto.open(hex(keyHex), hex(envelopeHex))
        assertEquals("maple.river42", record.login)
        assertEquals("Vector-Pass-9!", record.password)
        assertEquals("example.test", record.domain)
    }

    @Test
    fun argon2Vector() {
        val kek = VaultCrypto.deriveKek(
            "vector-master-password",
            hex("000102030405060708090a0b0c0d0e0f"),
            8192,
            1,
            1
        )
        assertEquals("430dd2b925ae6efa82196827fba2e134dff677186fa3aef5ab54d6eae093e574", kek.joinToString("") { "%02x".format(it) })
        val production = VaultCrypto.deriveKek(
            "vector-master-password",
            hex("000102030405060708090a0b0c0d0e0f"),
            65536,
            3,
            1
        )
        assertEquals("f776163b37027e57db36983688b3773a4b4c50c2a08545c55c1bf920746a1808", production.joinToString("") { "%02x".format(it) })
    }

    @Test
    fun rejectsTamperedEnvelopeAndDeterministicConflict() {
        val json = File("../../protocol/vectors/crypto-v1.json").readText()
        val envelopeHex = Regex("\"envelopeHex\": \"([0-9a-f]+)\"").find(json)!!.groupValues[1]
        val keyHex = Regex("\"vaultKeyHex\": \"([0-9a-f]+)\"").find(json)!!.groupValues[1]
        val badReserved = hex(envelopeHex)
        badReserved[6] = 1
        var failed = false
        try {
            VaultCrypto.open(hex(keyHex), badReserved)
        } catch (_: IllegalArgumentException) {
            failed = true
        }
        assertTrue(failed)

        val c1 = VaultCrypto.deterministicConflictId("11111111-1111-4111-8111-111111111111", "abcd")
        val c2 = VaultCrypto.deterministicConflictId("11111111-1111-4111-8111-111111111111", "ABCD")
        assertEquals(c1, c2)
    }

    private fun hex(value: String): ByteArray =
        value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
