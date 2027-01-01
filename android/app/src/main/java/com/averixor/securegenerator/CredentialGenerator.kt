package com.averixor.securegenerator

enum class GenerateMode { LOGIN, PASSWORD, PAIR }
enum class PasswordKind { CHARACTERS, PIN, PASSPHRASE }
enum class LoginKind { WORDS, ALNUM, CUSTOM, MIXED }

data class PasswordOptions(
    val kind: PasswordKind = PasswordKind.CHARACTERS,
    val length: Int = 20,
    val upper: Boolean = true,
    val lower: Boolean = true,
    val digits: Boolean = true,
    val symbols: Boolean = true,
    val excludeAmbiguous: Boolean = true,
    val minUpper: Int = 1,
    val minLower: Int = 1,
    val minDigits: Int = 1,
    val minSymbols: Int = 1,
    val symbolSet: String = "!@#$%^&*()-_=+[]{};:,.?/",
    val pinLength: Int = 6,
    val wordCount: Int = 6,
    val wordSeparator: String = "-",
    val passphraseAddNumber: Boolean = true,
    val passphraseAddSymbol: Boolean = false
)

data class LoginOptions(
    val kind: LoginKind = LoginKind.WORDS,
    val length: Int = 12,
    val wordCount: Int = 2,
    val wordSeparator: String = ".",
    val appendDigits: Boolean = true,
    val digitCount: Int = 2,
    val lower: Boolean = true,
    val upper: Boolean = false,
    val digits: Boolean = true,
    val customCharset: String = "abcdefghijklmnopqrstuvwxyz0123456789",
    val prefix: String = "",
    val suffix: String = ""
)

class GeneratorException(message: String) : Exception(message)

class CredentialGenerator(private val words: List<String>) {
    fun generate(mode: GenerateMode, password: PasswordOptions, login: LoginOptions): Pair<String?, String?> {
        return when (mode) {
            GenerateMode.LOGIN -> generateLogin(login) to null
            GenerateMode.PASSWORD -> null to generatePassword(password)
            GenerateMode.PAIR -> generateLogin(login) to generatePassword(password)
        }
    }

    fun generatePassword(options: PasswordOptions): String = when (options.kind) {
        PasswordKind.CHARACTERS -> characterPassword(options)
        PasswordKind.PIN -> pin(options.pinLength)
        PasswordKind.PASSPHRASE -> passphrase(options)
    }

    fun generateLogin(options: LoginOptions): String {
        val core = when (options.kind) {
            LoginKind.MIXED -> characterPassword(mixedOptions(options.length))
            LoginKind.WORDS -> wordLogin(options)
            LoginKind.ALNUM -> charsetLogin(options.length, alnum(options))
            LoginKind.CUSTOM -> charsetLogin(options.length, options.customCharset.toList().distinct())
        }
        val login = options.prefix + core + options.suffix
        if (login.length !in 1..128) throw GeneratorException("Login length after prefix and suffix must be between 1 and 128.")
        return login
    }

    private fun characterPassword(options: PasswordOptions): String {
        if (options.length !in 4..256) throw GeneratorException("Password length must be between 4 and 256.")
        data class CharClass(val alphabet: List<Char>, val minimum: Int, val name: String)
        val classes = mutableListOf<CharClass>()
        if (options.upper) classes += CharClass(filter("ABCDEFGHIJKLMNOPQRSTUVWXYZ", options.excludeAmbiguous), options.minUpper, "uppercase")
        if (options.lower) classes += CharClass(filter("abcdefghijklmnopqrstuvwxyz", options.excludeAmbiguous), options.minLower, "lowercase")
        if (options.digits) classes += CharClass(filter("0123456789", options.excludeAmbiguous), options.minDigits, "digits")
        if (options.symbols) classes += CharClass(filter(options.symbolSet, options.excludeAmbiguous), options.minSymbols, "symbols")
        if (classes.isEmpty()) throw GeneratorException("Select at least one password character class.")
        classes.forEach {
            if (it.alphabet.isEmpty()) throw GeneratorException("Character class '${it.name}' is empty after filters.")
            if (it.minimum < 0) throw GeneratorException("Minimum for '${it.name}' cannot be negative.")
        }
        val required = classes.sumOf { it.minimum }
        if (required > options.length) throw GeneratorException("Minimum character counts exceed password length.")
        val chars = mutableListOf<Char>()
        classes.forEach { item -> repeat(item.minimum) { chars += Csprng.pick(item.alphabet) } }
        val union = classes.flatMap { it.alphabet }.distinct()
        while (chars.size < options.length) chars += Csprng.pick(union)
        Csprng.shuffle(chars)
        val password = chars.joinToString("")
        classes.forEach { item ->
            if (password.count { it in item.alphabet } < item.minimum) {
                throw GeneratorException("Generated password failed constraint verification.")
            }
        }
        return password
    }

    private fun pin(length: Int): String {
        if (length !in 4..32) throw GeneratorException("PIN length must be between 4 and 32.")
        val digits = "0123456789"
        return buildString { repeat(length) { append(digits[Csprng.uniform(10)]) } }
    }

    private fun passphrase(options: PasswordOptions): String {
        if (options.wordCount !in 3..12) throw GeneratorException("Passphrase word count must be between 3 and 12.")
        var phrase = (1..options.wordCount).joinToString(options.wordSeparator) { Csprng.pick(words) }
        if (options.passphraseAddNumber) phrase += Csprng.uniform(10).toString()
        if (options.passphraseAddSymbol) phrase += Csprng.pick("!@#$%^&*".toList())
        return phrase
    }

    private fun wordLogin(options: LoginOptions): String {
        if (options.wordCount !in 1..6) throw GeneratorException("Login word count must be between 1 and 6.")
        var login = (1..options.wordCount).joinToString(options.wordSeparator) { Csprng.pick(words) }
        if (options.appendDigits) {
            if (options.digitCount !in 1..8) throw GeneratorException("Login digit count must be between 1 and 8.")
            repeat(options.digitCount) { login += Csprng.uniform(10).toString() }
        }
        return login
    }

    private fun charsetLogin(length: Int, alphabet: List<Char>): String {
        if (length !in 1..64) throw GeneratorException("Login core length must be between 1 and 64.")
        if (alphabet.isEmpty()) throw GeneratorException("Login character set is empty.")
        return CharArray(length) { Csprng.pick(alphabet) }.concatToString()
    }

    private fun alnum(options: LoginOptions): List<Char> {
        val chars = mutableListOf<Char>()
        if (options.lower) chars += "abcdefghijklmnopqrstuvwxyz".toList()
        if (options.upper) chars += "ABCDEFGHIJKLMNOPQRSTUVWXYZ".toList()
        if (options.digits) chars += "0123456789".toList()
        return chars.distinct()
    }

    private fun filter(source: String, excludeAmbiguous: Boolean): List<Char> {
        val chars = source.toList().distinct()
        return if (excludeAmbiguous) chars.filter { it !in "O0Il1|" } else chars
    }
}

private fun mixedOptions(size: Int) = PasswordOptions(length = size, excludeAmbiguous = false,
    symbolSet = ('!'..'~').filterNot { it.isLetterOrDigit() }.joinToString(""))

enum class Difficulty(val passwordLength: Int) {
    SIMPLE(5), MEDIUM(8), COMPLEX(10);

    fun login() = LoginOptions(kind = LoginKind.MIXED, length = passwordLength)
    fun password() = mixedOptions(passwordLength)
}
