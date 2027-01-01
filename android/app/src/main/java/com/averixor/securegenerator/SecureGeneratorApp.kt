package com.averixor.securegenerator

import android.app.Application

class SecureGeneratorApp : Application() {
    lateinit var vault: VaultRepository
        private set
    lateinit var words: List<String>
        private set

    // Both entry points share the background deadline, including tile launches.
    private var pausedAt: Long? = null

    fun pauseSession() {
        pausedAt = android.os.SystemClock.elapsedRealtime()
    }

    fun resumeSession(): Boolean {
        val start = pausedAt
        pausedAt = null
        if (start != null && vault.isUnlocked() &&
            android.os.SystemClock.elapsedRealtime() - start >= vault.readSettings().autoLockSeconds * 1000L) {
            ClipboardGuard.clearIfOwnedNow(this)
            vault.lock()
        }
        return vault.isUnlocked()
    }

    override fun onCreate() {
        super.onCreate()
        vault = VaultRepository(this)
        words = assets.open("english.txt").bufferedReader().readLines().map { it.trim() }.filter { it.isNotEmpty() }
    }
}
