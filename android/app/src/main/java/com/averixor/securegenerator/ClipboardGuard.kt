package com.averixor.securegenerator

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle

object ClipboardGuard {
    private const val LABEL = "secure-generator"
    private val handler = Handler(Looper.getMainLooper())
    private var pending: Runnable? = null
    private var lastCopied: String? = null
    private var owner: String? = null

    fun copy(context: Context, value: String, clearAfterSeconds: Int) {
        if (value.isEmpty()) return
        val appContext = context.applicationContext
        val clipboard = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val marker = "$LABEL-${java.util.UUID.randomUUID()}"
        val clip = ClipData.newPlainText(marker, value)
        if (Build.VERSION.SDK_INT >= 33) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clipboard.setPrimaryClip(clip)
        lastCopied = value
        owner = marker
        pending?.let { handler.removeCallbacks(it) }
        val expected = value
        val task = Runnable {
            clearIfOwned(appContext, expected)
        }
        pending = task
        handler.postDelayed(task, clearAfterSeconds.coerceAtLeast(5) * 1000L)
    }

    fun clearIfOwnedNow(context: Context) {
        pending?.let { handler.removeCallbacks(it) }
        pending = null
        val expected = lastCopied
        if (owner != null && expected != null) {
            clearIfOwned(context.applicationContext, expected)
        }
    }

    private fun clearIfOwned(context: Context, expected: String) {
        try {
            val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clip = clipboard.primaryClip
            if (clip == null || clip.itemCount != 1) {
                return
            }
            val label = clip.description?.label?.toString()
            val current = clip.getItemAt(0)?.text?.toString()
            if (owner != null && label == owner && current == expected) {
                if (Build.VERSION.SDK_INT >= 28) {
                    clipboard.clearPrimaryClip()
                } else {
                    clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
                }
            }
        } catch (_: SecurityException) {
            // Android blocks background clipboard reads; leave foreign content untouched.
        } finally {
            if (lastCopied == expected) {
                lastCopied = null
                owner = null
                pending = null
            }
        }
    }
}
