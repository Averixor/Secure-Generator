package com.averixor.securegenerator

import android.app.Instrumentation
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContextWrapper
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import java.io.File
import java.util.UUID

class DeviceCheck : Instrumentation() {
    private var replaceClip = false
    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        replaceClip = arguments?.getString("replaceClip") == "yes"
        start()
    }
    override fun onStart() {
        var stage = "start"
        try {
            waitForIdleSync()
            check(targetContext.packageName == "com.averixor.securegenerator.qa")
            val app = targetContext.applicationContext as SecureGeneratorApp
            val source = app.vault
            val password = "385726495018"
            if (source.exists()) source.unlock(password) else source.create(password)
            stage = "generate"
            for (l in Difficulty.values()) for (p in Difficulty.values()) {
                val result = source.generate(GenerateMode.PAIR, "qa.invalid", app.words,
                    p.passwordLength, p.password(), l.login())
                check(result.login?.length == l.passwordLength && result.password?.length == p.passwordLength)
            }
            stage = "backup"
            val copy = source.exportBackup()
            val ids = source.list("").map { it.id }.toSet()
            val temp = File(app.filesDir, UUID.randomUUID().toString())
            val restored = VaultRepository(object : ContextWrapper(app) {
                override fun getFilesDir(): File = temp
            })
            check(runCatching { restored.restoreBackup(copy,"wrong-password") }.isFailure)
            check(!restored.exists())
            val bad = copy.copyOf()
            bad[bad.lastIndex] = (bad.last().toInt() xor 1).toByte()
            check(runCatching { restored.restoreBackup(bad,password) }.isFailure)
            check(!restored.exists())
            restored.restoreBackup(copy,password)
            restored.lock()
            restored.unlock(password)
            check(restored.list("").map { it.id }.toSet() == ids)
            sendStatus(0,Bundle().apply { putString("backup","PASS 9 pairs, wrong password, damaged, restore, relock") })
            stage = "session"
            val original = source.readSettings()
            for (language in listOf("uk","en","ru")) for (theme in listOf("light","dark")) {
                source.saveSettings(original.copy(language=language,theme=theme))
                val prefs = source.readSettings()
                check(prefs.language == language && isDarkTheme(app, prefs.theme) == (theme == "dark"))
                check(uiStrings(language).levels.size == 3)
            }
            source.saveSettings(original.copy(autoLockSeconds=30))
            runOnMainSync { app.pauseSession() }
            Thread.sleep(31000)
            val compact = startActivitySync(Intent(targetContext,CompactGenerateActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            check(!source.isUnlocked())
            runOnMainSync { compact.finish() }
            waitForIdleSync()
            source.unlock(password)
            source.saveSettings(original)
            sendStatus(0,Bundle().apply { putString("session","PASS compact timeout + master fallback, theme and locale preferences") })
            stage = "focus"
            val activity = startActivitySync(Intent(targetContext,MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            runOnMainSync { activity.window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON) }
            Thread.sleep(1800)
            check(activity.hasWindowFocus())
            val cb = activity.getSystemService(ClipboardManager::class.java)
            stage = "clipboard occupied"
            check(replaceClip || !cb.hasPrimaryClip())
            fun copyTest(value: String) = runOnMainSync { ClipboardGuard.copy(activity, value, 30) }
            stage = "copy"
            copyTest("QA-A")
            copyTest("QA-B")
            check(cb.primaryClip?.getItemAt(0)?.text?.toString() == "QA-B")
            val tagged = cb.primaryClipDescription?.label?.startsWith("secure-generator-")==true
            Thread.sleep(31500)
            val clear = !cb.hasPrimaryClip()
            sendStatus(0,Bundle().apply { putString("clipboard","tagged=$tagged clear=$clear focus=${activity.hasWindowFocus()}") })
            stage = "replacement"
            check(clear && activity.hasWindowFocus())
            copyTest("QA-C")
            cb.setPrimaryClip(ClipData.newPlainText("QA-external","QA-C"))
            Thread.sleep(31500)
            check(cb.primaryClip?.getItemAt(0)?.text?.toString()=="QA-C")
            check(cb.primaryClipDescription?.label?.toString()=="QA-external")
            finish(-1,Bundle().apply { putString("result","PASS replacement preserved") })
        } catch(e: Throwable) {
            finish(1, Bundle().apply { putString("failed",stage+" "+e.javaClass.simpleName+" "+e.stackTrace.firstOrNull()?.lineNumber) })
        }
    }
}
