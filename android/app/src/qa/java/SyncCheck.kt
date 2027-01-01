package com.averixor.securegenerator

import android.app.Instrumentation
import android.os.Bundle

/** Runs only in the isolated QA build, using emulator loopback. */
class SyncCheck : Instrumentation() {
    private lateinit var args: Bundle
    override fun onCreate(arguments: Bundle) {
        super.onCreate(arguments)
        args = arguments
        start()
    }
    override fun onStart() {
        var stage = "unlock"
        try {
            check(targetContext.packageName == "com.averixor.securegenerator.qa")
            waitForIdleSync()
            val app = targetContext.applicationContext as SecureGeneratorApp
            val vault = app.vault
            if (vault.exists()) vault.unlock("385726495018") else vault.create("385726495018")
            val host = if (args.getString("usb") == "true") "127.0.0.1" else "10.0.2.2"
            val port = args.getString("port")!!.toInt()
            val run = args.getString("run")!!
            val strings = uiStrings(vault.readSettings().language)
            fun sync() = LanSyncClient.sync(app, host, port).startsWith(strings.syncDone)
            fun generate(tag: String) = vault.generate(GenerateMode.PAIR, run + tag, app.words, 8,
                Difficulty.MEDIUM.password(), Difficulty.COMPLEX.login())
            fun find(tag: String) = vault.list(run).single { it.domain == run + tag }
            val action = args.getString("action")
            stage = action!!
            when (action) {
                "reject", "pair" -> {
                    var matched = false
                    val response = LanSyncClient.pairAndSync(app, host, port, args.getString("token")!!) { sas, pin ->
                        matched = sas.isNotBlank() && pin.equals(args.getString("pin"), true)
                        matched && action == "pair"
                    }
                    check(matched)
                    if (action == "reject") check(response == strings.pairingCancelled)
                    else {
                        check(response.contains(strings.syncDone))
                        check(find("win").password?.length == 5)
                        generate("android")
                        check(sync())
                    }
                }
                "offline" -> {
                    val edited = find("android")
                    vault.updateMetadata(edited.id, edited.domain, "android-edit", null)
                    vault.markSynced(mapOf(edited.id to edited.version))
                    check(edited.id in vault.pendingIds())
                    val conflict = find("race")
                    vault.updateMetadata(conflict.id, conflict.domain, "mobile-version", null)
                    val deleted = find("removed")
                    vault.updateMetadata(deleted.id, deleted.domain, "stale-edit", null)
                    generate("queued")
                    check(!sync() && vault.pendingCount() >= 2)
                }
                "resume" -> {
                    check(vault.pendingCount() >= 2)
                    check(sync() && sync() && vault.pendingCount() == 0)
                    check(find("win").title == "win-edit")
                    check(find("chrome").title == "chrome-edit")
                    stage = "conflict"
                    val copies = vault.list(run).filter { it.domain == run+"race" }
                    check(copies.size == 2 && copies.map { it.title }.toSet() == setOf("desktop-version","mobile-version"))
                    stage = "stale"
                    check(vault.list(run).none { it.domain == run+"removed" })
                    vault.delete(find("queued").id)
                    check(sync())
                }
                "verify" -> {
                    check(sync())
                    check(vault.list(run).none { it.domain == run+"chrome" || it.domain == run+"win" })
                }
                "revoked" -> {
                    generate("refused")
                    check(!sync() && vault.pendingCount() > 0)
                }
                else -> error("Unknown action")
            }
            finish(-1,Bundle().apply { putString("result","PASS") })
        } catch (e: Throwable) {
            finish(1, Bundle().apply { putString("failed",stage+" "+e.javaClass.simpleName+" "+e.stackTrace.firstOrNull()?.lineNumber) })
        }
    }
}

