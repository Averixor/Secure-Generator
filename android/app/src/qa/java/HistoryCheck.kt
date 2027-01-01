package com.averixor.securegenerator

import android.app.Instrumentation
import android.content.Intent
import android.content.ClipboardManager
import android.content.ClipData
import android.os.Bundle
import android.view.accessibility.AccessibilityNodeInfo as Node

class HistoryCheck : Instrumentation() {
    private var stage = "start"
    override fun onCreate(arguments: Bundle?) { super.onCreate(arguments); start() }
    private fun tree(n: Node): List<Node> = listOf(n) + (0 until n.childCount).flatMap {
        n.getChild(it)?.let { child -> tree(child) }.orEmpty()
    }
    private fun find(test: (Node) -> Boolean): Node {
        repeat(60) {
            Thread.sleep(250)
            val root = uiAutomation.rootInActiveWindow
            if (root != null && root.packageName == targetContext.packageName)
                tree(root).firstOrNull(test)?.let { return it }
        }
        error("Missing control")
    }
    private fun click(label: String) {
        stage = label
        val n = find { it.text?.toString() == label }
        val rect = android.graphics.Rect()
        n.getBoundsInScreen(rect)
        val down = android.os.SystemClock.uptimeMillis()
        for (action in listOf(0, 1)) {
            val event = android.view.MotionEvent.obtain(down, android.os.SystemClock.uptimeMillis(),
                action, rect.exactCenterX(), rect.exactCenterY(), 0)
            event.source = android.view.InputDevice.SOURCE_TOUCHSCREEN
            check(uiAutomation.injectInputEvent(event, true))
            event.recycle()
            Thread.sleep(80)
        }
        Thread.sleep(1050)
    }
    private fun fill(index: Int, value: String) {
        stage = "field $index after $stage"
        val n = (1..60).firstNotNullOfOrNull {
            Thread.sleep(250)
            uiAutomation.rootInActiveWindow?.let { root -> tree(root).filter { it.isEditable }.getOrNull(index) }
        } ?: error("field unavailable")
        check(n.performAction(Node.ACTION_SET_TEXT, Bundle().apply {
            putCharSequence(Node.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, value)
        }))
        Thread.sleep(450)
    }
    override fun onStart() {
        try {
            check(targetContext.packageName == "com.averixor.securegenerator.qa")
            val activity = startActivitySync(Intent(targetContext, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            val app = activity.application as SecureGeneratorApp
            val s = uiStrings(app.vault.readSettings().language)
            val creating = !app.vault.exists()
            fill(0,"385726495018")
            if (creating) fill(1,"385726495018")
            click(if (creating) s.createVault else s.unlock)
            click(s.levels[2])
            click(s.generate)
            click(s.history)
            stage = "history loaded"
            find { it.text?.toString() == s.edit }
            click(s.edit)
            find { it.text?.toString() == s.saveMetadata }
            val marker = "QaTitle" + System.currentTimeMillis()
            fill(1,marker)
            click(s.saveMetadata)
            stage = "saved title"
            find { it.text?.contains(marker) == true }
            val edited = app.vault.list(marker).single().id
            click(s.generator)
            click(s.history)
            find { it.text?.contains(marker) == true }
            click(s.delete)
            click(s.confirmDelete)
            stage = "delete"
            for (attempt in 1..20) {
                if (app.vault.list("").none { it.id == edited }) break
                Thread.sleep(300)
            }
            check(app.vault.list("").none { it.id == edited })
            stage = "clipboard"
            val cb = activity.getSystemService(ClipboardManager::class.java)
            if (!android.os.Build.MODEL.startsWith("sdk_gphone") && cb.hasPrimaryClip()) {
                finish(1, Bundle().apply { putString("failed","clipboard already occupied, test skipped") })
                return
            }
            fun copy(value: String) = runOnMainSync { ClipboardGuard.copy(activity,value,30) }
            copy("test-a")
            copy("test-b")
            check(cb.primaryClip?.getItemAt(0)?.text.toString()=="test-b")
            val initial = cb.primaryClipDescription?.label?.toString()
            val tagged = initial?.startsWith("secure-generator-") == true
            Thread.sleep(1500)
            val kept = initial == cb.primaryClipDescription?.label?.toString()
            Thread.sleep(30000)
            waitForIdleSync()
            val cleared = !cb.hasPrimaryClip()
            val stillOwned = initial == cb.primaryClipDescription?.label?.toString()
            val unchanged = cb.primaryClip?.getItemAt(0)?.text?.toString() == "test-b"
            sendStatus(0, Bundle().apply { putString("check","tagged=$tagged kept=$kept cleared=$cleared stillOwned=$stillOwned unchanged=$unchanged focus=${activity.hasWindowFocus()}") })
            stage = "replacement"
            copy("test-c")
            cb.setPrimaryClip(ClipData.newPlainText("external-test","test-c"))
            Thread.sleep(31500)
            val survived = cb.primaryClip?.getItemAt(0)?.text?.toString()=="test-c"
            sendStatus(0, Bundle().apply { putString("foreign","survived=$survived") })
            check(survived && cleared)
            finish(-1, Bundle().apply { putString("result","PASS history, edit, delete, 30s clear and replacement") })
        } catch(e: Throwable) {
            finish(1, Bundle().apply { putString("failed",stage+" "+e.javaClass.simpleName+" "+e.stackTrace.firstOrNull()?.lineNumber) })
        }
    }
}
