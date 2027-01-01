package com.averixor.securegenerator

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.TabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.io.File
import java.util.concurrent.ArrayBlockingQueue
import kotlin.concurrent.thread

class MainActivity : FragmentActivity() {
    private var unlockedState = mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        val app = application as SecureGeneratorApp
        val initialSettings = app.vault.readSettings()
        unlockedState.value = app.resumeSession()
        setContent {
            var theme by remember { mutableStateOf(initialSettings.theme) }
            var language by remember { mutableStateOf(normalizeLanguage(initialSettings.language)) }
            val unlocked by unlockedState
            val s = uiStrings(language)
            val dark = isDarkTheme(this, theme)
            MaterialTheme(colorScheme = if (dark) darkColorScheme() else lightColorScheme()) {
                Surface(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
                    if (!unlocked) {
                        UnlockScreen(
                            s = s,
                            creating = !app.vault.exists(),
                            biometricAvailable = canUseBiometric(),
                            onUnlock = { password, confirm, onError ->
                                thread {
                                    try {
                                        if (!app.vault.exists()) {
                                            require(password.length >= 10) { s.minPassword }
                                            require(password == confirm) { s.mismatch }
                                            app.vault.create(password)
                                        } else {
                                            app.vault.unlock(password)
                                        }
                                        BiometricSessionStore.save(this, app.vault.exportKey(), app.vault.exportKek())
                                        runOnUiThread { unlockedState.value = true }
                                    } catch (ex: Exception) {
                                        runOnUiThread { onError(ex.message ?: ex.javaClass.simpleName) }
                                    }
                                }
                            },
                            onBiometric = { onError ->
                                promptBiometric(
                                    onSuccess = {
                                        try {
                                            val key = BiometricSessionStore.loadKey(this)
                                            val kek = BiometricSessionStore.loadKek(this)
                                            if (key != null) {
                                                app.vault.unlockWithKey(key)
                                                if (kek != null) app.vault.rememberKek(kek)
                                                unlockedState.value = true
                                            } else {
                                                onError(s.biometricNeedPassword)
                                            }
                                        } catch (_: Exception) {
                                            onError(s.biometricNeedPassword)
                                        }
                                    },
                                    onError = onError
                                )
                            }
                        )
                    } else {
                        MainTabs(
                            app = app,
                            s = s,
                            language = language,
                            onLanguage = {
                                language = it
                                app.vault.saveSettings(app.vault.readSettings().copy(language = it))
                            },
                            theme = theme,
                            onTheme = {
                                theme = it
                                app.vault.saveSettings(app.vault.readSettings().copy(theme = it))
                            },
                            onLock = {
                                ClipboardGuard.clearIfOwnedNow(this)
                                app.vault.lock()
                                unlockedState.value = false
                            },
                            activity = this
                        )
                    }
                }
            }
        }
    }

    override fun onPause() {
        (application as SecureGeneratorApp).pauseSession()
        super.onPause()
    }

    override fun onResume() {
        super.onResume()
        unlockedState.value = (application as SecureGeneratorApp).resumeSession()
    }

    private fun canUseBiometric(): Boolean =
        BiometricManager.from(this).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_WEAK) == BiometricManager.BIOMETRIC_SUCCESS

    private fun promptBiometric(onSuccess: () -> Unit, onError: (String) -> Unit) {
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                onSuccess()
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                if (errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON && errorCode != BiometricPrompt.ERROR_USER_CANCELED) {
                    val text = errString.toString()
                    val language = (application as SecureGeneratorApp).vault.readSettings().language
                    onError(if (text.contains("BAD_DECRYPT") || text.contains("Cipher")) uiStrings(language).biometricFailed else text)
                }
            }
        })
        try {
            prompt.authenticate(
                BiometricPrompt.PromptInfo.Builder()
                    .setTitle("Secure Generator")
                    .setNegativeButtonText(uiStrings((application as SecureGeneratorApp).vault.readSettings().language).cancel)
                    .build()
            )
        } catch (_: Exception) {
            onError(uiStrings((application as SecureGeneratorApp).vault.readSettings().language).biometricFailed)
        }
    }
}

@androidx.compose.runtime.Composable
private fun UnlockScreen(
    s: AndroidStrings,
    creating: Boolean,
    biometricAvailable: Boolean,
    onUnlock: (String, String, (String) -> Unit) -> Unit,
    onBiometric: ((String) -> Unit) -> Unit
) {
    var master by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    Column(Modifier.fillMaxSize().padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Secure Generator", style = MaterialTheme.typography.headlineSmall)
        OutlinedTextField(
            value = master,
            onValueChange = { master = it },
            label = { Text(s.masterPassword) },
            visualTransformation = PasswordVisualTransformation(),
            modifier = Modifier.fillMaxWidth()
        )
        if (creating) {
            OutlinedTextField(
                value = confirm,
                onValueChange = { confirm = it },
                label = { Text(s.confirmPassword) },
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth()
            )
        }
        Button(onClick = {
            error = ""
            onUnlock(master, confirm) { error = it }
        }) { Text(if (creating) s.createVault else s.unlock) }
        if (!creating && biometricAvailable) {
            Button(onClick = { onBiometric { error = it } }) { Text(s.biometricUnlock) }
        }
        if (error.isNotBlank()) {
            Text(error, color = MaterialTheme.colorScheme.error)
        }
    }
}

@androidx.compose.runtime.Composable
private fun MainTabs(
    app: SecureGeneratorApp,
    s: AndroidStrings,
    language: String,
    onLanguage: (String) -> Unit,
    theme: String,
    onTheme: (String) -> Unit,
    onLock: () -> Unit,
    activity: MainActivity
) {
    var tab by remember { mutableIntStateOf(0) }
    var menu by remember { mutableStateOf(false) }
    var page by remember { mutableStateOf("") }
    androidx.activity.compose.BackHandler(page.isNotEmpty()) { page = "" }
    Column(Modifier.fillMaxSize()) {
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            if (page.isNotEmpty()) {
                androidx.compose.material3.TextButton(onClick = { page = "" }) { Text("←  " + s.generator) }
            }
            Text(when (page) { "sync" -> s.sync; "settings" -> s.settings; else -> "Secure Generator" },
                modifier = Modifier.weight(1f).padding(horizontal = 16.dp), style = MaterialTheme.typography.titleMedium)
            androidx.compose.foundation.layout.Box {
                androidx.compose.material3.IconButton(onClick = { menu = true }) {
                    Text("⋮", style = MaterialTheme.typography.headlineMedium)
                }
                androidx.compose.material3.DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    androidx.compose.material3.DropdownMenuItem(text = { Text(s.sync) }, onClick = { menu = false; page = "sync" })
                    androidx.compose.material3.DropdownMenuItem(text = { Text(s.settings) }, onClick = { menu = false; page = "settings" })
                    androidx.compose.material3.DropdownMenuItem(text = { Text(s.lock) }, onClick = { menu = false; onLock() })
                }
            }
        }
        when (page) {
            "sync" -> SyncPane(app, s, activity)
            "settings" -> SettingsPane(app, s, language, onLanguage, theme, onTheme, onLock, activity)
            else -> {
                TabRow(selectedTabIndex = tab) {
                    listOf(s.generator, s.history).forEachIndexed { index, label ->
                        Tab(selected = tab == index, onClick = { tab = index }, text = { Text(label) })
                    }
                }
                if (tab == 0) GeneratorPane(app, s, activity) else HistoryPane(app, s, activity)
            }
        }
    }
}

@androidx.compose.runtime.Composable
private fun DifficultyRow(label: String, s: AndroidStrings, level: Difficulty, choose: (Difficulty) -> Unit) {
    Text(label, style = MaterialTheme.typography.titleMedium)
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        Difficulty.values().forEach { option ->
            androidx.compose.material3.FilterChip(
                selected = level == option, onClick = { choose(option) },
                modifier = Modifier.weight(1f), label = { Text(s.levels[option.ordinal]) })
        }
    }
}

@androidx.compose.runtime.Composable
internal fun GeneratorPane(app: SecureGeneratorApp, s: AndroidStrings, activity: android.app.Activity) {
    var login by remember { mutableStateOf(Difficulty.MEDIUM) }
    var password by remember { mutableStateOf(Difficulty.MEDIUM) }
    var result by remember { mutableStateOf<HistoryRecord?>(null) }
    var failed by remember { mutableStateOf(false) }
    val seconds = app.vault.readSettings().clipboardClearSeconds
    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)) {
        DifficultyRow(s.login, s, login) { login = it }
        DifficultyRow(s.password, s, password) { password = it }
        Button(modifier = Modifier.fillMaxWidth(), onClick = {
            failed = false
            result = try {
                app.vault.generate(GenerateMode.PAIR, null, app.words, password.passwordLength, password.password(), login.login())
            } catch (_: Exception) {
                failed = true
                null
            }
        }) { Text(s.generate) }
        if (failed) Text(s.generateFailed, color = MaterialTheme.colorScheme.error)
        result?.let { pair ->
            listOf(s.login to pair.login.orEmpty(), s.password to pair.password.orEmpty()).forEach { (label, value) ->
                OutlinedTextField(value, {}, readOnly = true, label = { Text(label) }, modifier = Modifier.fillMaxWidth())
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Button(modifier = Modifier.weight(1f), onClick = { ClipboardGuard.copy(activity, pair.login.orEmpty(), seconds) }) { Text(s.copyLogin) }
                Button(modifier = Modifier.weight(1f), onClick = { ClipboardGuard.copy(activity, pair.password.orEmpty(), seconds) }) { Text(s.copyPassword) }
            }
            Text(s.saved, style = MaterialTheme.typography.bodySmall)
        }
    }
}

@androidx.compose.runtime.Composable
private fun HistoryPane(app: SecureGeneratorApp, s: AndroidStrings, activity: MainActivity) {
    var query by remember { mutableStateOf("") }
    var items by remember { mutableStateOf<List<HistoryRecord>>(emptyList()) }
    var listNonce by remember { mutableIntStateOf(0) }
    var loading by remember { mutableStateOf(true) }
    var readError by remember { mutableStateOf(false) }
    LaunchedEffect(query, listNonce) {
        loading = true
        var damaged = false
        val result = withContext(Dispatchers.IO) {
            runCatching { app.vault.list(query) { damaged = true } }
        }
        items = result.getOrDefault(emptyList())
        readError = result.isFailure || damaged
        loading = false
    }
    var selectedId by remember { mutableStateOf<String?>(null) }
    var title by remember { mutableStateOf("") }
    var domain by remember { mutableStateOf("") }
    var note by remember { mutableStateOf("") }
    var pendingDelete by remember { mutableStateOf<String?>(null) }
    var status by remember { mutableStateOf("") }
    val clearSeconds = app.vault.readSettings().clipboardClearSeconds
    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        OutlinedTextField(query, { query = it }, label = { Text(s.search) }, modifier = Modifier.fillMaxWidth())
        if (readError && !loading) Text(s.historyError, color = MaterialTheme.colorScheme.error)
        if (loading) {
            androidx.compose.material3.LinearProgressIndicator()
        } else if (items.isEmpty()) {
            if (!readError) Text(s.emptyHistory)
        } else {
            LazyColumn(Modifier.weight(1f)) {
                items(items, key = { it.id }) { record ->
                    Column(Modifier.padding(vertical = 8.dp)) {
                        Text("${record.createdAt} ${record.type} ${record.domain.orEmpty()} ${record.title.orEmpty()}")
                        Text(record.login.orEmpty())
                        var reveal by remember { mutableStateOf(false) }
                        androidx.compose.material3.TextButton(onClick = { reveal = !reveal }) {
                            Text(if (reveal) record.password.orEmpty() else "${s.password}  ••••••••")
                        }
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            Button(onClick = {
                                selectedId = record.id
                                title = record.title.orEmpty()
                                domain = record.domain.orEmpty()
                                note = record.note.orEmpty()
                                status = ""
                            }, modifier = Modifier.weight(1f)) { Text(s.edit) }
                            Button(
                                onClick = { ClipboardGuard.copy(activity, record.login.orEmpty(), clearSeconds) },
                                modifier = Modifier.weight(1f)
                            ) { Text(s.copyLogin) }
                        }
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            Button(
                                onClick = { ClipboardGuard.copy(activity, record.password.orEmpty(), clearSeconds) },
                                modifier = Modifier.weight(1f)
                            ) { Text(s.copyPassword) }
                            Button(onClick = { pendingDelete = record.id }, modifier = Modifier.weight(1f)) { Text(s.delete) }
                        }
                    }
                }
            }
        }
        if (selectedId != null) {
            OutlinedTextField(title, { title = it }, label = { Text(s.title) }, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(domain, { domain = it }, label = { Text(s.domain) }, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(note, { note = it }, label = { Text(s.note) }, modifier = Modifier.fillMaxWidth())
            Button(onClick = {
                try {
                    app.vault.updateMetadata(selectedId!!, domain, title, note)
                    listNonce += 1
                    status = s.saved
                } catch (ex: Exception) {
                    status = ex.message ?: ex.javaClass.simpleName
                }
            }) { Text(s.saveMetadata) }
        }
        if (pendingDelete != null) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = {
                    try {
                        app.vault.delete(pendingDelete!!)
                        if (selectedId == pendingDelete) {
                            selectedId = null
                            title = ""
                            domain = ""
                            note = ""
                        }
                        pendingDelete = null
                        listNonce += 1
                    } catch (ex: Exception) {
                        status = ex.message ?: ex.javaClass.simpleName
                        pendingDelete = null
                    }
                }) { Text(s.confirmDelete) }
                Button(onClick = { pendingDelete = null }) { Text(s.cancel) }
            }
        }
        if (status.isNotBlank()) Text(status)
    }
}

@androidx.compose.runtime.Composable
private fun SyncPane(app: SecureGeneratorApp, s: AndroidStrings, activity: MainActivity) {
    val savedHub = app.vault.readSettings()
    var host by remember { mutableStateOf(savedHub.lastHubHost.ifBlank { "192.168.1.10" }) }
    var port by remember { mutableStateOf(savedHub.lastHubPort.toString()) }
    var token by remember { mutableStateOf("") }
    var status by remember { mutableStateOf(if (LanSyncClient.hasHubPin(app)) s.paired else s.lanOffline) }
    var sas by remember { mutableStateOf("") }
    var pin by remember { mutableStateOf("") }
    var pairingBusy by remember { mutableStateOf(false) }
    val confirmQueue = remember { ArrayBlockingQueue<Boolean>(1) }
    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        OutlinedTextField(host, { host = it }, label = { Text(s.windowsIp) }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(port, { port = it }, label = { Text(s.port) }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(token, { token = it }, label = { Text(s.pairingToken) }, modifier = Modifier.fillMaxWidth())
        Button(
            enabled = !pairingBusy,
            onClick = {
                if (pairingBusy) {
                    return@Button
                }
                status = s.pairing
                sas = ""
                val portNum = port.toIntOrNull()
                if (portNum == null || portNum !in 1..65535) {
                    status = s.invalidPort
                    return@Button
                }
                pairingBusy = true
                app.vault.saveHubEndpoint(host.trim(), portNum)
                thread {
                    val result = LanSyncClient.pairAndSync(app, host.trim(), portNum, token.trim()) { shownSas, shownPin ->
                        activity.runOnUiThread {
                            sas = shownSas
                            pin = shownPin
                            status = "${s.confirmSas} $shownSas / ${s.certificatePin} $shownPin"
                        }
                        confirmQueue.take()
                    }
                    activity.runOnUiThread {
                        status = result
                        sas = ""
                        pairingBusy = false
                        if (app.vault.isUnlocked() && app.vault.hasKek()) {
                            BiometricSessionStore.save(activity, app.vault.exportKey(), app.vault.exportKek())
                        }
                    }
                }
            }
        ) { Text(s.pairAndSync) }
        if (sas.isNotBlank()) {
            Text("SAS: $sas")
            Text("${s.certificatePin}: $pin")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { confirmQueue.offer(true) }) { Text(s.sasMatches) }
                Button(onClick = { confirmQueue.offer(false) }) { Text(s.reject) }
            }
        }
        Button(
            enabled = !pairingBusy,
            onClick = {
                if (pairingBusy) {
                    return@Button
                }
                val portNum = port.toIntOrNull()
                if (portNum == null || portNum !in 1..65535) {
                    status = s.invalidPort
                    return@Button
                }
                app.vault.saveHubEndpoint(host.trim(), portNum)
                thread {
                    val result = LanSyncClient.sync(app, host.trim(), portNum)
                    activity.runOnUiThread { status = result }
                }
            }
        ) { Text(s.syncNow) }
        Text(status)
        Text("${s.unsynced}: ${if (app.vault.isUnlocked()) app.vault.pendingCount() else 0}")
    }
}

@androidx.compose.runtime.Composable
private fun SettingsPane(
    app: SecureGeneratorApp,
    s: AndroidStrings,
    language: String,
    onLanguage: (String) -> Unit,
    theme: String,
    onTheme: (String) -> Unit,
    onLock: () -> Unit,
    activity: MainActivity
) {
    var backupPassword by remember { mutableStateOf("") }
    var backupStatus by remember { mutableStateOf("") }
    val backupFile = File(app.filesDir, "secure-generator.sgbackup")
    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(s.languageLabel)
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Button(onClick = { onLanguage("uk") }) { Text("УК") }
            Button(onClick = { onLanguage("en") }) { Text("EN") }
            Button(onClick = { onLanguage("ru") }) { Text("RU") }
        }
        Text("${s.themeLabel}: $theme")
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Button(onClick = { onTheme("system") }) { Text(s.themeSystem) }
            Button(onClick = { onTheme("light") }) { Text(s.themeLight) }
            Button(onClick = { onTheme("dark") }) { Text(s.themeDark) }
        }
        Button(onClick = onLock) { Text(s.lock) }
        OutlinedTextField(
            value = backupPassword,
            onValueChange = { backupPassword = it },
            label = { Text(s.restorePassword) },
            visualTransformation = PasswordVisualTransformation(),
            modifier = Modifier.fillMaxWidth()
        )
        Button(onClick = {
            backupStatus = s.backupWorking
            thread {
                try {
                    backupFile.writeBytes(app.vault.exportBackup())
                    activity.runOnUiThread { backupStatus = s.backupWritten }
                } catch (ex: Exception) {
                    activity.runOnUiThread { backupStatus = ex.message ?: s.backupFailed }
                }
            }
        }) { Text(s.exportBackup) }
        Button(onClick = {
            backupStatus = s.backupWorking
            val password = backupPassword
            thread {
                try {
                    app.vault.restoreBackup(backupFile.readBytes(), password)
                    activity.runOnUiThread { backupStatus = s.backupRestored }
                } catch (ex: Exception) {
                    activity.runOnUiThread { backupStatus = ex.message ?: s.restoreFailed }
                }
            }
        }) { Text(s.restoreBackup) }
        if (backupStatus.isNotBlank()) Text(backupStatus)
        Text("${s.languageLabel}: $language | v${BuildConfig.VERSION_NAME}")
        Text(s.tileHint)
    }
}
