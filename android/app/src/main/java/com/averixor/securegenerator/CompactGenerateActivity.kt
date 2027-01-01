package com.averixor.securegenerator

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity

class CompactGenerateActivity : FragmentActivity() {
    private var unlocked by mutableStateOf(false)

    override fun onPause() {
        (application as SecureGeneratorApp).pauseSession()
        super.onPause()
    }

    override fun onResume() {
        super.onResume()
        unlocked = (application as SecureGeneratorApp).resumeSession()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        val app = application as SecureGeneratorApp
        unlocked = app.resumeSession()
        val settings = app.vault.readSettings()
        val s = uiStrings(settings.language)
        val dark = isDarkTheme(this, settings.theme)
        setContent {
            var master by remember { mutableStateOf("") }
            var confirm by remember { mutableStateOf("") }
            var status by remember { mutableStateOf("") }
            val creating = !app.vault.exists()
            val canBio = !creating && BiometricManager.from(this).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_WEAK) == BiometricManager.BIOMETRIC_SUCCESS
            MaterialTheme(colorScheme = if (dark) darkColorScheme() else lightColorScheme()) {
                Surface(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
                    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Secure Generator", style = MaterialTheme.typography.headlineSmall)
                        if (!unlocked) {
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
                                try {
                                    if (creating) {
                                        require(master.length >= 10) { s.minPassword }
                                        require(master == confirm) { s.mismatch }
                                        app.vault.create(master)
                                    } else {
                                        app.vault.unlock(master)
                                    }
                                    BiometricSessionStore.save(this@CompactGenerateActivity, app.vault.exportKey(), app.vault.exportKek())
                                    unlocked = true
                                    master = ""
                                    confirm = ""
                                    status = s.unlocked
                                } catch (ex: Exception) {
                                    status = ex.message ?: ex.javaClass.simpleName
                                }
                            }) { Text(if (creating) s.createVault else s.unlock) }
                            if (canBio) {
                                Button(onClick = {
                                    val prompt = BiometricPrompt(
                                        this@CompactGenerateActivity,
                                        ContextCompat.getMainExecutor(this@CompactGenerateActivity),
                                        object : BiometricPrompt.AuthenticationCallback() {
                                            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                                                try {
                                                    val key = BiometricSessionStore.loadKey(this@CompactGenerateActivity)
                                                    val kek = BiometricSessionStore.loadKek(this@CompactGenerateActivity)
                                                    if (key != null) {
                                                        app.vault.unlockWithKey(key)
                                                        if (kek != null) app.vault.rememberKek(kek)
                                                        unlocked = true
                                                        status = s.unlocked
                                                    } else {
                                                        status = s.biometricNeedPassword
                                                    }
                                                } catch (_: Exception) {
                                                    status = s.biometricNeedPassword
                                                }
                                            }

                                            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                                                if (errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON && errorCode != BiometricPrompt.ERROR_USER_CANCELED) {
                                                    val text = errString.toString()
                                                    status = if (text.contains("BAD_DECRYPT") || text.contains("Cipher")) s.biometricFailed else text
                                                }
                                            }
                                        }
                                    )
                                    try {
                                        prompt.authenticate(
                                            BiometricPrompt.PromptInfo.Builder()
                                                .setTitle("Secure Generator")
                                                .setNegativeButtonText(s.cancel)
                                                .build()
                                        )
                                    } catch (_: Exception) {
                                        status = s.biometricFailed
                                    }
                                }) { Text(s.biometricUnlock) }
                            }
                        } else {
                            GeneratorPane(app, s, this@CompactGenerateActivity)
                        }
                        if (!unlocked && status.isNotBlank()) Text(status)
                    }
                }
            }
        }
    }
}
