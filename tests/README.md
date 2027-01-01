# Cross-platform checks

Shared crypto and generator vectors live in `protocol/vectors/`.

Each platform opens the same Windows-produced envelope and Argon2id test vector:

- Windows: `windows/tests/SecureGenerator.Core.Tests`
- Android: `android/app/src/test/java/com/averixor/securegenerator/CryptoVectorTest.kt`
- Chrome: `extension/tests/run.mjs`

`tests/run-all.ps1` runs those suites plus the Windows LAN pairing/sync test, conflict test, backup restore, lock, and clipboard ownership policy.

Shared vectors stay frozen during a normal test run. Set `SG_WRITE_VECTORS=1` only when regenerating `protocol/vectors`.

## Android 1.1.1

Окремий емулятор emulator-5554, тестовий буфер без особистих даних. Параметр isolatedTest додає суфікс .qa і тестову інструментацію тільки до debug. Не встановлюйте цю тестову збірку на особистий телефон.

```powershell
cd android
.\gradlew.bat -PisolatedTest assembleDebug
adb -s emulator-5554 install -r app/build/outputs/apk/debug/app-debug.apk
cd ..
python tests/android-history.py
```

## Live 1.1.2

Use a dedicated Android QA build with synthetic data. Keep the desktop application closed to avoid sharing its named pipe. The test starts a temporary Windows vault and binds the production TLS handler to loopback only. Chrome must already have the registered Native Messaging host. The default Android target is emulator-5554. For a separately authorized USB test, set SG_USB_QA to the serial of the device with the QA package. The test maps a temporary adb reverse port and removes its own mapping in finally. No firewall rule is needed.

```powershell
$env:SG_LIVE_ROOT = $PWD.Path
dotnet test windows/tests/SecureGenerator.Core.Tests -c Release --filter FullyQualifiedName~LiveSyncTests
Remove-Item Env:SG_LIVE_ROOT
```

Without SG_LIVE_ROOT the live test is skipped. Android confirmation uses the app callback and verifies the hub pin. The test checks pairing rejection, creation, edits, deletion, repeated delivery, parallel changes, a stopped listener, process restarts and revocation. This does not test manual comparison of the two displays.

DeviceCheck tests restore in an isolated folder, preferences, timeout and foreground clipboard ownership. It skips writing if the clipboard is occupied. Only use synthetic data in the QA package.
