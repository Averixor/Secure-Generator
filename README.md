# Secure Generator

Локальний генератор логінів і паролів для Android, Windows і Google Chrome. Google Password Manager лишається основним менеджером паролів. Secure Generator створює значення, одразу записує їх у зашифровану історію і синхронізує пристрої через ПК у локальній мережі.

Інтерфейс трьома мовами: українська (основна), англійська, російська. Невідома мова відкривається українською.

## Версія 1.1.2

Під час першого запуску задайте й підтвердьте майстер-пароль. Для входу у вже створене сховище достатньо його ввести. Обліковий запис у хмарі не потрібен.

- **Генератор**. Виберіть рівень окремо для логіна і пароля. Натисніть «Згенерувати». Програма покаже пару після запису в зашифровану історію.
- **Паролі**. Тут зберігаються створені пари. Відкрийте запис, щоб переглянути чи скопіювати значення.

| Рівень | Логін | Пароль |
| --- | ---: | ---: |
| Легкий | 5 | 5 |
| Середній | 8 | 8 |
| Складний | 10 | 10 |

Кожне значення містить великі та малі латинські літери, цифри й спеціальні знаки. Використовуються всі 94 друковані ASCII-символи без пробілу. Типово обидва рівні середні. Деякі сайти обмежують набір знаків логіна. П’ять символів замало для захисту важливого облікового запису.

На Android налаштування та сполучення відкриваються через ⋮, у Windows через кнопку налаштувань, у Chrome через ⚙.

## Склад

- `android/` — Kotlin + Jetpack Compose, плитка швидких налаштувань
- `windows/` — WPF-застосунок, трей, гаряча клавіша, LAN-хаб, Native Messaging
- `extension/` — Chrome Manifest V3
- `protocol/` — специфікація v1 і тестові вектори
- `docs/` — модель загроз, встановлення, відновлення, звіт перевірок
- `dist/SHA256SUMS.txt` — контрольні суми збірок. Готові APK, MSI і ZIP публікуються в GitHub Releases, бо MSI і Setup ZIP більші за ліміт звичайного git-файлу.

## Швидкий старт

1. Windows: завантажте `SecureGenerator.msi` або `SecureGenerator-windows-setup.zip` з GitHub Releases. Для ZIP розпакуйте архів і запустіть `SecureGenerator.Setup.exe`. Права адміністратора не потрібні.
2. Android: завантажте `SecureGenerator-android.apk` з GitHub Releases і встановіть його. Додайте плитку Secure Generator на панель швидких налаштувань.
3. Chrome: відкрийте `chrome://extensions`, увімкніть режим розробника, завантажте розпаковану теку `extension/dist` або розпакуйте `SecureGenerator-chrome.zip` з GitHub Releases. Прапорець `--load-extension` у Google Chrome розширення не підключає.

Майстер-пароль задається під час першого запуску і не записується на диск у відкритому вигляді.

Перевірка цілісності артефактів: `dist/SHA256SUMS.txt`.

## Синхронізація

1. На Windows відкрийте «Налаштування» → «Синхронізація» і увімкніть LAN-сервер.
2. Натисніть «Почати сполучення» і передайте IP, порт і токен на телефон.
3. Звірте SAS на обох екранах і підтвердіть лише якщо коди збігаються.
4. Windows Firewall може запитати дозвіл на вхідні з’єднання. Правило саме не створюється.

Поки триває одне сполучення, хаб відхиляє паралельну спробу. Якщо ПК вимкнений, клієнти далі генерують і зберігають історію локально.

Chrome на тому самому ПК синхронізується через Native Messaging після встановлення Windows-застосунку.

## Збірка з вихідників

Потрібні .NET SDK 10, Node.js, JDK 17, Android SDK platform 36 і build-tools 36.0.0. Release APK підписується ключем поза репозиторієм: `%LOCALAPPDATA%\SecureGenerator\signing\keystore.properties`.

```powershell
$env:JAVA_HOME = "C:\Program Files\Microsoft\jdk-17.0.21.103-hotspot"
dotnet test windows\tests\SecureGenerator.Core.Tests\SecureGenerator.Core.Tests.csproj -c Release
npm install --prefix extension
npm run build --prefix extension
npm test --prefix extension
cd android
.\gradlew.bat testDebugUnitTest assembleRelease
cd ..
dotnet publish windows\src\SecureGenerator.NativeHost\SecureGenerator.NativeHost.csproj -c Release -r win-x64 --self-contained true -o windows\publish\host
dotnet publish windows\src\SecureGenerator.App\SecureGenerator.App.csproj -c Release -r win-x64 --self-contained true -o windows\publish\stage
Copy-Item windows\publish\host\SecureGenerator.NativeHost.exe, windows\publish\host\SecureGenerator.NativeHost.dll, windows\publish\host\SecureGenerator.NativeHost.deps.json, windows\publish\host\SecureGenerator.NativeHost.runtimeconfig.json windows\publish\stage -Force
dotnet publish windows\src\SecureGenerator.Setup\SecureGenerator.Setup.csproj -c Release -r win-x64 --self-contained true -o windows\publish\setup
dotnet build windows\installer\SecureGenerator.Installer.wixproj -c Release
```

Локальний `NuGet.Config` вказує nuget.org, бо на машині збірки глобальні джерела NuGet порожні. Системний NuGet.Config не змінювався.
