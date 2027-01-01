$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Write-Host "Windows Core tests"
dotnet test "windows\tests\SecureGenerator.Core.Tests\SecureGenerator.Core.Tests.csproj" -c Release --nologo
if ($LASTEXITCODE -ne 0) { throw "Windows tests failed" }

Write-Host "Chrome extension build and tests"
npm install --prefix extension
npm run build --prefix extension
npm test --prefix extension
if ($LASTEXITCODE -ne 0) { throw "Extension tests failed" }

Write-Host "Android unit tests"
$env:JAVA_HOME = "C:\Program Files\Microsoft\jdk-17.0.21.103-hotspot"
Push-Location android
.\gradlew.bat testDebugUnitTest --offline
if ($LASTEXITCODE -ne 0) {
    .\gradlew.bat testDebugUnitTest
}
Pop-Location
if ($LASTEXITCODE -ne 0) { throw "Android tests failed" }

Write-Host "All platform vector tests passed"
