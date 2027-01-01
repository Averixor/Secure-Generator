# cspell:ignore INSTALLFOLDER HKCU Averixor
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$stage = Join-Path $root "publish\stage"
$outFile = Join-Path $PSScriptRoot "AppFiles.wxs"

if (-not (Test-Path $stage)) {
    throw "Publish stage is missing: $stage"
}

$appProject = Join-Path $root "src\SecureGenerator.App\SecureGenerator.App.csproj"
$versionMatch = Select-String -Path $appProject -Pattern '<Version>([^<]+)</Version>' | Select-Object -First 1
if (-not $versionMatch) {
    throw "SecureGenerator.App.csproj is missing a Version element"
}
$displayVersion = $versionMatch.Matches[0].Groups[1].Value.Trim()
if ($displayVersion -notmatch '^\d+\.\d+\.\d+$') {
    throw "Unexpected application version: $displayVersion"
}

$windowsBase = Join-Path $stage "WindowsBase.dll"
if (-not (Test-Path $windowsBase)) {
    throw "Publish stage is missing WindowsBase.dll"
}
$windowsBaseName = [System.Reflection.AssemblyName]::GetAssemblyName($windowsBase)
if ($windowsBaseName.Version.Major -lt 10 -or (Get-Item $windowsBase).Length -lt 1000000) {
    throw "Publish stage has a stub WindowsBase.dll ($($windowsBaseName.Version), $((Get-Item $windowsBase).Length) bytes). Republish SecureGenerator.App into publish\stage after NativeHost, and do not copy NativeHost output over the WPF runtime files."
}

function Get-StableGuid([string]$text) {
    $md5 = [System.Security.Cryptography.MD5]::Create()
    try {
        $bytes = $md5.ComputeHash([Text.Encoding]::UTF8.GetBytes("SecureGenerator.msi|$text"))
        return ([guid]::new($bytes)).ToString().ToUpperInvariant()
    }
    finally {
        $md5.Dispose()
    }
}

function Get-SafeId([string]$prefix, [string]$text) {
    $guid = (Get-StableGuid $text).Replace("-", "")
    return "$prefix$guid"
}

function ConvertTo-EscapedXml([string]$value) {
    return [System.Security.SecurityElement]::Escape($value)
}

$files = Get-ChildItem -Path $stage -Recurse -File | Sort-Object FullName
if ($files.Count -eq 0) {
    throw "Publish stage is empty: $stage"
}

$directories = New-Object "System.Collections.Generic.HashSet[string]"
foreach ($file in $files) {
    $relativeDir = [System.IO.Path]::GetDirectoryName($file.FullName.Substring($stage.Length).TrimStart("\", "/"))
    while (-not [string]::IsNullOrEmpty($relativeDir)) {
        [void]$directories.Add($relativeDir.Replace("/", "\"))
        $relativeDir = [System.IO.Path]::GetDirectoryName($relativeDir)
    }
}

$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine('<?xml version="1.0" encoding="utf-8"?>')
[void]$sb.AppendLine('<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs">')
[void]$sb.AppendLine('  <Fragment>')
[void]$sb.AppendLine('    <DirectoryRef Id="INSTALLFOLDER">')

function Write-DirectoryTree([System.Text.StringBuilder]$builder, [string]$parentRelative, [int]$indent) {
    $pad = " " * $indent
    $children = $directories | Where-Object {
        $parent = [System.IO.Path]::GetDirectoryName($_)
        if ([string]::IsNullOrEmpty($parentRelative)) {
            [string]::IsNullOrEmpty($parent)
        }
        else {
            $parent -eq $parentRelative
        }
    } | Sort-Object
    foreach ($child in $children) {
        $id = Get-SafeId "dir" $child
        $name = Split-Path $child -Leaf
        [void]$builder.AppendLine("$pad<Directory Id=`"$id`" Name=`"$(ConvertTo-EscapedXml $name)`">")
        Write-DirectoryTree $builder $child ($indent + 2)
        [void]$builder.AppendLine("$pad</Directory>")
    }
}

Write-DirectoryTree $sb "" 6
[void]$sb.AppendLine('    </DirectoryRef>')
[void]$sb.AppendLine('  </Fragment>')
[void]$sb.AppendLine('  <Fragment>')
[void]$sb.AppendLine('    <ComponentGroup Id="AppFiles">')

foreach ($dir in ($directories | Sort-Object)) {
    $id = Get-SafeId "dir" $dir
    $cmp = Get-SafeId "DirectoryComponent" $dir
    $guid = Get-StableGuid "dir|$dir"
    [void]$sb.AppendLine("      <Component Id=`"$cmp`" Directory=`"$id`" Guid=`"$guid`">")
    [void]$sb.AppendLine('        <CreateFolder />')
    [void]$sb.AppendLine("        <RemoveFolder Id=`"rm$id`" On=`"uninstall`" />")
    [void]$sb.AppendLine("        <RegistryValue Root=`"HKCU`" Key=`"Software\Averixor\SecureGenerator\Directories`" Name=`"$(ConvertTo-EscapedXml $dir)`" Type=`"integer`" Value=`"1`" KeyPath=`"yes`" />")
    [void]$sb.AppendLine('      </Component>')
}

$index = 0
foreach ($file in $files) {
    $index++
    $relative = $file.FullName.Substring($stage.Length).TrimStart("\", "/")
    $relativeDir = [System.IO.Path]::GetDirectoryName($relative)
    $directoryId = if ([string]::IsNullOrEmpty($relativeDir)) { "INSTALLFOLDER" } else { Get-SafeId "dir" $relativeDir.Replace("/", "\") }
    $cmp = Get-SafeId "FileComponent" $relative
    $fileId = Get-SafeId "fil" $relative
    $guid = Get-StableGuid "file|$relative"
    $source = ConvertTo-EscapedXml $file.FullName
    [void]$sb.AppendLine("      <Component Id=`"$cmp`" Directory=`"$directoryId`" Guid=`"$guid`">")
    [void]$sb.AppendLine("        <File Id=`"$fileId`" Source=`"$source`" KeyPath=`"no`" />")
    [void]$sb.AppendLine("        <RegistryValue Root=`"HKCU`" Key=`"Software\Averixor\SecureGenerator\Files`" Name=`"$(ConvertTo-EscapedXml $relative.Replace('\','/'))`" Type=`"integer`" Value=`"1`" KeyPath=`"yes`" />")
    if ($relative -eq "SecureGenerator.exe") {
        [void]$sb.AppendLine("        <Shortcut Id=`"StartMenuShortcut`" Directory=`"AppProgramMenu`" Name=`"Secure Generator`" Target=`"[INSTALLFOLDER]SecureGenerator.exe`" WorkingDirectory=`"INSTALLFOLDER`" Advertise=`"no`" />")
        [void]$sb.AppendLine('        <RemoveFolder Id="RemoveAppProgramMenu" Directory="AppProgramMenu" On="uninstall" />')
    }
    [void]$sb.AppendLine('      </Component>')
}

[void]$sb.AppendLine('      <Component Id="InstallRegistry" Directory="INSTALLFOLDER" Guid="' + (Get-StableGuid "registry|install") + '">')
[void]$sb.AppendLine('        <RegistryValue Root="HKCU" Key="Software\Averixor\SecureGenerator" Name="installed" Type="integer" Value="1" KeyPath="yes" />')
[void]$sb.AppendLine('        <RegistryValue Root="HKCU" Key="Software\Microsoft\Windows\CurrentVersion\Uninstall\SecureGenerator" Name="DisplayName" Type="string" Value="Secure Generator" />')
[void]$sb.AppendLine('        <RegistryValue Root="HKCU" Key="Software\Microsoft\Windows\CurrentVersion\Uninstall\SecureGenerator" Name="Publisher" Type="string" Value="Averixor" />')
[void]$sb.AppendLine("        <RegistryValue Root=`"HKCU`" Key=`"Software\Microsoft\Windows\CurrentVersion\Uninstall\SecureGenerator`" Name=`"DisplayVersion`" Type=`"string`" Value=`"$displayVersion`" />")
[void]$sb.AppendLine('        <RegistryValue Root="HKCU" Key="Software\Microsoft\Windows\CurrentVersion\Uninstall\SecureGenerator" Name="InstallLocation" Type="string" Value="[INSTALLFOLDER]" />')
[void]$sb.AppendLine('        <RegistryValue Root="HKCU" Key="Software\Microsoft\Windows\CurrentVersion\Uninstall\SecureGenerator" Name="UninstallString" Type="string" Value="MsiExec.exe /X[ProductCode]" />')
[void]$sb.AppendLine('        <RegistryValue Root="HKCU" Key="Software\Microsoft\Windows\CurrentVersion\Uninstall\SecureGenerator" Name="WindowsInstaller" Type="integer" Value="1" />')
[void]$sb.AppendLine('        <RemoveFolder Id="RemoveInstallFolder" Directory="INSTALLFOLDER" On="uninstall" />')
[void]$sb.AppendLine('      </Component>')
[void]$sb.AppendLine('    </ComponentGroup>')
[void]$sb.AppendLine('  </Fragment>')
[void]$sb.AppendLine('</Wix>')

[System.IO.File]::WriteAllText($outFile, $sb.ToString(), [System.Text.UTF8Encoding]::new($false))
Write-Host "Harvested $($files.Count) files into $outFile"
