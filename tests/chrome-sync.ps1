param([string]$RunId,[string]$Phase,[string]$Expected)
$ErrorActionPreference='Stop'
$p=Join-Path $env:TEMP ("sg-live-"+[guid]::NewGuid())
$chrome=Start-Process -PassThru -WindowStyle Hidden -FilePath 'C:\Program Files\Google\Chrome\Application\chrome.exe' -ArgumentList "--headless=new --user-data-dir=`"$p`" --remote-debugging-port=0 --enable-unsafe-extension-debugging --no-first-run --disable-sync about:blank"
try {
  for($i=0;$i -lt 60 -and !(Test-Path "$p/DevToolsActivePort");$i++){Start-Sleep -Milliseconds 250}
  $env:SG_CHROME_PORT=Get-Content "$p/DevToolsActivePort" -First 1
  node "$PSScriptRoot/chrome-sync.mjs" $RunId $Phase $Expected
  if($LASTEXITCODE){throw 'Chrome failed'}
} finally {
  if(!$chrome.WaitForExit(5000)){$chrome.Kill()}
}
