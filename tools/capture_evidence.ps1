param([int]$Port = 9876)
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$pythonPath = Join-Path $projectRoot '.venv\Scripts\python.exe'
$captureRoot = Join-Path $projectRoot 'output\playwright'
$photoFolderName = ([string][char]0xC0AC) + ([string][char]0xC9C4)
$photoRoot = Join-Path $projectRoot $photoFolderName
New-Item -ItemType Directory -Force -Path $captureRoot, $photoRoot | Out-Null
Get-Command npx.cmd -ErrorAction Stop | Out-Null
$server = Start-Process -FilePath $pythonPath -ArgumentList @('-m', 'http.server', $Port, '--bind', '127.0.0.1') -WorkingDirectory $projectRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $captureRoot 'server.log') -RedirectStandardError (Join-Path $captureRoot 'server-error.log')
$locationPushed = $false
function Invoke-Browser {
    & npx.cmd --yes --package '@playwright/cli' playwright-cli --session=pyvulnscan @args
    if ($LASTEXITCODE -ne 0) { throw 'Playwright command failed' }
}
try {
    Start-Sleep -Milliseconds 800
    if ($server.HasExited) { throw "Local capture server failed to start on port $Port" }
    Push-Location $projectRoot
    $locationPushed = $true
    Invoke-Browser open "http://127.0.0.1:$Port/reports/vulnerable.html"
    Invoke-Browser resize 1440 1100
    $shots = @(
        @('reports/vulnerable.html', '01-vulnerable-report'),
        @('reports/safe.html', '02-safe-report'),
        @('output/playwright/vulnerable-console.html', '03-cli-result'),
        @('output/playwright/architecture.html', '04-architecture'),
        @('output/playwright/xss_scanner-source.html', '05-xss-code'),
        @('output/playwright/sqli_scanner-source.html', '06-sqli-code'),
        @('output/playwright/crawler-source.html', '07-crawler-code'),
        @('output/playwright/requester-source.html', '08-requester-code'),
        @('output/playwright/tests.html', '09-tests'),
        @('output/playwright/json.html', '10-json-report')
    )
    if (Test-Path -LiteralPath (Join-Path $projectRoot 'reports\dvwa-xss.html')) {
        $shots += ,@('reports/dvwa-xss.html', '11-dvwa-xss')
        $shots += ,@('reports/dvwa-sqli.html', '12-dvwa-sqli')
    }
    foreach ($shot in $shots) {
        Invoke-Browser goto "http://127.0.0.1:$Port/$($shot[0])"
        $destination = Join-Path $captureRoot "$($shot[1]).png"
        Invoke-Browser screenshot --full-page --filename $destination
        Copy-Item -LiteralPath $destination -Destination (Join-Path $photoRoot "$($shot[1]).png")
    }
} finally {
    try { Invoke-Browser close } finally {
        if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id }
        if ($locationPushed) { Pop-Location }
    }
}
