[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateSet('Codex', 'ClaudeCode', 'Antigravity', 'Browser')]
    [string]$App,
    [ValidateRange(1, 65535)]
    [int]$Port = 18793,
    [string]$Executable,
    [string[]]$AppArgs = @()
)

$ErrorActionPreference = 'Stop'
$proxy = "http://127.0.0.1:$Port"
$probe = & curl.exe --noproxy '*' --fail --silent --show-error --max-time 3 "$proxy/healthz"
if ($LASTEXITCODE -ne 0 -or $probe -notmatch '^open exit=') {
    throw "AI Network Guard is closed or unavailable at $proxy."
}

switch ($App) {
    'Codex' {
        if (!$Executable) { $Executable = 'codex' }
        $AppArgs = @('--disable', 'respect_system_proxy', '--disable', 'system_proxy_fallback') + $AppArgs
    }
    'ClaudeCode' {
        if (!$Executable) { $Executable = 'claude' }
    }
    'Antigravity' {
        if (Get-Process -Name Antigravity -ErrorAction SilentlyContinue) {
            throw 'Antigravity is already running. The launcher will not attach to that session.'
        }
        if (!$Executable) {
            $Executable = Join-Path $env:LOCALAPPDATA 'Programs\antigravity\Antigravity.exe'
        }
        $AppArgs = @("--proxy-server=$proxy", '--disable-quic', '--remote-debugging-port=0') + $AppArgs
    }
    'Browser' {
        if (!$Executable) {
            $Executable = @(
                "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
                "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
                "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe"
            ) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        }
        if (!$Executable) { throw 'Specify the path to Edge or Chrome with -Executable.' }
        $profile = Join-Path $env:LOCALAPPDATA "AI-Network-Guard\browser-$Port"
        if ($AppArgs.Count -eq 0) { $AppArgs = @('https://chatgpt.com/') }
        $AppArgs = @(
            "--user-data-dir=$profile",
            "--proxy-server=$proxy",
            '--disable-quic',
            '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
            '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost'
        ) + $AppArgs
    }
}

$changes = @{
    HTTP_PROXY = $proxy
    HTTPS_PROXY = $proxy
    ALL_PROXY = $proxy
    WS_PROXY = $proxy
    WSS_PROXY = $proxy
    NO_PROXY = 'localhost,127.0.0.1,::1'
}
$previous = @{}
foreach ($key in $changes.Keys) {
    $previous[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
}
try {
    foreach ($key in $changes.Keys) {
        [Environment]::SetEnvironmentVariable($key, $changes[$key], 'Process')
    }
    & $Executable @AppArgs
    $result = $LASTEXITCODE
} finally {
    foreach ($key in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($key, $previous[$key], 'Process')
    }
}
if ($App -in 'Codex', 'ClaudeCode') { exit $result }
