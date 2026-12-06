$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$processes = @(Get-CimInstance Win32_Process)
$names = @{}
foreach ($process in $processes) { $names[[uint32]$process.ProcessId] = $process.Name }
$tcp = @(Get-NetTCPConnection)
$routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' |
    Sort-Object RouteMetric |
    ForEach-Object { '{0} [{1}]' -f $_.InterfaceAlias, $_.AddressFamily } |
    Select-Object -Unique)
$listeners = @($tcp | Where-Object {
    $_.State -eq 'Listen' -and $_.LocalAddress -in '127.0.0.1','::1','0.0.0.0','::' -and
    $names[[uint32]$_.OwningProcess] -match 'clash|mihomo|sing.box|hiddify|v2ray|xray|shadowsocks|surge|nekoray|hysteria|privoxy'
} | ForEach-Object { '{0}:{1}' -f $names[[uint32]$_.OwningProcess], $_.LocalPort } | Select-Object -Unique)
$candidates = @($processes | Where-Object {
    $_.Name -match '^(codex|codex-code-mode-host|chatgpt|antigravity|claude|gemini|language_server(_windows_x64)?)\.exe$'
} | ForEach-Object { @{pid=$_.ProcessId;name=$_.Name;path=$_.ExecutablePath} })
$candidateIds = @($candidates | ForEach-Object { $_.pid })
$installed = @(
    "$env:LOCALAPPDATA\Programs\antigravity\Antigravity.exe",
    "$env:LOCALAPPDATA\Programs\antigravity\resources\bin\language_server.exe",
    "$env:LOCALAPPDATA\Programs\antigravity\resources\bin\language_server_windows_x64.exe",
    "$env:LOCALAPPDATA\Programs\antigravity\resources\app\extensions\antigravity\bin\language_server_windows_x64.exe",
    "$env:USERPROFILE\.local\bin\claude.exe"
)
$installed += @(Get-AppxPackage -Name OpenAI.Codex | ForEach-Object {
    Join-Path $_.InstallLocation 'app\ChatGPT.exe'
})
$installed += @(Get-ChildItem "$env:LOCALAPPDATA\OpenAI\Codex\bin" -Directory | ForEach-Object {
    Join-Path $_.FullName 'codex.exe'
    Join-Path $_.FullName 'codex-code-mode-host.exe'
})
foreach ($path in ($installed | Select-Object -Unique)) {
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $candidates += @{pid=0;name=[IO.Path]::GetFileName($path);path=$path}
    }
}
$streams = @($tcp | Where-Object { $_.State -eq 'Established' -and $_.OwningProcess -in $candidateIds } |
    ForEach-Object { @{pid=$_.OwningProcess;destination="$($_.RemoteAddress):$($_.RemotePort)"} })
$proxy = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
@{ routes=$routes; listeners=$listeners; processes=$candidates; streams=$streams;
   windowsProxy=[bool]($proxy.ProxyEnable -or $proxy.AutoConfigURL) } | ConvertTo-Json -Depth 5 -Compress
