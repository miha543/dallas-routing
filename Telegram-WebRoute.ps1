param([ValidateSet('Apply','Restore')][string]$Action = 'Apply')

$ErrorActionPreference = 'Stop'
$file = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$start = '# BEGIN Dallas Telegram direct'
$end = '# END Dallas Telegram direct'
$block = '(?ms)^[ \t]*' + [regex]::Escape($start) + '\r?\n.*?^[ \t]*' + [regex]::Escape($end) + '\r?\n?'
$ip = '149.154.167.220'
$names = @(
    'web.telegram.org', 'webk.telegram.org', 'webz.telegram.org', 't.me',
    'kws2.web.telegram.org', 'kws2-1.web.telegram.org',
    'kws4.web.telegram.org', 'kws4-1.web.telegram.org',
    'venus.web.telegram.org', 'vesta.web.telegram.org'
)
$original = [IO.File]::ReadAllBytes($file)
$utf8 = [Text.UTF8Encoding]::new($false, $true)
$text = $utf8.GetString($original)
$base = [regex]::Replace($text, $block, '')
if ($Action -eq 'Restore') {
    if ($base -ceq $text) { return }
    [IO.File]::WriteAllBytes($file, $utf8.GetBytes($base))
    & (Join-Path $env:SystemRoot 'System32\ipconfig.exe') /flushdns | Out-Null
    return
}

$active = $base -split '\r?\n' | ForEach-Object { ($_ -split '#', 2)[0] -split '\s+' }
if (@($active | Where-Object { $_ -in $names }).Count) {
    throw 'The hosts file already has a Telegram entry outside the managed block.'
}
$probe = & (Join-Path $env:SystemRoot 'System32\curl.exe') --noproxy '*' -sS -o NUL --connect-timeout 4 --max-time 7 --resolve "web.telegram.org:443:$ip" -w '%{http_code}' 'https://web.telegram.org/k/'
if ($LASTEXITCODE -ne 0 -or $probe -ne '200') { throw 'The alternative Telegram Web endpoint failed HTTPS verification.' }
$crlf = "`r`n"
$lines = @($start) + @($names | ForEach-Object { "$ip $($_)" }) + @($end)
$result = $base.TrimEnd("`r", "`n") + $crlf + $crlf + ($lines -join $crlf) + $crlf
if ($result -ceq $text) { return }
try {
    [IO.File]::WriteAllBytes($file, $utf8.GetBytes($result))
    & (Join-Path $env:SystemRoot 'System32\ipconfig.exe') /flushdns | Out-Null
    if ($ip -notin @([Net.Dns]::GetHostAddresses('web.telegram.org') | ForEach-Object IPAddressToString)) {
        throw 'Windows did not pick up the Telegram Web override.'
    }
}
catch {
    [IO.File]::WriteAllBytes($file, $original)
    & (Join-Path $env:SystemRoot 'System32\ipconfig.exe') /flushdns | Out-Null
    throw
}
