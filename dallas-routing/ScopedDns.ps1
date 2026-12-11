param(
    [Parameter(Mandatory)][ValidateSet('Apply','Restore')][string]$Action,
    [Parameter(Mandatory)][string]$DataDirectory,
    [string[]]$Namespaces
)

$ErrorActionPreference = 'Stop'
$snapshot = Join-Path $DataDirectory 'scoped-dns-before.json'
$resolver = '127.0.0.2'
$label = 'Dallas Routing scoped DNS'

function Get-SavedNameServers($entry) {
    $servers = foreach ($value in @($entry.Servers)) {
        if ($value -is [string]) { $value }
        elseif ($value -and $value.PSObject.Properties['IPAddressToString']) { [string]$value.IPAddressToString }
        # Windows PowerShell drops IPAddressToString for nested objects.
        # Previous snapshots allowed exactly one loopback address per rule.
        elseif ($value.AddressFamily -eq 2 -and $value.Address -eq 16777343) { '127.0.0.1' }
        elseif ($value.AddressFamily -eq 23 -and $value.ScopeId -eq 0) { '::1' }
    }
    if (@($servers).Count -ne 1 -or $servers -notin @('127.0.0.1','::1')) {
        throw "Invalid saved DevProxy DNS server for $($entry.Name)."
    }
    [string[]]$servers
}

if ($Action -eq 'Restore') {
    if (!(Test-Path -LiteralPath $snapshot)) { return }
    $previous = Get-Content -LiteralPath $snapshot -Raw | ConvertFrom-Json
    foreach ($rule in @(Get-DnsClientNrptRule)) {
        if ($rule.DisplayName -eq $label -and $rule.Comment -eq $previous.Marker) {
            Remove-DnsClientNrptRule -Name $rule.Name -Force -ErrorAction Stop
            continue
        }
        foreach ($entry in @($previous.Changed | Where-Object Name -eq $rule.Name)) {
            if ($rule.DisplayName -eq 'DevProxy SmartDNS' -and @($rule.NameServers).Count -eq 1 -and $rule.NameServers -eq $resolver) {
                Set-DnsClientNrptRule -Name $rule.Name -NameServers @(Get-SavedNameServers $entry)
            }
        }
    }
    Clear-DnsClientCache
    Remove-Item -LiteralPath $snapshot
    return
}

if (Test-Path -LiteralPath $snapshot) { throw 'A prior Dallas DNS snapshot requires restoration.' }

# Existing Codex DNS, Russian services, YouTube and Discord keep their current paths.
$domains = if ($Namespaces) { $Namespaces } else { @(
    'x.com','api.x.com','abs.twimg.com','pbs.twimg.com','video.twimg.com',
    'gemini.google.com','aistudio.google.com','generativelanguage.googleapis.com',
    'claude.ai','api.anthropic.com','www.instagram.com','instagram.com',
    'antigravity.google','cloudcode-pa.googleapis.com','businessaicode.googleapis.com'
) }
$rules = @(Get-DnsClientNrptRule)
$newDomains = @()
$changed = @()
$conflicts = @()
foreach ($domain in $domains) {
    $exact = @($rules | Where-Object { $domain -in @($_.Namespace) })
    if ($exact.Count -eq 0) { $newDomains += $domain; continue }
    $otherResolvers = @($exact | Where-Object {
        @($_.NameServers).Count -ne 1 -or [string]$_.NameServers -ne $resolver
    })
    if ($otherResolvers.Count -eq 0) { continue }
    if ($exact.Count -eq 1 -and @($exact[0].Namespace).Count -eq 1 -and $exact[0].DisplayName -eq 'DevProxy SmartDNS' -and
        @($exact[0].NameServers).Count -eq 1 -and $exact[0].NameServers -in @('127.0.0.1','::1')) {
        $changed += [pscustomobject]@{Name=$exact[0].Name;Servers=@($exact[0].NameServers | ForEach-Object { [string]$_ })}
        continue
    }
    $conflicts += $domain
}
if ($conflicts.Count -eq @($domains).Count) {
    throw "Все домены профиля заняты другими правилами DNS Windows. Первый конфликт: $($conflicts[0])."
}
$marker = [guid]::NewGuid().ToString('N')
$journal = [pscustomobject]@{Marker=$marker;Changed=$changed}
$temporary = Join-Path $DataDirectory ($marker + '.pending')
[IO.File]::WriteAllText($temporary,($journal | ConvertTo-Json -Depth 4),[Text.UTF8Encoding]::new($false))
[IO.File]::Move($temporary,$snapshot)

foreach ($entry in $changed) {
    Set-DnsClientNrptRule -Name $entry.Name -NameServers $resolver
}
# Windows NRPT rules support up to 50 namespaces per rule.
for ($start = 0; $start -lt $newDomains.Count; $start += 50) {
    $end = [Math]::Min($start + 49, $newDomains.Count - 1)
    Add-DnsClientNrptRule -Namespace $newDomains[$start..$end] -NameServers $resolver -DisplayName $label -Comment $marker | Out-Null
}
Clear-DnsClientCache
foreach ($domain in $conflicts) {
    [Console]::WriteLine("DallasDnsConflict=$domain")
}
