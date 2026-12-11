param(
    [Parameter(Mandatory)][ValidateSet('Apply','Restore')][string]$Action,
    [Parameter(Mandatory)][string]$DataDirectory,
    [string[]]$Namespaces
)

$ErrorActionPreference = 'Stop'
$snapshot = Join-Path $DataDirectory 'scoped-dns-before.json'
$resolver = '127.0.0.2'
$label = 'Dallas Routing scoped DNS'
$localPolicy = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig'
$groupPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig'

function Test-MutableLocalRule($rule) {
    $name = [string]$rule.Name
    if ($name -notmatch '^\{[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12}\}$' -or
        $rule.DnsSecEnabled -or $rule.DnsSecValidationRequired -or $rule.DnsSecQueryIPsecRequired -or
        $rule.DirectAccessEnabled -or $rule.DirectAccessQueryIPsecRequired -or $rule.IPsecCARestriction -or
        @($rule.NameServers).Count -eq 0) { return $false }
    return (Test-Path -LiteralPath (Join-Path $localPolicy $name)) -and
        !(Test-Path -LiteralPath (Join-Path $groupPolicy $name))
}

function Get-RuleServers($rule) {
    $rule.NameServers | ForEach-Object { [string]$_ }
}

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
        foreach ($entry in @($previous.LocalChanges | Where-Object Name -eq $rule.Name)) {
            if (!(Test-MutableLocalRule $rule) -or [string]$rule.DisplayName -cne $entry.DisplayName -or
                [string]$rule.Comment -cne $entry.Comment -or
                (($rule.Namespace | Sort-Object) -join '|') -ne (($entry.DuringNamespaces | Sort-Object) -join '|') -or
                ((Get-RuleServers $rule) -join '|') -ne ($entry.DuringServers -join '|')) { continue }
            if ($entry.Split) {
                Set-DnsClientNrptRule -Name $rule.Name -Namespace ([string[]]$entry.Namespaces) | Out-Null
            } else {
                Set-DnsClientNrptRule -Name $rule.Name -NameServers ([string[]]$entry.Servers) | Out-Null
            }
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
$policyNamespaces = @()
if (Test-Path -LiteralPath $groupPolicy) {
    $policyNamespaces = @(Get-ChildItem -LiteralPath $groupPolicy | ForEach-Object {
        (Get-ItemProperty -LiteralPath $_.PSPath).Name
    } | Where-Object { $_ })
}
$managed = @()
$conflicts = @()
foreach ($domain in $domains) {
    $policyMatch = @($policyNamespaces | Where-Object {
        $_ -eq '.' -or $_ -eq $domain -or
        ($_.StartsWith('.') -and $domain.EndsWith($_, [StringComparison]::OrdinalIgnoreCase))
    })
    $blocked = @($rules | Where-Object {
        $domain -in @($_.Namespace) -and
        ((Get-RuleServers $_) -join '|') -ne $resolver -and
        !(Test-MutableLocalRule $_)
    })
    if ($policyMatch.Count -gt 0 -or $blocked.Count -gt 0) { $conflicts += $domain }
    else { $managed += $domain }
}
if ($managed.Count -eq 0) {
    throw "Все домены профиля заняты другими правилами DNS Windows. Первый конфликт: $($conflicts[0])."
}

$localChanges = @()
$alreadyCovered = @()
foreach ($rule in $rules) {
    $matching = @($rule.Namespace | Where-Object { $_ -in $managed })
    if ($matching.Count -eq 0) { continue }
    $servers = @(Get-RuleServers $rule)
    if (($servers -join '|') -eq $resolver) { $alreadyCovered += $matching; continue }
    $remaining = @($rule.Namespace | Where-Object { $_ -notin $managed })
    $split = $remaining.Count -gt 0
    if (!$split) { $alreadyCovered += $matching }
    $localChanges += [pscustomobject]@{
        Name = $rule.Name
        DisplayName = [string]$rule.DisplayName
        Comment = [string]$rule.Comment
        Namespaces = @($rule.Namespace)
        Servers = $servers
        DuringNamespaces = if ($split) { $remaining } else { @($rule.Namespace) }
        DuringServers = if ($split) { $servers } else { @($resolver) }
        Split = $split
    }
}
$newDomains = @($managed | Where-Object { $_ -notin $alreadyCovered })
$marker = [guid]::NewGuid().ToString('N')
$journal = [pscustomobject]@{Marker=$marker;LocalChanges=$localChanges}
$temporary = Join-Path $DataDirectory ($marker + '.pending')
[IO.File]::WriteAllText($temporary,($journal | ConvertTo-Json -Depth 4),[Text.UTF8Encoding]::new($false))
[IO.File]::Move($temporary,$snapshot)

foreach ($entry in $localChanges) {
    if ($entry.Split) {
        Set-DnsClientNrptRule -Name $entry.Name -Namespace ([string[]]$entry.DuringNamespaces) | Out-Null
    } else {
        Set-DnsClientNrptRule -Name $entry.Name -NameServers $resolver | Out-Null
    }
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
