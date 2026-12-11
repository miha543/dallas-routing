param(
    [Parameter(Mandatory)][ValidateSet('Verify','Check')][string]$Mode,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$PublisherSha256,
    [string]$Image,
    [string]$Repository,
    [string]$CurrentVersion,
    [string]$DataDirectory
)

$ErrorActionPreference = 'Stop'

function Assert-ReleaseSignature([string]$File) {
    $signature = Get-AuthenticodeSignature -LiteralPath $File
    if ($signature.Status -ne 'Valid' -or !$signature.SignerCertificate) {
        throw "Authenticode validation failed: $($signature.Status)."
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $fingerprint = [BitConverter]::ToString($sha.ComputeHash($signature.SignerCertificate.RawData)).Replace('-','')
    } finally { $sha.Dispose() }
    if ($fingerprint -ine $PublisherSha256) { throw 'The signature belongs to a different publisher certificate.' }
}

if ($Mode -eq 'Verify') {
    Assert-ReleaseSignature $Image
    return
}

if ($Repository -notmatch '^[A-Za-z0-9-]{1,39}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$') { throw 'Invalid release repository.' }
$installed = [version]$CurrentVersion
$headers = @{ 'Accept'='application/vnd.github+json'; 'User-Agent'='DallasRouting-Updater'; 'X-GitHub-Api-Version'='2022-11-28' }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$latest = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repository/releases/latest" -Headers $headers -TimeoutSec 20
if ($latest.draft -or $latest.prerelease -or $latest.tag_name -notmatch '^v([0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5})$') {
    throw 'The update channel did not return a stable version.'
}
$version = [version]($Matches[1]+'.0')
if ($version -le $installed) { return }

$archiveName = 'Install-Dallas-Windows10-11-x64.exe'
$assets = @($latest.assets | Where-Object name -ceq $archiveName)
if ($assets.Count -ne 1) { throw 'The expected update asset is missing or ambiguous.' }
$asset = $assets[0]
if ($asset.size -lt 10000 -or $asset.size -gt 20971520 -or $asset.digest -notmatch '^sha256:[a-fA-F0-9]{64}$') {
    throw 'The release asset size or SHA-256 is invalid.'
}
$approvedUrl = "https://github.com/$Repository/releases/download/$($latest.tag_name)/$archiveName"
if ($asset.browser_download_url -cne $approvedUrl) { throw 'The update does not belong to the configured repository.' }

$directory = Join-Path $DataDirectory ('update-'+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($directory) | Out-Null
$candidate = Join-Path $directory $archiveName
try {
    Invoke-WebRequest -Uri $approvedUrl -UseBasicParsing -Headers @{ 'User-Agent'='DallasRouting-Updater' } -OutFile $candidate -TimeoutSec 60 -MaximumRedirection 4
    $file = Get-Item -LiteralPath $candidate
    if ($file.Length -ne $asset.size -or (Get-FileHash -LiteralPath $candidate).Hash -ine $asset.digest.Substring(7)) {
        throw 'The update file does not match the release asset digest.'
    }
    Assert-ReleaseSignature $candidate
    $metadata = [Reflection.Assembly]::ReflectionOnlyLoad([IO.File]::ReadAllBytes($candidate))
    $resources = $metadata.GetManifestResourceNames()
    if ($metadata.GetName().Version -ne $version -or 'DallasRelease' -notin $resources -or 'LaptopProfile' -in $resources) {
        throw 'The signed binary version or package type did not match the release.'
    }
    $setup = Start-Process -FilePath $candidate -ArgumentList '--apply-signed-release' -Wait -PassThru -WindowStyle Hidden
    if ($setup.ExitCode -ne 0) { throw "The signed update returned exit $($setup.ExitCode)." }
} finally {
    if (Test-Path -LiteralPath $candidate) { Remove-Item -LiteralPath $candidate -ErrorAction SilentlyContinue }
    if (!(Test-Path -LiteralPath $candidate)) { Remove-Item -LiteralPath $directory -ErrorAction SilentlyContinue }
}
