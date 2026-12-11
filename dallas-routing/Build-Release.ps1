param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$')][string]$Version,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidatePattern('^[A-Za-z0-9-]{1,39}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$')][string]$Repository,
    [ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$PublisherSha256
)

$ErrorActionPreference = 'Stop'
if ([bool]$Repository -ne [bool]$PublisherSha256) { throw 'Supply both repository and publisher settings together.' }
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (!(Test-Path -LiteralPath $compiler)) { throw 'The Windows x64 .NET Framework compiler is unavailable.' }
$outputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
[IO.Directory]::CreateDirectory($outputDirectory) | Out-Null
$root = Join-Path ([IO.Path]::GetTempPath()) ('DallasRelease-'+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($root) | Out-Null
$versionFile = Join-Path $root 'AssemblyVersion.cs'
$marker = Join-Path $root 'release.txt'
$channel = Join-Path $root 'channel.txt'
$test = Join-Path $root 'DallasRouting.Tests.exe'
$output = Join-Path $outputDirectory 'Install-Dallas-Windows10-11-x64.exe'
try {
    @"
using System.Reflection;
[assembly: AssemblyTitle("Dallas Routing")]
[assembly: AssemblyProduct("Dallas Routing")]
[assembly: AssemblyVersion("$Version.0")]
[assembly: AssemblyFileVersion("$Version.0")]
"@ | Set-Content -LiteralPath $versionFile -Encoding UTF8
    'Dallas Routing distribution' | Set-Content -LiteralPath $marker -Encoding ASCII
    $references = 'System.ServiceProcess','System.Web.Extensions','System.Drawing','System.Windows.Forms' | ForEach-Object {"/r:$_.dll"}
    $sources = 'DallasRouting.cs','RoutingProfile.cs','ProcessJob.cs' | ForEach-Object {Join-Path $PSScriptRoot $_}
    $common = @('/nologo','/platform:x64','/optimize+',"/win32manifest:$(Join-Path $PSScriptRoot 'DallasRouting.manifest')",
        "/resource:$(Join-Path $PSScriptRoot 'ScopedDns.ps1'),ScopedDns",
        "/resource:$(Join-Path $PSScriptRoot 'ReleaseUpdate.ps1'),ReleaseUpdate",
        "/resource:$(Join-Path $PSScriptRoot 'ProfileTemplate.json'),ProfileTemplate",
        "/resource:$(Join-Path $PSScriptRoot '..\Telegram-WebRoute.ps1'),TelegramWebRoute",
        "/resource:$marker,DallasRelease")
    if ($Repository) {
        @($Repository,$PublisherSha256) | Set-Content -LiteralPath $channel -Encoding ASCII
        $common += "/resource:$channel,ReleaseChannel"
    }
    $common += @($references)+@($sources)+@($versionFile)
    & $compiler /target:winexe "/out:$output" @common
    if ($LASTEXITCODE) { throw 'Release compile failed.' }
    & $compiler /target:exe /define:SELF_TEST "/out:$test" @common
    if ($LASTEXITCODE) { throw 'Test compile failed.' }
    foreach ($argument in '--setup-self-test','--self-test') {
        & $test $argument
        if ($LASTEXITCODE) { throw "Test $argument failed." }
    }
    & $test --network-check
    if ($LASTEXITCODE) { throw 'Network check failed.' }
    Get-FileHash -LiteralPath $output
} finally {
    foreach ($file in $versionFile,$marker,$channel,$test) {
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
    }
    Remove-Item -LiteralPath $root
}
