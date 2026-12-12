# Builds the publishable catalog feed from reviewed collector reports.
#
#   pwsh -File scripts\build-feed.ps1
#       不指定 -Version 时自动生成 yyyy.MM.dd.N（N 为当日第几次构建）
#   pwsh -File scripts\build-feed.ps1 -Version 2026.12.31.1 -Key C:\keys\catalog.pem
#
# Outputs:
#   catalog\master.db   merged master database (keep it, it is the library)
#   feed\catalog.db     file to upload
#   feed\manifest.json  file to upload
#   feed\build.json     merge summary for auditing

[CmdletBinding()]
param(
    [string]$Reports = 'catalog\reports',
    [string]$Seed = 'catalog\seed.db',
    [string]$Master = 'catalog\master.db',
    [string]$Out = 'feed',
    [string]$Version = '',
    [string]$VersionCounter = 'catalog\version-counter.json',
    [string]$Key = '',
    [string]$KeyId = 'main',
    [string]$BaseUrl = '',
    [string]$Notes = '',
    [switch]$IncludeUnreviewed,
    [switch]$RebuildFromSeed
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

$env:DOTNET_CLI_HOME = Join-Path $env:TEMP 'adwarebutcher-dotnet'
$env:NUGET_PACKAGES = Join-Path $env:TEMP 'adwarebutcher-nuget'
$env:APPDATA = Join-Path $env:TEMP 'adwarebutcher-appdata'
New-Item -ItemType Directory -Force -Path $env:DOTNET_CLI_HOME, $env:NUGET_PACKAGES, $env:APPDATA | Out-Null
$env:DOTNET_CLI_USE_MSBUILD_SERVER = '0'
$env:MSBUILDDISABLENODEREUSE = '1'
$env:DOTNET_NOLOGO = '1'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'

function Resolve-RepoPath([string]$path) {
    if ([System.IO.Path]::IsPathRooted($path)) { return [System.IO.Path]::GetFullPath($path) }
    return [System.IO.Path]::GetFullPath((Join-Path $root $path))
}

$project = Join-Path $root 'src\AdwareButcher.Admin\AdwareButcher.Admin.csproj'
$masterPath = Resolve-RepoPath $Master
$arguments = @(
    'run', '--project', $project, '-c', 'Release', '--',
    'build',
    '--reports', (Resolve-RepoPath $Reports),
    '--master', $masterPath,
    '--out', (Resolve-RepoPath $Out),
    '--version-counter', (Resolve-RepoPath $VersionCounter)
)

if ($RebuildFromSeed -or -not (Test-Path $masterPath)) {
    $arguments += @('--seed', (Resolve-RepoPath $Seed))
    Write-Host "基底：种子库 $(Resolve-RepoPath $Seed)"
} else {
    Write-Host "基底：现有主库 $masterPath"
}

if ($Version) { $arguments += @('--version', $Version) }

if ($Key) { $arguments += @('--key', (Resolve-RepoPath $Key), '--key-id', $KeyId) }
if ($BaseUrl) { $arguments += @('--base-url', $BaseUrl) }
if ($Notes) { $arguments += @('--notes', $Notes) }
if ($IncludeUnreviewed) { $arguments += '--include-unreviewed' }

& dotnet @arguments
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ''
Write-Host '上传 feed 目录里的 catalog.db 和 manifest.json（两者放在同一个 URL 目录）。'
Write-Host '然后在一台客户机上执行：'
Write-Host "  AdwareButcher.Cli feed https://你的域名/路径/manifest.json"
Write-Host '  AdwareButcher.Cli update'
