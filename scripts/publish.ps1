param(
    [string]$Configuration = 'Release',
    [switch]$Zip,

    # 代码签名（Authenticode）。不指定 -Sign 时保持原来的未签名发布。
    [switch]$Sign,
    [string]$PfxPath = $env:ADWAREBUTCHER_SIGN_PFX,
    [string]$PfxPassword = $env:ADWAREBUTCHER_SIGN_PFX_PASSWORD,
    [string]$Thumbprint = $env:ADWAREBUTCHER_SIGN_THUMBPRINT,
    [string]$TimestampUrl = 'http://timestamp.digicert.com',

    # 仅自签名测试：允许证书链不受信任。
    [switch]$AllowUntrusted
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist\AdwareButcher'
$cliDist = Join-Path $root 'dist\cli'

$env:DOTNET_CLI_HOME = Join-Path $env:TEMP 'adwarebutcher-dotnet'
$env:NUGET_PACKAGES = Join-Path $env:TEMP 'adwarebutcher-nuget'
$env:APPDATA = Join-Path $env:TEMP 'adwarebutcher-appdata'
New-Item -ItemType Directory -Force -Path $env:DOTNET_CLI_HOME, $env:NUGET_PACKAGES, $env:APPDATA | Out-Null
$env:DOTNET_CLI_USE_MSBUILD_SERVER = '0'
$env:MSBUILDDISABLENODEREUSE = '1'
$env:DOTNET_NOLOGO = '1'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'

if (Test-Path $dist) { Remove-Item $dist -Recurse -Force }
if (Test-Path $cliDist) { Remove-Item $cliDist -Recurse -Force }
New-Item -ItemType Directory -Force -Path $dist, $cliDist | Out-Null

# 主程序：框架依赖的单文件 exe。
# 目标机需要 .NET 8 Desktop Runtime；运行时下载在当前离线环境不可用，
# 因此不做 self-contained（详见 README“发布”）。
dotnet publish (Join-Path $root 'src\AdwareButcher.App\AdwareButcher.App.csproj') `
    -c $Configuration -r win-x64 --self-contained false `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:EnableSingleFileAnalyzer=false `
    -p:_RequiresILLinkPack=false `
    -p:PublishTrimmed=false `
    -p:DebugType=None -p:DebugSymbols=false `
    -o $dist -m:1 /nodeReuse:false

# 命令行工具保留目录形式（供采集/导入/发布标签库使用）。
dotnet publish (Join-Path $root 'src\AdwareButcher.Cli\AdwareButcher.Cli.csproj') `
    -c $Configuration -o $cliDist --no-self-contained -m:1 /nodeReuse:false

$exe = Join-Path $dist 'AdwareButcher.exe'
"主程序：$exe（$((Get-Item $exe).Length) 字节，单文件）"
$files = Get-ChildItem $cliDist -File
$total = ($files | Measure-Object Length -Sum).Sum
"命令行目录：$cliDist（$($files.Count) 个文件，合计 $total 字节）"

# 发布包内附带脚本副本，便于对脚本本身做签名；源码脚本不被修改。
$scriptsDist = Join-Path $root 'dist\scripts'
if (Test-Path -LiteralPath $scriptsDist) { Remove-Item $scriptsDist -Recurse -Force }
New-Item -ItemType Directory -Force -Path $scriptsDist | Out-Null
Get-ChildItem (Join-Path $root 'scripts') -File -Filter '*.ps1' |
    Copy-Item -Destination $scriptsDist -Force
"脚本目录：$scriptsDist"

if ($Sign) {
    if (-not $PfxPath -and -not $Thumbprint) {
        throw '指定了 -Sign，但没有证书。请提供 -PfxPath/-PfxPassword，或 -Thumbprint，或设置 ADWAREBUTCHER_SIGN_PFX。'
    }

    $signScript = Join-Path $PSScriptRoot 'sign.ps1'
    $signArgs = @{
        Path         = @($dist, $cliDist, $scriptsDist)
        TimestampUrl = $TimestampUrl
    }
    if ($AllowUntrusted) { $signArgs.AllowUntrusted = $true }
    if ($Thumbprint) { $signArgs.Thumbprint = $Thumbprint }
    if ($PfxPath) {
        $signArgs.PfxPath = $PfxPath
        $signArgs.PfxPassword = $PfxPassword
    }

    & $signScript @signArgs
    if ($LASTEXITCODE -ne 0) { throw "代码签名失败（退出码 $LASTEXITCODE）。" }
    "代码签名完成：主程序、CLI 与脚本副本。"
}

if ($Zip) {
    $zipPath = Join-Path $root ("dist\AdwareButcher-{0}.zip" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    Compress-Archive -Path $exe -DestinationPath $zipPath -Force
    "压缩包：$zipPath（$((Get-Item $zipPath).Length) 字节）"
}

