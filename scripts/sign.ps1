#requires -Version 5.1
<#
.SYNOPSIS
    给 AdwareButcher 的 exe/dll 与 PowerShell 脚本做 Authenticode 签名。

.DESCRIPTION
    - exe/dll 使用 Windows SDK 的 signtool.exe；
    - ps1/psm1/psd1 使用 Set-AuthenticodeSignature；
    - 需要一张带 Code Signing EKU 的证书（PFX 或 CurrentUser\My 中的指纹）。
    - 时间戳默认使用 DigiCert；没有时间戳的签名在证书过期后会失效。

    没有证书时不要用自签名证书冒充正式签名：自签名只能验证流程，
    在别人的电脑上仍会显示“未知发布者”。

.EXAMPLE
    pwsh -File scripts\sign.ps1 -Path dist -PfxPath C:\keys\codesign.pfx -PfxPassword '***'

.EXAMPLE
    pwsh -File scripts\sign.ps1 -Path dist\AdwareButcher\AdwareButcher.exe -Thumbprint 0123456789ABCDEF...
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [string[]]$Path,

    [string]$PfxPath,
    [string]$PfxPassword,
    [string]$Thumbprint,

    [string]$TimestampUrl = 'http://timestamp.digicert.com',

    # 只签 PE 文件，不改动 .ps1（用于不想让脚本内容变化的场景）。
    [switch]$SkipScripts,

    # 自签名测试时允许“未受信任”的验证结果，不把 UnknownError 当失败。
    [switch]$AllowUntrusted
)

$ErrorActionPreference = 'Stop'
$passwordValue = if ($PfxPassword) { $PfxPassword } else { '' }

function Resolve-SignTargets {
    param([string[]]$InputPath)

    $extensions = @('.exe', '.dll')
    if (-not $SkipScripts) { $extensions += @('.ps1', '.psm1', '.psd1') }

    $result = New-Object System.Collections.Generic.List[System.IO.FileInfo]
    foreach ($p in $InputPath) {
        if (-not (Test-Path -LiteralPath $p)) {
            throw "签名目标不存在：$p"
        }
        $item = Get-Item -LiteralPath $p
        if ($item.PSIsContainer) {
            Get-ChildItem -LiteralPath $item.FullName -Recurse -File |
                Where-Object { $extensions -contains $_.Extension.ToLowerInvariant() } |
                ForEach-Object { $result.Add($_) }
        }
        elseif ($extensions -contains $item.Extension.ToLowerInvariant()) {
            $result.Add($item)
        }
        else {
            Write-Warning "跳过不支持的文件：$($item.FullName)"
        }
    }

    return $result | Sort-Object FullName -Unique
}

function Get-SigningCertificate {
    if ($PfxPath) {
        if (-not (Test-Path -LiteralPath $PfxPath)) {
            throw "PFX 不存在：$PfxPath"
        }
        $secure = ConvertTo-SecureString -String $passwordValue -AsPlainText -Force
        $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]'Exportable,PersistKeySet'
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($PfxPath, $secure, $flags)
        if (-not $cert.HasPrivateKey) { throw "PFX 中没有私钥：$PfxPath" }
        return $cert
    }

    if ($Thumbprint) {
        $cert = Get-ChildItem Cert:\CurrentUser\My |
            Where-Object { $_.Thumbprint -eq ($Thumbprint -replace '\s', '') } |
            Select-Object -First 1
        if (-not $cert) { throw "CurrentUser\My 中找不到证书：$Thumbprint" }
        if (-not $cert.HasPrivateKey) { throw "证书没有私钥：$Thumbprint" }
        return $cert
    }

    throw '必须提供 -PfxPath 或 -Thumbprint；也可以设置 ADWAREBUTCHER_SIGN_PFX / ADWAREBUTCHER_SIGN_PFX_PASSWORD。'
}

function Find-SignTool {
    $command = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }

    $roots = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'),
        (Join-Path $env:ProgramFiles 'Windows Kits\10\bin')
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }

    foreach ($root in $roots) {
        $tool = Get-ChildItem -LiteralPath $root -Recurse -Filter signtool.exe -File -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($tool) { return $tool.FullName }
    }

    throw '找不到 signtool.exe。请安装 Windows 10/11 SDK（Signing Tools），或把 signtool 加入 PATH。'
}

$targets = @(Resolve-SignTargets -InputPath $Path)
if ($targets.Count -eq 0) { throw '没有找到可签名的文件。' }

$cert = Get-SigningCertificate
$signTool = Find-SignTool
$failures = New-Object System.Collections.Generic.List[string]

Write-Host ("证书：{0}" -f $cert.Subject)
Write-Host ("指纹：{0}" -f $cert.Thumbprint)
Write-Host ("signtool：{0}" -f $signTool)
Write-Host ("时间戳：{0}" -f $TimestampUrl)
Write-Host ''

foreach ($file in $targets) {
    try {
        if ($file.Extension -in @('.ps1', '.psm1', '.psd1')) {
            $signature = Set-AuthenticodeSignature -FilePath $file.FullName -Certificate $cert `
                -TimestampServer $TimestampUrl -HashAlgorithm SHA256
            if ($signature.Status -eq 'NotSigned') { throw '脚本签名未写入。' }
            Write-Host ("[脚本] {0} -> {1}" -f $file.Name, $signature.Status)
        }
        else {
            if ($cert.HasPrivateKey -and $PfxPath) {
                $signArgs = @('sign', '/fd', 'SHA256', '/f', $PfxPath, '/p', $passwordValue,
                    '/tr', $TimestampUrl, '/td', 'SHA256', $file.FullName)
            }
            else {
                $signArgs = @('sign', '/fd', 'SHA256', '/sha1', $cert.Thumbprint,
                    '/tr', $TimestampUrl, '/td', 'SHA256', $file.FullName)
            }

            & $signTool @signArgs | Out-Host
            if ($LASTEXITCODE -ne 0) { throw "signtool 退出码 $LASTEXITCODE" }
            Write-Host ("[PE]   {0} -> 已签名" -f $file.Name)
        }

        $verify = Get-AuthenticodeSignature -FilePath $file.FullName
        if ($verify.Status -eq 'Valid') {
            Write-Host ("       验证：Valid，签名者 {0}" -f $verify.SignerCertificate.Subject)
        }
        elseif ($AllowUntrusted -and $verify.Status -eq 'UnknownError') {
            Write-Warning ("       验证：{0}（自签名/根证书未受信任，仅测试）" -f $verify.Status)
        }
        else {
            throw "签名验证未通过：$($verify.Status) $($verify.StatusMessage)"
        }
    }
    catch {
        $failures.Add("$($file.FullName): $($_.Exception.Message)")
        Write-Warning $_.Exception.Message
    }
}

if ($failures.Count -gt 0) {
    Write-Host ''
    Write-Host '以下文件签名失败：' -ForegroundColor Red
    $failures | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
    exit 1
}

Write-Host ''
Write-Host ("完成：{0} 个文件已签名。" -f $targets.Count) -ForegroundColor Green



