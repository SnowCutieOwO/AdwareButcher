# 代码签名（Authenticode）

本文讲的是 **Windows 程序/脚本的 Authenticode 签名**，不是标签库 feed 的 ECDSA 签名：

| 对象 | 算法 | 作用 |
|---|---|---|
| `AdwareButcher.exe`、CLI、`*.ps1` | Authenticode（RSA/ECDSA 证书 + 时间戳） | 让 Windows 显示发布者、减少 SmartScreen 警告、让 PowerShell 能校验脚本 |
| `feed/manifest.json` 的 `signature` | ECDSA P-256 + SHA-256 | 防止标签库在传输途中被替换 |

两者使用不同的密钥，不能混用。

## 先说明：签名需要你自己的证书

我**不能凭空生成一个在别人电脑上受信任的签名**。签名者身份来自 CA（证书颁发机构）签发的代码签名证书，或者 Microsoft Azure Trusted Signing 这类托管签名服务。没有证书时，任何“签名”都只是自签名，在别的电脑上仍会显示“未知发布者”。

可选方案：

1. **Azure Trusted Signing**（推荐给个人/小项目）
   - Microsoft 托管，私钥不离开服务；
   - 需要 Azure 订阅、完成身份验证；
   - CI 用 `azure/trusted-signing-action`，不需要 PFX。
2. **OV 代码签名证书**（DigiCert、Sectigo、SSL.com 等）
   - 约 200–400 美元/年；
   - 新证书通常需要硬件令牌/HSM，或使用 CA 的云签名服务；
   - SmartScreen 信誉需要时间积累。
3. **EV 代码签名证书**
   - 约 300–600 美元/年；
   - 通常能更快建立 SmartScreen 信誉；
   - 同样需要硬件令牌/HSM 或云签名。
4. **SignPath.io 等开源签名服务**
   - 对符合条件的开源项目提供托管签名，可查其申请条件。
5. **自签名证书**
   - 只能用于本地测试，**不要**当作正式发布签名；
   - 其他电脑仍会提示未知发布者。

证书必须包含 **Code Signing EKU**（`1.3.6.1.5.5.7.3.3`），并且私钥可导出为 PFX，或能通过证书存储/云服务访问。

## 本地签名

仓库提供两个脚本：

- `scripts/sign.ps1`：给 exe/dll 用 `signtool` 签名，给 `.ps1/.psm1/.psd1` 用 `Set-AuthenticodeSignature` 签名；
- `scripts/publish.ps1 -Sign`：先发布，再签名主程序、CLI 和 `dist/scripts` 里的脚本副本。

### 用 PFX

```powershell
pwsh -File scripts\publish.ps1 -Sign `
  -PfxPath C:\keys\adwarebutcher-codesign.pfx `
  -PfxPassword '你的PFX密码'
```

也可以只签已有产物：

```powershell
pwsh -File scripts\sign.ps1 -Path dist `
  -PfxPath C:\keys\adwarebutcher-codesign.pfx `
  -PfxPassword '你的PFX密码'
```

### 用证书存储中的指纹

```powershell
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
        Where-Object { $_.Subject -like '*AdwareButcher*' } |
        Select-Object -First 1

pwsh -File scripts\publish.ps1 -Sign -Thumbprint $cert.Thumbprint
```

### 只签 PE，不改脚本

```powershell
pwsh -File scripts\sign.ps1 -Path dist -PfxPath ... -PfxPassword ... -SkipScripts
```

### 自签名测试

仅用于本机验证流程：

```powershell
$cert = New-SelfSignedCertificate `
  -Type CodeSigningCert `
  -Subject 'CN=AdwareButcher TEST (NOT FOR RELEASE)' `
  -CertStoreLocation Cert:\CurrentUser\My `
  -KeyExportPolicy Exportable

$pwd = ConvertTo-SecureString 'test-only' -AsPlainText -Force
Export-PfxCertificate -Cert $cert -FilePath "$env:TEMP\ab-test.pfx" -Password $pwd

pwsh -File scripts\publish.ps1 -Sign -AllowUntrusted `
  -PfxPath "$env:TEMP\ab-test.pfx" -PfxPassword 'test-only'
```

自签名证书的验证结果通常是 `UnknownError`（根证书不受信任）。要让它在本机显示 `Valid`，需要把证书导入“受信任的根证书颁发机构”，但这只对本机有效，**不要**随程序分发。

## GitHub Actions 自动签名

`.github/workflows/release.yml` 在推送 `v*` 标签或手动触发时构建；配置以下两个仓库 secret 后会自动签名：

| Secret | 内容 |
|---|---|
| `SIGNING_PFX_BASE64` | PFX 文件的 Base64 |
| `SIGNING_PFX_PASSWORD` | PFX 密码 |

生成 Base64（不要提交到仓库）：

```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes('C:\keys\adwarebutcher-codesign.pfx')) |
  Set-Clipboard
```

然后在 GitHub 仓库 **Settings → Secrets and variables → Actions** 新建 secret。

未配置 secret 时，工作流仍会构建，但产物是未签名版本，日志里会有 warning。签名后的产物在 `AdwareButcher-dist` artifact 中，`dist/scripts` 里是签名过的脚本副本。

> 如果使用 Azure Trusted Signing，把 `release.yml` 里的 `publish -Sign` 步骤替换为它的 action，再对 `dist` 做签名即可；`scripts/publish.ps1` 仍可负责构建。

## PowerShell 脚本签名说明

`Set-AuthenticodeSignature` 会给脚本追加 `# SIG # Begin signature block` 段。签名后只要脚本内容变化，签名就会失效，所以：

- 发布包里签的是 `dist/scripts` 的**副本**，仓库源码脚本不被修改；
- 如果要签仓库里的脚本本身，显式执行：

```powershell
pwsh -File scripts\sign.ps1 -Path scripts -PfxPath ... -PfxPassword ...
```

- 客户端机器的执行策略仍需允许脚本运行。`RemoteSigned` 下，来自网络的已签名脚本可运行；`AllSigned` 则要求所有脚本都已签名。

## 验证

```powershell
Get-AuthenticodeSignature .\dist\AdwareButcher\AdwareButcher.exe | Format-List Status, StatusMessage, SignerCertificate
Get-AuthenticodeSignature .\dist\scripts\publish.ps1 | Format-List Status, SignerCertificate
```

- `Valid`：证书链受信任、签名未被篡改；
- `UnknownError`：通常是根证书不受信任（自签名）；
- `HashMismatch`：文件在签名后被修改；
- `NotSigned`：没有签名。

## 关于 SmartScreen

签名不等于“立刻没有警告”：

- 新证书没有信誉积累时，SmartScreen 仍可能提示；
- EV 证书通常能更快建立信誉；
- 下载量、发布时间、是否被举报都会影响信誉；
- 签名证书泄露应立即吊销并更换。

## 不要做的事

- 不要把 PFX、私钥、密码提交到 Git；
- 不要在 CI 日志里打印 PFX Base64 或密码；
- 不要用自签名证书冒充正式发布；
- 不要用同一个证书同时给 feed 的 ECDSA 密钥和 exe 签名（职责分离）。

