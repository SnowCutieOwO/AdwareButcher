# 流氓软件清理器（AdwareButcher）

Windows 桌面工具：扫描已安装软件、便携/绿化程序和快捷方式，用标签库匹配流氓软件，
优先调用厂商自带卸载器；同时提供采集器，把可疑软件导出成可供审核、合并进标签库的报告。

- **清理器**：扫描 → 看标签/证据 → 预演 → 卸载或隔离
- **采集器**：扫描全机 → 勾选 → 导出 JSON/CSV（导出就在程序目录）
- **合并工具**：把多台电脑的报告合并进 SQLite 主库，生成可发布的 `catalog.db` + `manifest.json`

## 快速开始

要求：Windows 10/11 x64，**.NET 8 SDK**（运行发布版需要 .NET 8 Desktop Runtime）。

```powershell
git clone https://github.com/SnowCutieOwO/AdwareButcher.git
cd AdwareButcher
dotnet build AdwareButcher.sln -c Release
dotnet run --project src\AdwareButcher.App -c Release
```

仓库只保留源码、文档、空白种子库和脚本；`bin/`、`obj/`、`dist/`、`feed/`、
本机扫描数据、采集导出和签名私钥都不会提交（见 `.gitignore`）。

发布：

```powershell
pwsh -File scripts\publish.ps1
```

产物：

- `dist\AdwareButcher\AdwareButcher.exe`：**单文件主程序**，约 642 KB（642,331 字节）；
- `dist\cli\`：命令行工具（采集、导入、更新标签库时用）。

主程序是“框架依赖的单文件”：只有一个 exe，但目标机需要安装 .NET 8 Desktop Runtime。
当前环境无法联网下载运行时包，所以没有打包成自带运行时的 self-contained 版本；
若目标机没有 .NET，请先安装运行时，或在有网络的机器上改用 self-contained 发布。

### 代码签名

发布版可以给 exe、CLI 和脚本副本做 Authenticode 签名：

```powershell
pwsh -File scripts\publish.ps1 -Sign -PfxPath C:\keys\codesign.pfx -PfxPassword '***'
```

需要在 GitHub Actions 里自动签名时，配置 `SIGNING_PFX_BASE64` 与
`SIGNING_PFX_PASSWORD` 两个 secret，推送 `v*` 标签会触发 `.github/workflows/release.yml`。

签名证书需要自行从 CA 或 Azure Trusted Signing 获取；没有证书时只能生成不受信任的
自签名，仅用于本地测试。完整说明见 [代码签名](docs/code-signing.md)。

## 发布 GitHub Releases

推荐用 tag 触发自动发布：

```powershell
git tag v0.1.0
git push origin v0.1.0
```

`.github/workflows/release.yml` 会在 tag 以 `v` 开头时：

1. 构建并发布单文件主程序；
2. 生成 `dist\AdwareButcher\AdwareButcher.exe` 和 `AdwareButcher-*.zip`；
3. 上传 `AdwareButcher-dist` artifact；
4. 自动创建对应 tag 的 GitHub Release，并附加 exe 和 zip。

手动发布也可以：GitHub 仓库页 → **Releases** → **Draft a new release** →
选择或新建 tag → 上传 `dist\AdwareButcher\AdwareButcher.exe`（或 zip）→ **Publish release**。

注意：

- tag 必须是 `v*`（例如 `v0.1.0`），否则不会触发发布工作流；
- `workflow_dispatch` 只构建并上传 artifact，不创建 Release；
- 没有代码签名证书时 exe 是未签名的，首次运行会有 SmartScreen 提示，这是预期行为。

## 清理器

1. 点“扫描本机”，读取注册表、MSI、Store、服务、计划任务、固定磁盘上的便携程序，以及开始菜单/桌面快捷方式；
2. 每行显示匹配结果：
   - 默认标签列只显示**建议卸载等级**；
   - 勾选“展示全部”后依次显示 `等级 · 厂商 · 来源路径 · 软件类型`；
   - “等级”列可点击表头，按建议卸载等级排序（默认高风险在前）；
   - 颜色：红=建议卸载（高危），橙=疑似/用户取消，绿=白名单，灰=未评级；
3. “预演模式”默认开启，只显示计划执行的命令，不动系统；
4. 取消预演后“卸载所选”：
   - 有官方卸载串就调用（MSI / Inno / NSIS 自动补静默参数）；
   - 退出码 1602/1223，或进程退出后软件仍在，记为**用户取消**；
   - 找不到卸载器、但安装目录存在时，整目录移入隔离区，并导出注册表备份；
5. 启动时会自动从已配置的 feed 检查一次标签库更新，校验 SHA-256/签名后替换本地库；也可随时点“更新标签库”手动重试。

清理器还支持**嗅探式查杀**：点“嗅探目录”并选择一个或多个文件夹，程序会递归检查其中的可执行文件，
用标签库里的产品名、公司名、文件名、目录名、证书、路径等指纹进行匹配；命中的建议卸载/候选条目会
直接加入扫描列表（来源显示为“嗅探”），并显示匹配到的“数据库标签”。选择的目录会记在本机，
之后的普通扫描也会自动对它们做嗅探，方便持续盯住下载目录、安装包目录或 D 盘软件目录。

“数据库标签”列显示的是采集报告中给该软件标注的标签（如 `流氓软件`、`捆绑软件`、`小鸟壁纸`），
来自标签库的 `tag` / `software_tag` 表，会随标签库更新下发；它和手工填写的本地标签是两套数据。

便携识别默认使用**文件夹名匹配**：只检查“目录名出现在标签库指纹里”的文件夹
（如报告里的 `360huabao`、`LuDaShi`），不再全盘遍历所有 exe。这样速度快、安装包
误报少；没入库的新软件不会自动出现，需要先人工指定目录或加规则。

需要额外目录时，到**采集器**点“指定便携目录”，选择后下次扫描生效，该目录会完整评估；
目录里已安装的软件不会被注册表去重吞掉，程序会直接扫描其中的便携版程序并自动寻找卸载入口
（包括程序目录上一级的 `unins*.exe` / `uninstall*.exe`）。安装包/下载目录可以点
“不识别目录”永久排除。
想要旧的全盘启发式扫描，CLI 加 `--portable-full`；带卸载器的目录仍不会被当成
“已验证便携”，会进入清理列表或直接过滤（手动指定的目录除外）。

隔离区在 `%LocalAppData%\AdwareButcher\local\quarantine\`，按时间分目录，附带
`manifest.json` 和 `.reg` 备份；恢复目前需手工移回。

## 采集器与清理列表

1. 切到“采集器”，扫描；
2. 找不到但确实是可疑/绿色软件的，点 **手动录入**：先选程序主体（主程序 exe），再选它的卸载入口；
   条目会保存到本机，之后每次扫描都会出现在采集器里，可点 **移除手动** 删除（只删记录，不删文件）。
3. 每行“标记”列可选 **未知 / 流氓 / 正常**；默认“未知”；
4. 勾选要上报的软件（可全选），点“导出”，生成
   `exports\collector-yyyyMMdd-HHmmss.json` 和同名 `.csv`。

**导出文件就在程序目录的 `exports` 子目录**，不会写到“我的文档”。
标记为“流氓”的条目导出 `label=rogue`，`severity` 保留你给的真实优先级（1–5）；
低优先级也是 `rogue`，合并工具同样接收。标记“正常”/“未知”的条目默认跳过。

导出同时写 `installPathPattern`：`C:\Users\<用户名>\...` 会变成 `C:\Users\*\...`，
避免换一台电脑用户名不同就匹配不上；入库使用这个模式，原始 `installPath` 只供阅读。

**清理列表**放的是“像便携程序、但无法确认”的目录（安装包、下载器、组件）。
确认没用就勾选后点“删除记录”，只删记录不删磁盘文件；下次扫描不再显示。

审核时也可以直接改 JSON 的 `label`/`severity`，再把整份 JSON 放进
`catalog\reports\`，合并时其余 `unknown` 条目会被跳过。

手动选择、记录、合并的完整操作见 [手动选择与合并操作文档](docs/manual-collect-merge.md)；
导出 JSON 每个字段的含义见 [采集导出 JSON 字段说明](docs/export-json.md)。

## 合并与发布标签库

```powershell
pwsh -File scripts\build-feed.ps1
```

不指定 `-Version` 时自动使用 `yyyy.MM.dd.N`（N 为当天第几次构建，计数在 `catalog\version-counter.json`）；需要固定版本时再加 `-Version 2026.12.31.1`。

产物：

- `catalog\master.db`：合并后的主库
- `feed\catalog.db`、`feed\manifest.json`：上传到同一个 URL 目录即可
- `feed\build.json`：本次合并的审计摘要

客户端更新：

- 界面点“更新标签库”，默认填入官方源
  `https://snowcutieowo.github.io/AdwareButcher/manifest.json`，直接确认即可；
- 命令行未配置更新源时，`update` 也使用该默认源：

```powershell
AdwareButcher.Cli update
```

换源：

```powershell
AdwareButcher.Cli feed https://example.com/adwarebutcher/manifest.json
```

自动发布用 `.github/workflows/catalog.yml`：把报告提交到 `catalog/reports/`，
配置 `CATALOG_SIGNING_KEY_PEM` secret，开启 Pages（Source 选 GitHub Actions）即可。
工作流会继承上一轮成功的 `catalog-master` artifact，避免每次从种子库重建；
修复历史库时可在 Run workflow 里填 `master_run_id` 指定继承某次构建。
签名公钥已嵌入程序（`src/AdwareButcher.Core/Update/catalog_public_key.pem`），
v0.1.1 起可以直接更新已签名 feed，不需要 `--allow-unsigned`；
v0.1.2 起内置官方 feed 默认地址，首次启动会自动检查更新，无需手填。
完整步骤、手传方式、签名与回滚见 [docs/catalog-publishing.md](docs/catalog-publishing.md)。

## CLI

```text
AdwareButcher.Cli scan [--no-portable] [--no-shortcuts] [--portable-full] [--portable-root 目录] [--no-signature] [--no-save] [--limit N] [--json 文件]
AdwareButcher.Cli sniff <目录> [更多目录] [--no-signature]
AdwareButcher.Cli db
AdwareButcher.Cli feed <manifest URL>
AdwareButcher.Cli update [--manifest URL] [--allow-unsigned]
AdwareButcher.Cli import <审核后的 JSON> [--version 版本]
AdwareButcher.Cli selftest
```

`--portable-root` 可重复，用于补扫 U 盘、移动硬盘或自定义目录。

## 数据位置

| 内容 | 路径 |
| --- | --- |
| 标签库 | `%ProgramData%\AdwareButcher\catalog\catalog.db` |
| 标签库备份 | 同目录 `catalog.previous.db` |
| 本机记录 | `%LocalAppData%\AdwareButcher\local\local.db` |
| 隔离区/日志 | `%LocalAppData%\AdwareButcher\local\quarantine|logs\` |
| 采集导出 / 诊断文件 | 程序目录 `exports\` / `exports\errors\` |

设置 `ADWAREBUTCHER_DATA_ROOT=<目录>` 可把标签库、本机记录、隔离区与日志重定向（测试/便携用）；
采集导出仍固定在程序目录的 `exports\`。

## 出错时如何反馈

- 程序出现未处理异常时，会自动生成 `exports\errors\error-yyyyMMdd-HHmmss-fff.txt`，
  弹窗里会直接显示文件路径；如果程序目录不可写，则退回到
  `%LocalAppData%\AdwareButcher\local\errors\`。
- 没有弹窗但结果异常时（例如扫描漏项、某个特殊名称的目录没识别出来），
  点右上角 **“生成诊断文件”**，会生成 `exports\errors\diagnostic-*.txt`。
- 诊断文件包含程序版本、系统与 .NET 版本、数据目录、标签库版本、
  当前清理器/采集器/清理列表的条目数量，以及最近 200 行运行日志。
  把整个 `.txt` 文件发给开发者即可排查；日常完整日志在
  `%LocalAppData%\AdwareButcher\local\logs\app-yyyyMMdd.log`。

## 安全说明

- 默认预演，不直接删东西；
- 优先官方卸载器，失败才隔离强删；
- 删除前校验路径，拒绝盘根、Windows、Program Files、用户目录等危险位置；
- 标签库更新校验 SHA-256 与 ECDSA P-256 签名，失败自动回滚；
- 规则库只存数据，不执行库里的任何命令。

## 目录结构

```text
src/AdwareButcher.Core    扫描、匹配、SQLite、更新、卸载
src/AdwareButcher.App     WPF 界面（清理器 + 采集器）
src/AdwareButcher.Cli     命令行
src/AdwareButcher.Admin   报告合并与 feed 生成
catalog/seed.db          空白种子库
catalog/reports/         审核后的报告
scripts/                 发布、feed 构建脚本
docs/                    发布流程、手动合并、导出字段文档
.github/workflows/       标签库自动构建（可选）
```

## 已知限制

- 主程序是框架依赖的单文件，目标机需要 .NET 8 Desktop Runtime；当前环境离线，未打 self-contained；
- 仓库的 feed 种子是空白库；客户端首次运行会自带演示条目，识别真实软件需导入报告或指向已发布的 feed；
- 便携识别默认只匹配标签库里的目录名，未入库的新软件不会自动发现；全盘启发式仍可能误报；
- 厂商白名单只压“没有精确产品命中”的条目；已入库的精确产品指纹（如 OfficePLUS）会优先显示；
- 厂商与签名证书只作为辅助证据，不能单独构成匹配；必须有产品名、安装目录、文件名、MSI 代码、哈希或规则等产品身份指纹，避免同一证书下的正常组件被误报；
- 隔离恢复没有图形入口；
- 未做代码签名和安装包，SmartScreen 可能提示；
- 规则合并只读 `catalog/reports/` 顶层 `*.json`。

## 参与开发

见 [CONTRIBUTING.md](CONTRIBUTING.md)。安全问题见 [SECURITY.md](SECURITY.md)。
仓库未附带 `LICENSE` 文件；如需开源发布，请先选择 MIT / Apache-2.0 等许可证。
