# 手动选择、记录与合并（简单操作文档）

这份文档只讲一件事：**在一台电脑上把可疑软件勾出来，导出报告，审核后合并进标签库。**

适合：测试新软件、给标签库补充样本、把多台电脑的发现汇总。

---

## 1. 准备

1. 双击 `AdwareButcher.exe`（单文件主程序）。
2. 目标机需要 .NET 8 Desktop Runtime；没有就先安装。
3. 第一次运行会创建本地数据：
   - 标签库：`%ProgramData%\AdwareButcher\catalog\catalog.db`
   - 本机记录：`%LocalAppData%\AdwareButcher\local\local.db`
   - 导出：**程序所在目录的 `exports\`**

> 程序默认以管理员启动（卸载需要）。采集/导出本身不需要管理员。

---

## 2. 扫描并手动勾选

1. 打开程序，切到 **采集器** 页签。
2. 点 **扫描本机**。会扫描：
   - 注册表安装列表、MSI、Store；
   - 固定磁盘上的便携/绿化程序；
   - 开始菜单、桌面、快速启动里的快捷方式。
3. 如果软件在 U 盘、移动硬盘或自定义目录：
   - 点 **指定便携目录**，可多选；添加后提示“下次扫描生效”，再点一次 **扫描本机**；
   - 指定目录里的程序与卸载入口会被保留，即使同一目录在注册表里已有安装记录，也不会被去重过滤；
   - 安装包/下载目录点 **不识别目录** 永久排除。
4. 扫描没有发现、但你知道它是可疑软件时，点 **手动录入**：
   - 第一步选择**程序主体**（主程序 exe）；
   - 第二步选择**卸载入口**（取消表示没有卸载入口；不能与主程序相同）；
   - 条目写入本机数据库，之后每次扫描都会出现在采集器，可重复使用；
   - 要删除手动条目时，在采集器勾选它，点 **移除手动**（不会删除磁盘文件）。
5. 用搜索框过滤名称/厂商/路径；不确定的可以勾 **展示全部** 看厂商、路径、类型。
6. 每行“标记”列选 **未知 / 流氓 / 正常**（默认“未知”），再在左侧勾选要上报的软件。
   可以 **全选**、**清空选择**；只勾真正可疑的，不要整机全传。
7. 切到 **清理列表**：这里是不会被当成“已验证便携”的目录（安装包、下载器、组件）。
   确认无用就勾选后点 **删除记录**，只删记录、不删文件，下次扫描不再出现。

判断参考：

- 名字含“推广、助手、加速、清理、优化、壁纸、导航、输入法、浏览器”等，且厂商陌生；
- 安装路径在 `AppData`、`ProgramData`、临时目录，或目录名随机；
- 没有卸载器，或卸载器是假的；
- 同一厂商装了一串不相关软件；
- 便携程序没有版本信息、没有官网、释放驱动/服务。

---

## 3. 导出报告

1. 点 **导出**。
2. 生成两个文件到程序目录 `exports\`：
   - `collector-yyyyMMdd-HHmmss.json`：给合并工具用；
   - 同名 `.csv`：给 Excel/人看。
3. 导出不会删除、不会修改任何软件。

JSON 每个字段的完整含义见 [采集导出 JSON 字段说明](export-json.md)。下面是核心字段示例：

```json
{
  "name": "示例推广助手",
  "displayName": "示例推广助手",
  "publisher": "示例网络科技",
  "installPath": "C:\\Users\\me\\AppData\\Local\\DemoAssist",
  "mainExe": "DemoAssist.exe",
  "type": "portable",
  "uninstallString": "\"C:\\Users\\me\\AppData\\Local\\DemoAssist\\unins000.exe\"",
  "label": "unknown",
  "collectorVerdict": "未知",
  "severity": 3,
  "tags": [],
  "certThumbprint": "",
  "certSubject": "",
  "productCode": "",
  "upgradeCode": "",
  "signed": false,
  "signatureStatus": "Unsigned"
}
```

- `label`：由采集器“标记”列决定——未知→`unknown`、流氓→`rogue`、正常→`clean`；
- `severity`：1–5，5 最严重；
- `tags`：自由标签，例如 `["推广", "捆绑"]`；
- `installPath`/`mainExe`：合并时用来生成路径/文件名指纹；
- `uninstallString`：注册表卸载命令；便携程序/手动录入在程序目录或上一级找到的卸载入口也会写在这里。

---

## 4. 人工审核并“记录”

用记事本/VS Code 打开 JSON，只改需要确认的条目：

1. 把 `label` 从 `unknown` 改成 `rogue`；
2. 把 `severity` 提到 `4` 或 `5`；
3. 在 `tags` 里加标签，如 `["推广", "捆绑", "浏览器劫持"]`；
4. 建议保留 `name`、`publisher`、`installPath`、`mainExe`、证书字段，这些会变成指纹。

示例：

```json
{
  "name": "示例推广助手",
  "publisher": "示例网络科技",
  "installPath": "C:\\Users\\me\\AppData\\Local\\DemoAssist",
  "mainExe": "DemoAssist.exe",
  "label": "rogue",
  "severity": 5,
  "tags": ["推广", "捆绑"]
}
```

保存后，这份 JSON 就是“审核后的报告”。

> 合并规则：`label` 是 `rogue/unwanted/pua/adware/malware/流氓/恶意/推广/捆绑`，
> 或 `tags` 含这些词，或 `severity >= 4`，才会被导入；其余 `unknown` 条目跳过。
> 所以一份全机报告里只确认几条也没关系。

---

## 5. 合并进标签库

### 方法 A：本机手动合并（推荐先这样试）

把审核后的 JSON 放到：

```text
catalog\reports\
```

然后运行：

```powershell
pwsh -File scripts\build-feed.ps1 -Version 2026.12.31.1
```

产物：

```text
catalog\master.db        合并后的主库
feed\catalog.db          可发布的标签库
feed\manifest.json       版本、SHA-256、签名
feed\build.json          本次合并摘要
```

查看摘要里的 `Imported` / `Fingerprints` / `Skipped`，确认数量合理。

### 方法 B：提交到仓库，让 GitHub 自动构建

1. 把审核后的 JSON 提交到 `catalog/reports/`；
2. 推送到 GitHub；
3. `.github/workflows/catalog.yml` 会自动构建、签名、发布到 Pages；
4. 在 Actions 里看 `catalog` 工作流是否成功。

需要在仓库 Secrets 里配置 `CATALOG_SIGNING_KEY_PEM`（ECDSA P-256 私钥 PEM）。
没有签名密钥时只能本机构建，客户端会拒绝未签名 feed（除非显式 `--allow-unsigned`）。

### 方法 C：手工上传

把 `feed\` 里的 `catalog.db` 和 `manifest.json` 上传到同一个 URL 目录，
例如 `https://example.com/adwarebutcher/`。客户端填 `.../manifest.json` 即可。

---

## 6. 客户端更新标签库

在目标机：

```powershell
AdwareButcher.Cli feed https://example.com/adwarebutcher/manifest.json
AdwareButcher.Cli update
```

或打开主程序点 **更新标签库**，第一次会提示填 feed 地址。

更新成功后重新扫描，新规则就会生效。更新会：

1. 下载 `manifest.json`；
2. 校验 SHA-256；
3. 校验 ECDSA P-256 签名（有公钥时）；
4. 备份旧库为 `catalog.previous.db`；
5. 替换并重新打开校验版本。

任何一步失败都会保留旧库。

---

## 7. 常见问题

**Q：导出的文件在哪？**
A：程序目录的 `exports\`，不是“我的文档”。

**Q：为什么只导入了几条？**
A：`label=rogue`（或 tags 含“流氓/推广/捆绑”等）的条目会导入；`severity>=4` 也会作为
“已确认”导入。低优先级条目请保留 `severity=1..3`，只改 `label=rogue`，不要为了导入抬到 4。

**Q：合并后客户端没变化？**
A：检查 `feed\manifest.json` 的版本是否比客户端新；客户端不会比较版本大小，
版本不同就替换（可用于回滚）。

**Q：便携程序没扫到？**
A：默认只按“目录名关键词”找已知便携目录。新软件先在采集器“指定便携目录”手动添加，
或把目录名加进标签库；需要旧的全盘启发式时用 CLI `--portable-full`。
目录里必须有 `.exe`（安装包/压缩包不算）。

**Q：换一台电脑，路径里的用户名不同怎么办？**
A：导出同时生成 `installPathPattern`，`C:\Users\<用户名>\...` 会变成 `C:\Users\*\...`；
导入用这个模式生成指纹，原始 `installPath` 只供阅读。

**Q：会误报吗？**
A：会。便携识别和名称匹配都是启发式的，所以才有“人工勾选 → 审核 → 合并”这一层。
确认是正常软件就不要勾；已经误报的可以在报告里删掉。

**Q：报告里会有隐私吗？**
A：报告包含软件名、厂商、安装路径、证书等元数据，不含文件内容。路径可能含用户名，
外发前可自行替换；只传确认可疑的条目。

---

## 8. 一句话流程

```text
采集器扫描 → 勾选可疑项 → 导出 JSON → 改 label/severity/tags →
放进 catalog\reports\ → build-feed.ps1 → 上传 feed → 客户端 update
```
