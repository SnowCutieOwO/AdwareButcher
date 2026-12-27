# 采集导出 JSON 字段说明

采集器点“导出”后，会在程序目录的 `exports\` 下生成两个文件：

- `collector-yyyyMMdd-HHmmss.json`：完整报告，供人工审核、导入标签库；
- `collector-yyyyMMdd-HHmmss.csv`：同样的核心字段，方便用 Excel 查看。

JSON 是 UTF-8（无 BOM），顶层是一个对象，`items` 是数组。下面按“先顶层、再单条记录”说明每个参数。

---

## 1. 顶层字段

| 字段 | 类型 | 示例 | 说明 |
| --- | --- | --- | --- |
| `exportedAt` | string | `2026-12-10T19:30:00+08:00` | 导出时间，ISO 8601 带时区。 |
| `host` | string | `DESKTOP-ABC` | 导出机器的计算机名，便于区分多台机器的报告。 |
| `catalogVersion` | string | `2026.12.20.1` | 本次扫描使用的标签库版本。审核时可判断报告基于哪版规则。 |
| `count` | number | `12` | `items` 的条数，等于本次勾选导出的软件数。 |
| `items` | array | `[...]` | 软件记录数组，每条结构见下一节。 |

顶层示例：

```json
{
  "exportedAt": "2026-12-10T19:30:00+08:00",
  "host": "DESKTOP-ABC",
  "catalogVersion": "2026.12.20.1",
  "count": 1,
  "items": []
}
```

---

## 2. 单条记录字段

| 字段 | 类型 | 示例 | 说明 |
| --- | --- | --- | --- |
| `name` | string | `示例推广助手` | 软件显示名。优先取注册表 `DisplayName` 或便携程序的 PE `ProductName`。为空时导出为 `(未命名)`。 |
| `version` | string | `3.2.1` | 显示版本；没有就是空字符串。 |
| `publisher` | string | `示例网络科技` | 厂商/发布者。没有填写时导出为 `未知厂商`。 |
| `source` | string | `注册表` | 扫描来源，可能值：`注册表`、`MSI`、`商店`、`便携`、`服务`、`快捷方式`、`手动`。 |
| `installPath` | string | `C:\Users\me\AppData\Local\DemoAssist` | 原始安装目录，供人阅读。优先安装路径，其次主程序所在目录，再其次注册表键；都没有时为 `未记录路径`。 |
| `installPathPattern` | string | `C:\Users\*\AppData\Local\DemoAssist` | 机器无关的安装目录 glob：`C:\Users\<用户名>` 自动替换为 `C:\Users\*`。入库用它，不要用 `installPath`。 |
| `mainExe` | string | `C:\...\DemoAssist.exe` | 主程序完整路径；便携程序通常有，纯注册表项可能为 `null`。 |
| `portable` | boolean | `true` | 是否被扫描器判定为便携/绿化程序（启发式结果，不等于“已确认”）。 |
| `matched` | string | `示例推广助手` | 命中的标签库软件名；未命中为空字符串。 |
| `severity` | number | `4` | 优先级 1–5：1 提示、2 低危、3 中危、4 高危、5 严重。是否入库由 `label=rogue` 决定，**不要为了通过导入而抬到 4**。 |
| `score` | number | `82` | 本次匹配得分 0–100。达到 80 为建议卸载，60–79 为疑似，低于 60 只记录。 |
| `decision` | string | `Suggest` | 匹配结论：`None`（未评级）、`Candidate`（疑似）、`Suggest`（建议卸载）、`Whitelisted`（白名单）。 |
| `label` | string | `unknown` | 审核标签：`unknown`（待审核）、`rogue`（流氓/推广）、`clean`（确认正常）。由采集器“标记”列决定：未知→`unknown`、流氓→`rogue`、正常→`clean`。 |
| `collectorVerdict` | string | `未知` | 采集器界面上选的中文标记：`未知`、`流氓`、`正常`。方便人读；程序以 `label` 为准。 |
| `uninstallString` | string/null | `"C:\...\unins000.exe" /S` | 卸载命令。注册表项来自 UninstallString；便携/手动条目来自程序目录或上一级找到的卸载入口，没有则为 `null`。 |
| `certThumbprint` | string/null | `A1B2...` | 主程序 Authenticode 证书 SHA-1 指纹；无签名或未读取到为 `null`。 |
| `certSubject` | string/null | `CN=示例网络科技, O=...` | 证书主题；无签名为 `null`。 |
| `productCode` | string/null | `{11111111-...}` | MSI ProductCode；非 MSI 为 `null`。 |
| `upgradeCode` | string/null | `{22222222-...}` | MSI UpgradeCode；非 MSI 为 `null`。 |
| `signed` | boolean | `false` | 是否带数字签名。 |
| `signatureStatus` | string | `Unsigned` | 签名校验状态：`Valid`、`Unsigned`、`NoSignature`、`UntrustedRoot`、`Expired`、`Revoked`、`Invalid`、`Missing` 等。 |
| `tags` | string[] | `["推广","捆绑"]` | 采集器里手工输入的标签；自由文本，可为空数组。 |

单条示例：

```json
{
  "name": "示例推广助手",
  "version": "3.2.1",
  "publisher": "示例网络科技",
  "source": "注册表",
  "installPath": "C:\\Users\\me\\AppData\\Local\\DemoAssist",
  "installPathPattern": "C:\\Users\\*\\AppData\\Local\\DemoAssist",
  "mainExe": "C:\\Users\\me\\AppData\\Local\\DemoAssist\\DemoAssist.exe",
  "portable": false,
  "matched": "示例推广助手",
  "severity": 5,
  "score": 88,
  "decision": "Suggest",
  "label": "rogue",
  "collectorVerdict": "流氓",
  "uninstallString": "\"C:\\Users\\me\\AppData\\Local\\DemoAssist\\unins000.exe\" /S",
  "certThumbprint": null,
  "certSubject": null,
  "productCode": null,
  "upgradeCode": null,
  "signed": false,
  "signatureStatus": "Unsigned",
  "tags": ["推广", "捆绑"]
}
```

---

## 3. 合并工具如何使用这些字段

`AdwareButcher.Admin build` / `scripts\build-feed.ps1` 只导入“已确认”的记录：

- `label` 为 `rogue`、`unwanted`、`pua`、`adware`、`malware`、`流氓`、`恶意`、`推广`、`捆绑` 之一；
- 或 `tags` 含上述词；
- 或 `severity >= 4`。

采集器导出时 `label` 只会写三种值：`unknown`、`rogue`、`clean`；人工审核时可以把
`label` 直接写成上面任意一种“确认流氓”的同义值（例如 `adware`、`pua`），合并工具都会接收。

其余 `unknown` / `clean` 条目会被跳过。导入时生成指纹的字段与权重：

| JSON 字段 | 生成的指纹 | 权重 | 说明 |
| --- | --- | --- | --- |
| `name` | `display_name_norm` | 70 | 规范化软件名。 |
| `publisher` | `publisher_norm` | 40 | 规范化厂商名；Microsoft、Google 等大型平台厂商会被跳过，不作为指纹。 |
| `installPathPattern`（缺省时用 `installPath` 泛化） | `install_dir_glob` | 50 | 机器无关的安装目录 glob；`C:\Users\<用户名>` 会替换成 `C:\Users\*`。 |
| 同上 | `folder_name` | 45 | 目录最后一段，作为“已知文件夹名”关键词，用于快速定位便携目录。 |
| `mainExe` | `file_name` | 50 | 主程序文件名；`unins*.exe`、`setup*.exe` 等安装器会被跳过。 |
| `certThumbprint` | `cert_thumbprint` | 85 | 证书指纹；Microsoft 等平台厂商的证书会被跳过，避免误报其正常组件。 |
| `productCode` | `product_code` | 90 | MSI ProductCode。 |
| `upgradeCode` | `upgrade_code` | 95 | MSI UpgradeCode。 |

没有值的字段不会生成指纹；例如便携程序通常只有名称、目录、文件名三类。

厂商和证书是**辅助证据**：匹配时必须有至少一个产品身份指纹（软件名、安装目录、目录名、文件名、MSI 代码、哈希、服务/任务或规则）同时命中，仅有“同一厂商 + 同一证书”不会判定为流氓软件。

---

## 4. CSV 字段

同一份导出的 `.csv` 使用以下列，方便快速筛选：

```text
name,version,publisher,source,install_path,install_path_pattern,main_exe,uninstall_path,portable,matched,severity,score,decision,mark,tags
```

其中 `mark` 是中文标记（未知/流氓/正常），`tags` 用 ` #` 连接。CSV 是 UTF-8 带 BOM，Excel 直接打开不会乱码。

---

## 5. 审核建议

1. 先看 `decision=Suggest` 或 `score>=80` 的条目；
2. 重点核对 `publisher`、`installPath`、`certSubject`、`signatureStatus`；
3. 确认是流氓软件后，把该条 `label` 改成 `rogue`，并按真实优先级保留 `severity`（1–5；低优先级也是 `rogue`）；
4. 确认正常就改成 `clean`，不确定保持 `unknown`；
5. 整份 JSON 放进 `catalog\reports\`，执行 `pwsh -File scripts\build-feed.ps1 -Version <版本>`；
6. 合并摘要里看 `Imported`、`Fingerprints`、`Skipped`，确认数量合理后再发布。
