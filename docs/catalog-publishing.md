# 标签库合并与发布

这条链路把“别的电脑上采集到的报告”变成“所有客户端都能更新到的标签库”。

```
采集器导出 JSON
      │
      ▼
人工审核：把确认的条目 label 改成 rogue，并按真实优先级保留 severity 1–5
      │
      ▼
AdwareButcher.Admin build
      │   ├─ catalog\master.db     合并后的主库
      │   └─ feed\catalog.db       发布文件
      │      feed\manifest.json    版本 + SHA-256 + 可选签名
      ▼
上传到静态托管（GitHub Pages / OSS / Nginx …）
      │
      ▼
客户端：AdwareButcher.Cli feed <manifest URL>  →  update
```

日常只有两步：**收集报告并审核**、**跑一次合并**。发布可以交给 GitHub Actions，也可以手工上传。

v0.1.2 起客户端内置了官方源：界面“更新标签库”会默认填入
`https://snowcutieowo.github.io/AdwareButcher/manifest.json`；CLI 未配置时 `update` 也用它。
自建源仍可用 `AdwareButcher.Cli feed <manifest URL>` 覆盖。

---

## 一、一次性准备

### 1. 种子库

仓库里已带一个空种子库 `catalog\seed.db`。需要重建时：

```powershell
dotnet run --project src\AdwareButcher.Admin -- init --out catalog\seed.db --force
```

种子库只是“空白表结构 + 初始版本”。合并默认从现有的 `catalog\master.db` 继续追加；只有 master 不存在，或显式加 `-RebuildFromSeed` 时，才从种子库重建。不要手工改 `seed.db`，要加规则就加报告。

### 2. 签名密钥（建议）

```powershell
$ec = [System.Security.Cryptography.ECDsa]::Create(
    [System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256'))
[IO.File]::WriteAllText("$PWD\catalog-private.pem", $ec.ExportPkcs8PrivateKeyPem())
[IO.File]::WriteAllText("$PWD\catalog-public.pem",  $ec.ExportSubjectPublicKeyInfoPem())
```

- `catalog-private.pem`：只放在本机或 GitHub Secret，**绝不能提交**。
- `catalog-public.pem`：改名 `catalog_public_key.pem`，随客户端放在
  `AdwareButcher.exe` 同目录，或 `%ProgramData%\AdwareButcher\catalog\catalog_public_key.pem`。

不签名也能发布，但客户端必须加 `--allow-unsigned`，只建议内网测试使用。

---

## 二、本地合并与导出

1. 把审核过的报告放进 `catalog\reports\`（当前只读取该目录顶层的 `*.json`）。
2. 运行：

```powershell
pwsh -File scripts\build-feed.ps1
```

不指定 `-Version` 时自动生成 `yyyy.MM.dd.N`，N 是当天第几次构建（计数保存在 `catalog\version-counter.json`）。

默认会读取已有的 `catalog\master.db` 继续合并；如果要从空白种子库完全重建，加 `-RebuildFromSeed`。

带签名：

```powershell
pwsh -File scripts\build-feed.ps1 -Key C:\keys\catalog-private.pem
```

需要固定版本号时：

```powershell
pwsh -File scripts\build-feed.ps1 -Version 2026.12.31.1
```

产物：

| 文件 | 用途 |
| --- | --- |
| `catalog\master.db` | 合并后的 SQLite 主库，本地留档/检查用（已在 `.gitignore` 中，不提交） |
| `feed\catalog.db` | 要上传的标签库 |
| `feed\manifest.json` | 要上传的清单（版本、SHA-256、签名） |
| `feed\build.json` | 每个报告接受/跳过多少条，审计用 |

合并规则：

- 只接受 `label` 为 `rogue/unwanted/pua/adware/malware/流氓/恶意/推广/捆绑`、`tags` 含这些词，或 `severity >= 4` 的条目；
- 其余记为“跳过”，不会进库；
- 同一软件按规范化名称合并，重复报告/重复指纹自动忽略；
- 不传 `--version` 时按 `yyyy.MM.dd.N` 自动递增（N 为当日第几次构建）；显式传 `--version` 则原样使用，且不更新计数器。
- CI 构建会自动把 `catalog\version-counter.json` 提交回 `main`，所以同一天多次发布不会重号。

验证产物：

```powershell
dotnet run --project src\AdwareButcher.Admin -- verify --manifest feed\manifest.json
```

签名验证需要公钥在清单同目录（或 `--public-key` 指定）。

---

## 三、方案 A：GitHub Actions 自动发布（推荐）

### 仓库准备

1. 把整个项目推到 GitHub（Pages 对公开仓库免费；私有仓库需要账号支持 Pages）。
2. 仓库 **Settings → Pages → Build and deployment → Source** 选 **GitHub Actions**。
3. 仓库 **Settings → Secrets and variables → Actions** 新建 secret：
   - 名称：`CATALOG_SIGNING_KEY_PEM`
   - 值：`catalog-private.pem` 的完整内容（含 BEGIN/END 行）。

### 发布

- 把审核后的报告提交到 `catalog/reports/` 并 push；
- 或 Actions 页面手动 **Run workflow**，可填版本号和发布说明；
- 构建前会从最近一次成功的 catalog run 下载 `catalog-master` artifact，作为本次的 master 继续合并；
- 工作流会构建、签名、上传 `feed` 到 Pages，并把更新后的 `catalog/master.db` 作为新 artifact 保留；
- 历史库损坏或需要从旧 master 修复时，手动运行并填 `master_run_id`（例如旧构建的 run id），即可指定继承哪一轮的 master。

发布后的清单地址：

```
https://<用户名>.github.io/<仓库名>/manifest.json
```

在客户端执行一次：

```powershell
AdwareButcher.Cli feed https://<用户名>.github.io/<仓库名>/manifest.json
AdwareButcher.Cli update
```

之后在图形界面点“更新标签库”即可。

> 如果仓库名本身是 `<用户名>.github.io`，地址是 `https://<用户名>.github.io/manifest.json`。

### 更新公钥

换密钥后，记得把新的 `catalog_public_key.pem` 随客户端一起更新；旧客户端无法验证新签名。
客户端优先读取 exe 同目录或 `%ProgramData%\AdwareButcher\catalog\catalog_public_key.pem`，
找不到时使用编译进 `AdwareButcher.Core` 的内置公钥（`catalog/catalog_public_key.pem` 是它的副本，可安全提交）。
因此普通发版只需替换内置公钥；临时换钥也可以直接放一个同名 PEM 到 exe 旁边。

---

## 四、方案 B：手工上传

1. 本地执行 `scripts\build-feed.ps1`；
2. 把 `feed\catalog.db` 和 `feed\manifest.json` 上传到**同一个目录**，例如：
   - `https://example.com/adwarebutcher/catalog.db`
   - `https://example.com/adwarebutcher/manifest.json`
3. 清单里的 `url` 默认是相对路径 `catalog.db`，会相对清单地址解析，所以同目录上传即可；
4. 如果数据库放在别的地址（例如对象存储），构建时加：
   ```powershell
   pwsh -File scripts\build-feed.ps1 -BaseUrl https://cdn.example.com/adwarebutcher
   ```
   清单里的 `url` 会变成该前缀下的 `catalog.db`。
5. 客户端设置清单地址并更新。

任何能提供静态文件的服务器都可以；不需要后端接口。

---

## 五、客户端侧规则

- 清单地址存在本地 `setting` 表的 `catalog.feed_url`；
- `update` 会校验 SHA-256、签名，并在版本号与本地不同时替换 `catalog.db`（相同则跳过；不比较大小，因此发布旧版本号也可用于回滚）；
- 旧库备份为 `catalog.previous.db`，更新失败会自动回滚；
- 清单里的 `minAppVersion` 目前只做记录，客户端未强制拦截；
- 未签名 feed 默认拒绝，只能显式 `--allow-unsigned`。

---

## 六、安全与维护

- 私钥只存在于本机/GitHub Secret；泄露后立即换钥并重发公钥。
- 报告只含元数据，但仍建议审核时删掉与规则无关的机器信息。
- 报告进 Git 后可审计“某条规则是谁、什么时候加的”。
- 回滚：重新发布旧版本号或旧 `catalog.db` 即可；客户端发现版本号不同就会替换（相同则跳过）。
- 不要手工改 `master.db`：下一次构建会把它当基底继续合并；要永久保留的规则请落到报告，或同时更新种子库。
