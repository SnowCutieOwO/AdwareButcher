# 贡献指南

## 开发环境

- Windows 10/11 x64
- .NET 8 SDK
- PowerShell 7（脚本使用 `pwsh`）

```powershell
dotnet build AdwareButcher.sln -c Release
dotnet run --project src/AdwareButcher.Cli/AdwareButcher.Cli.csproj -c Release -- selftest
```

修改扫描、匹配或卸载逻辑时，请同时补 `selftest` 用例；提交前确认 0 警告 0 错误。

## 提交规则

- 不要提交 `bin/`、`obj/`、`dist/`、`feed/`、本机扫描数据、采集导出或任何私钥；
- 标签库规则只提交到 `catalog/reports/`，并且只保留审核过的条目；
- 采集报告可能含用户名路径，提交前确认已泛化或脱敏；
- 不要提交 `catalog-private.pem`、`*.pfx`、`*.key`。

## 标签库贡献

1. 用采集器导出 JSON；
2. 把确认的条目改成 `label: "rogue"`，保留真实 `severity`（1–5）；
3. 把文件放到 `catalog/reports/`；
4. 运行 `pwsh -File scripts/build-feed.ps1` 本地验证；
5. 提交 PR，说明软件名、行为、来源和优先级依据。

## 代码风格

- 保持零第三方依赖（SQLite 走系统 `winsqlite3.dll`，JSON 用 `System.Text.Json`）；
- 公共逻辑放 `AdwareButcher.Core`，界面逻辑不要直接做注册表/文件操作；
- 新增匹配指纹时，写清楚 `kind`、权重和误报边界。
