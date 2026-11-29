# LanDocShare

局域网内的个人知识库共享工具。把本地报告、规程、方案建成全文索引，让同事在内网按权限检索命中片段，不出文档、不出原件。

## 主要功能

**建库与检索**
- 自动收录 `.doc/.docx/.wps`、`.ppt/.pptx/.dps`、`.pdf`（含扫描件 OCR）、`.md/.txt`
- 跳过独立表格文件（`.xls/.xlsx/.csv/.et`），报告里内嵌的表格照常提取
- 已有 `index.db + markdown` 目录可直接挂载，不必重转
- 跨库联合检索：一次查询扇出到同事的库，按人聚合结果

**共享权限**
- 两档范围：**部门共享**（中心花名册内全员可查）/ **仅本机自用**
- 只能看到命中片段和表格，没有全文预览、没有原文件下载、不暴露本机路径
- 内网围栏：离开单位网段自动停止对外共享，默认拦家用网和手机热点
- 静态 IP 直连；动态 IP 走一次性激活码绑定设备

**其他**
- 系统托盘常驻，`Alt+Space` 全局呼出
- 访问审计保留 30 天，可按人/时间/关键词筛选
- 一键分发 AI Skill 和 MCP Server（`/mcp`），给 Agent 用

## 下载直接用

去 [Releases](https://github.com/Zhengzefeng1999/LanDocShare/releases) 下载
`LanDocShare-portable-win-x64.zip`（约 87 MB），解压后双击 `LanDocShare.exe`。

**不需要安装 .NET 或任何运行时。** 压缩包里已带 `使用说明.txt` 和 `certs/hub.cer`。

## 快速开始（内网已有登记中心时）

从院内登记中心下载 `LanDocShare.zip`，解压运行 `LanDocShare.exe`。

首次启动选「新建知识库」挑选目录，或「直接挂载已有 index.db」。之后在「我的知识库」里把共享范围设成「部门共享」即可。

## 开发

```powershell
# 前端
cd src/LanDocShare.Web
npm install
npm run build
cd ../..

# 测试
dotnet test LanDocShare.sln

# 运行工作台
dotnet run --project src/LanDocShare.Desktop

# 打包发布（输出 distribution/LanDocShare.zip + latest.json）
powershell -ExecutionPolicy Bypass -File packaging/build-release.ps1
```

需要 .NET 8 SDK、Node 20+（前端依赖 vite 6 / @tailwindcss/vite 4 要求 Node 20 及以上）。

技术栈：ASP.NET Core + React/Vite + SQLite FTS5 + WebView2，Windows x64。

## 端口

| 端口 | 用途 |
|---|---|
| 8766 | 知识库检索服务 |
| 8767 | 登记中心（可选，一台机器开即可） |

## 接口

`/api/search` `/api/tables` `/api/health` `/libraries` `/register` `/mcp`

所有接口按库校验访问权限，与网页端一致。

## LICENSE

见 [LICENSE](LICENSE)。
