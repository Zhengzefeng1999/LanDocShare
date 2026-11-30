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

去 [Releases](https://github.com/Zhengzefeng1999/LanDocShare/releases) 下载，两种方式任选其一（v1.2.28 起提供）：

| 文件 | 适合谁 | 怎么用 |
|---|---|---|
| `LanDocShare-Setup-版本.exe`（约 66 MB） | 大多数人 | 双击安装。装完桌面和开始菜单里有 LanDocShare，可勾选开机自动启动，能在「应用和功能」里卸载 |
| `LanDocShare-v版本-win-x64.zip`（约 93 MB） | 不想安装的人 | 解压出来是一个 `LanDocShare` 文件夹（内含 `使用说明.txt` 和 `certs/hub.cer`），放到固定位置后双击 `LanDocShare.exe` |

**都不需要安装 .NET 或任何运行时，也不需要管理员权限。** 装好之后都可以在工作台里一键更新。

安装包默认装在当前用户的 `%LOCALAPPDATA%\Programs\LanDocShare`，安装时可以改到别的目录（比如 D 盘）。
没有「为所有用户安装」的选项：装进 Program Files 后普通用户没有写权限，一键更新会失败。

任务栏图标需要手动固定一次：打开 LanDocShare 窗口后，在任务栏图标上点右键 →「固定到任务栏」。
Windows 不允许安装程序代劳，所以安装包里没有这一项。

另有一个体积小得多的标准包 `LanDocShare.zip`（中心一键更新用的就是它），**需要机器上装有 .NET 8 桌面运行时和 ASP.NET Core 运行时**；没装的话请用上面两种。两种包不能互相覆盖更新。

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

# 正式发包（会跑全部测试；必须有发版私钥，否则中止且不动已发布的文件）
powershell -ExecutionPolicy Bypass -File packaging/build-release.ps1

# 本机联调用的未签名包（输出到 distribution/local/，不对外发布）
powershell -ExecutionPolicy Bypass -File packaging/build-release.ps1 -Local -SkipTests

# 私钥不在这台机器上：先出未签名包，拿去离线机签名，再拿回来验签发布
python packaging/release_key_tool.py --key-file <U 盘上的私钥.pem> sign <暂存目录>/latest.json
powershell -ExecutionPolicy Bypass -File packaging/build-release.ps1 -PublishStaged <暂存目录>

# 便携版（自带运行时，不走一键更新）
powershell -ExecutionPolicy Bypass -File packaging/build-release-portable.ps1
```

需要 .NET 8 SDK、Node 20+（前端依赖 vite 6 / @tailwindcss/vite 4 要求 Node 20 及以上）。

技术栈：ASP.NET Core + React/Vite + SQLite FTS5 + WebView2，Windows x64。

## 端口

| 端口 | 用途 |
|---|---|
| 8766 | 知识库检索服务（每台机器；HTTP，可按库配置 HTTPS） |
| 8769 | 登记中心（可选，一台机器开即可；HTTPS，自签名证书 + SHA-256 指纹固定） |

8767 是已停用的老中心端口，代码里的默认值只为兼容旧配置。

## 接口

| 类别 | 接口 |
|---|---|
| 检索（每台机器） | `/api/search` `/api/tables` `/api/health` `/api/info` `/api/meta` `/api/tree` `/api/list` `/api/recent` `/mcp` |
| 联合检索（每台机器） | `/api/v2/federated/libraries` `/api/v2/federated/search` `/api/v2/federated/tables` |
| 本机管理（仅回环 + 本机令牌） | `/api/v2/admin/*` `/api/v2/account/*` |
| 登记、发现、更新（中心） | `/register` `/libraries` `/api/update` `/download` `/skill.zip` `/api/anchor-challenge` |
| 账号与花名册（中心） | `/api/v2/auth/login` `/api/v2/auth/refresh` `/api/v2/hub/*` |

检索类接口逐个请求校验来源：中心花名册登记的固定 IP、已绑定设备的签名，或浏览器配对令牌；只有**回环地址且带本机管理令牌**的请求才是库主。

## LICENSE

见 [LICENSE](LICENSE)。
