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

## 检索状态和排查

LanDocShare 1.3.8 配套 lan-lib-search 3.5。中心升级后，已安装的 Skill 可在其目录执行 `python scripts/query.py selfupdate`，再用 `python scripts/query.py whoami` 核对版本和中心认定身份。未填写本地姓名也可以通过固定 IP 或只读凭据认证。

- 检索状态按节点统计。一个共享两座库的节点算一次应答。没有匹配文件的成功查询也计入应答。Skill 的 JSON 通过 `complete` 表示选定范围是否查全，旧服务缺少统计时保留未知。
- 中心代理并发上限为 8，总预算为 8 秒。桌面端和中心只在预算允许时补查已中断的连接及未要求等待的 502、503，每个目标最多一次。超时、身份拒绝、权限不足和限流不会触发自动重发。旧直连默认 3 秒，按节点调整为 2 至 6 秒。
- 管理员可在共享管理的共享节点列表上方展开“检索健康统计”。统计范围为本机发起的联合检索和本机中心代理的目标请求，其他电脑直连的检索不会进入这份统计。成功应答的平均耗时不含排队。未获得当前心跳的节点显示“待确认”。
- 中心状态目录下的 `search-diagnostics` 按天保存查询时间、请求编号、通道、公开节点标识、排队和处理耗时、状态码、分类、补查次数及命中数。写入时清理七个自然日之前的文件。新诊断记录不含检索正文、凭据或地址。库端访问流水通过 `request_id` 关联，重复拒绝仍按原有策略合并。旧版本的历史失败无法补出具体原因。

## 下载直接用

去 [Releases](https://github.com/Zhengzefeng1999/LanDocShare/releases) 下载。**只有一个自包含包**（v1.2.28 起）：

| 文件 | 怎么用 |
|---|---|
| `LanDocShare-Setup-版本.exe`（约 66 MB） | 双击安装。装完桌面和开始菜单里有 LanDocShare，可勾选开机自动启动，能在「应用和功能」里卸载 |
| `LanDocShare-v版本-win-x64.zip`（约 93 MB） | 不想安装就选它。解压出来是一个 `LanDocShare` 文件夹（内含 `使用说明-免安装版.txt` 和 `certs/hub.cer`），放到固定位置后双击 `LanDocShare.exe` |

两种都是**同一个自包含包**：程序、.NET 运行时、Edge WebView2 运行时需要的部分全在里面，
不需要单独装 .NET，也不需要管理员权限。装好之后都能在工作台里一键更新，
更新脚本换的也是同一份文件。早先那种「标准包 + 便携包」两种包互相不能覆盖更新的分叉已经取消。

安装包默认装在当前用户的 `%LOCALAPPDATA%\Programs\LanDocShare`，安装时可以改到别的目录（比如 D 盘）。
没有「为所有用户安装」的选项：装进 Program Files 后普通用户没有写权限，一键更新会失败。

任务栏图标需要手动固定一次：打开 LanDocShare 窗口后，在任务栏图标上点右键 →「固定到任务栏」。
Windows 不允许安装程序代劳，所以安装包里没有这一项。

## 快速开始（内网已有登记中心时）

从院内登记中心首页「下载桌面工作台」拿自包含安装包，装上后双击 `LanDocShare.exe`。

首次启动在「我的知识库」里二选一：

- **选择文件夹建库** —— 挑一个放报告/规程/方案的文件夹，程序自己转文本、建索引；
- **挂载已有知识库** —— 你已经有 `index.db + markdown` 目录（比如以前用别的工具生成的），
  直接指过去只读旁路挂载，原库一个字节都不改。所有成员都能用，不限于管理员。

建完在**那张卡片上**逐库设置共享范围（「部门共享」或「仅本机自用」）——
不需要再去「共享与同事」页切换，那里只维护花名册与角色。

## 正式发版验收

正式发版包括桌面包、院内主中心和规划院 Skill 管理平台。主中心升级后，发版人还要核验平台的 `lan-lib-search`。以下步骤适用于正式签名和离线签名两条路径，本机联调无需执行。

1. 完成版本核对、测试、正式包签名与下载包校验。核对 GitHub Release 的安装程序、分发 ZIP 和更新 ZIP。
2. 备份并升级主中心，确认健康、更新清单和实际下载包均符合预期。确认旧桌面端能看到新版本，升级确认框可取消、可重试。
3. 使用下方命令核对中心与发布源码。需要发布新版 Skill 时加 `--publish` 和本次的 `--notes`。脚本从中心取包，核对脚本、说明及公用站点配置，按脚本版本生成平台版本号（如 `3.5` 对应 `3.5.0`）。
4. 脚本从平台将最新版装入临时目录，检查版本、文件清单和逐字节内容，再运行 `selfupdate --check` 连接主中心。平台有旧版时，脚本还会在另一临时目录安装上一版并升级，重新核对内容。所有检查通过后再记录发布完成。

```powershell
# 替换为本机已安装的管理工具路径。站点配置默认读取 packaging/site_defaults.local.json
$cli = "<ghy-skill-manager 目录>/scripts/skill_cli.py"
python packaging/publish_skill.py --cli $cli --publish --notes "填写本次 Skill 更新说明"

# 只核验已发布版本。也可用 --hub-config 指定受信任的中心下发配置
python packaging/publish_skill.py --cli $cli
```

在可信内网核对管理平台地址，使用原发布者或管理员身份。脚本使用 `SKILL_UPLOADER` 和 `SKILL_PASSWORD`，缺少时交互输入。不要将口令写入命令行、仓库或日志。平台仅上传院内中心下发的三个文件，禁止混入个人配置、令牌和测试文件。

平台已有同版本时只核验。遇到网络中断、版本回退、内容不一致或校验失败，先查询平台上实际存在的版本，保留旧版，禁止覆盖或删除重传。需要修正相同版本的内容时递增 Skill 版本，重新发布中心后再同步平台。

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

检索类接口逐个请求校验来源：中心花名册登记的固定 IP，或已绑定设备（含 Wi-Fi 激活码换来的只读凭据）的签名；只有**回环地址且带本机管理令牌**的请求才是库主。浏览器配对码机制已下线（接口保留 410，仅为旧客户端给出明确说明）。

## LICENSE

见 [LICENSE](LICENSE)。
