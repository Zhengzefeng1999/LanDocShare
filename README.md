# LanDocShare（重构版 v1.0）

**局域网个人知识库安全共享工作台**：让每位职工都能一键建立本地知识库（或直接挂载已有的 `index.db + markdown` 目录），并在单位内网中按**指定同事**安全共享知识检索能力。

## 核心特性与安全边界

1. **严格锁死内容安全红线（一刀切不分级）**
   - 对外所有接口（网页、同事客户端、AI Skill、MCP Server）**永远只返回「命中片段（同篇最多 3 处上下文窗口）+ 文档内嵌结构化表格」**；
   - 物理层面不开放任何原文全文预览、不提供原文件下载、不暴露本机源文件路径（`source_path`）。
2. **明确文档收录范围（剔除独立表格文件）**
   - 自动收录报告与文字文档：`.docx / .doc / .wps`、`.pptx / .ppt / .dps`、`.pdf`（含扫描件 OCR）、`.md / .txt`；
   - **明确排除独立表格文件（`.xlsx / .xls / .csv / .et` 一律跳过）**，避免计算中间文件污染知识库；报告内部嵌着的成果汇总表照常精准提取。
3. **支持「直接挂载已有个人知识库」（零重转秒开）**
   - 已有 `index.db` 与 `markdown/` 文件夹的职工，无需重新转换文档，直接在「我的知识库 → 直接挂载已有 index.db」中指定路径即可秒级上线；
   - 对旧版 `jieba` 分词库采用**非侵入式只读挂载 + 旁路 trigram 衍生索引**，绝不修改原 `index.db` 一字节，不影响原有的本地检索工具。
4. **强制单位内网运行围栏 + 静态 IP 与设备绑定 + 三级分权**
   - **离网自动熔断**：默认阻断 `192.168.0.0/16` 家用网与个人手机热点段，并支持预置院内登记中心公钥签名锚点校验；离开单位内网 0 秒自动锁定对外共享；
   - **静态 IP + 设备绑定**：授权的固定 IP 可直接访问。动态 IP 设备默认需通过 HTTPS 地址和一次性配对码绑定（未部署证书的隔离内网，可由管理员在设置中显式开启 HTTP 配对兼容并承接明文提示；浏览器配对有效期为 30 天）。「严格仅认静态 IP」仍可按需启用；
   - **三级角色体系**：`SuperAdmin`（超管任命管理员/管理协同中心）、`Admin`（管理员管理普通成员与分中心）、`Member`（普通成员极简 3 页界面，禁用全院开放与管理员设置）。
5. **一体化工作台与检索协议**
   - 库主工作台支持**跨库并发联合检索**。同事的浏览器只查询当前节点对自己开放的库，可通过直达链接进入其他节点，由目标节点验证权限。
   - 保留核心检索与心跳 API（`/api/search`、`/api/tables`、`/api/health`、`/libraries`、`/register`）与 **MCP Server（`/mcp`）**。网页和 MCP 统一按库验证访问权限。

HTTPS 证书、版本升级和院内验收步骤见[修复报告](修复报告.md)。

## 快速构建与运行

```powershell
# 1. 构建前端静态资源
cd src/LanDocShare.Web
npm install
npm run build
cd ../..

# 2. 运行全套自动化测试
dotnet test LanDocShare.sln

# 3. 启动桌面工作台（含系统托盘 + Alt+Space 全局呼出）
dotnet run --project src/LanDocShare.Desktop

# 4. 独立登记中心模式（也可直接在桌面工作台「设置」里一键开启）
dotnet run --project src/LanDocShare.Desktop -- --registry --port 8767

# 5. 一键打包发布产物（输出至 distribution/LanDocShare.zip）
powershell -ExecutionPolicy Bypass -File packaging/build-release.ps1
```
