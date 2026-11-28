# LanDocShare 架构收口补丁应用与部署指引

本补丁包已完成以下彻底清理（保持与仓库完全一致的相对路径）：

1. **彻底移除「仅指定同事共享」与「单位内网全员」**
   - `SecurityServices.cs` / `DiscoveryAndFederation.cs` / `LanDocRuntimeHost.cs` / `WorkbenchForm.cs`：运行时仅保留 `Department`（中心花名册全员，含各下属专业所）与 `LocalOnly`（仅本机自用）两档；移除 `LanOpen` 与 `AllowedPeers` 鉴权分支。
   - `AppModels.cs`：将旧枚举值 `People` / `Lan` 标为 `[Obsolete]` 仅作老 `workspace.json` 反序列化防崩溃兼容，旧 Python 迁移逻辑改为 `Department`。
   - `LibraryServerBuilder.cs`：下线 5 个废弃 `/api/v2/admin/peers/*` 手动指定同事接口（统一返回 `410 Gone`）。
2. **统一「部门（43 人中心全员）」与「专业所（防洪减灾所/综合所等）」概念**
   - `OrgUsersPanel.tsx` / `HelpModal.tsx` / `AuditAndAiAndSettings.tsx` / `SearchWorkspace.tsx` / `README.md`：全部统一为「部门成员与角色管理」「所属专业所」「部门联合检索」「共享与成员管理」。
3. **修复构建残留与自动化测试**
   - `packaging/build-release.ps1`：构建前端前自动清空 `src\LanDocShare.Server\wwwroot\assets`，避免历史哈希 JS 堆积。
   - `V11FeatureTests.cs` / `LibraryAccessPolicyTests.cs` / `LanDocRebuildTests.cs` / `SettingsAndTransportTests.cs`：全面对齐“部门共享 = 中心花名册全员互通（跨专业所放行、未入名单 IP 拦截）”的新语义。

---

## 一、本地一键覆盖、测试并打包（PowerShell）

假设本补丁包已下载到 `D:\Downloads\LanDocShare-rebuild-refactor-patch.zip`，在本地 PowerShell 执行：

```powershell
# 1. 解压覆盖到仓库目录
Expand-Archive -Path "D:\Downloads\LanDocShare-rebuild-refactor-patch.zip" -DestinationPath "D:\工作\LanDocShare-rebuild" -Force

# 2. 进入仓库，构建前端 + 跑全套测试 + 生成发布包
Set-Location "D:\工作\LanDocShare-rebuild"
powershell -ExecutionPolicy Bypass -File .\packaging\build-release.ps1
```

若一切顺利，脚本会自动通过 `npm run build` 和 `dotnet test`，并输出最新安装包：
- `D:\工作\LanDocShare-rebuild\publish\LanDocShare\`（可直接运行）
- `D:\工作\LanDocShare-rebuild\distribution\LanDocShare.zip` 与 `latest.json`（用于办公机/全员一键升级）

---

## 二、部署到本机与办公机（可直接发给本地 pi-web remote agent 执行）

如果你要交给本地 `pi-web` 的 remote agent 自动执行，可直接把下面这段指令发给它（替换补丁包路径和办公机地址即可）：

```text
请帮我完成 LanDocShare-rebuild 的补丁应用、测试构建和双机部署：
1. 把 LanDocShare-rebuild-refactor-patch.zip 解压覆盖到 D:\工作\LanDocShare-rebuild（保留原有 site_defaults.local.json 和数据目录）。
2. 在 D:\工作\LanDocShare-rebuild 执行 packaging\build-release.ps1，确认 npm run build、dotnet test 和 dotnet publish 全部通过。
3. 停止本机正在运行的 LanDocShare 进程，将 publish\LanDocShare 更新到本机运行目录并重启。
4. 通过内网将 distribution\LanDocShare.zip 和 distribution\latest.json 部署/同步到我的办公机（或放置到登记中心发版目录触发客户端一键更新），并验证办公机重启后「共享与成员管理」和「部门共享」正常生效。
```
