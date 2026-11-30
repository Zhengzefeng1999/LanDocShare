# 一键修复到最新版

给「点『立即更新』升不上去」的同事用。适用：1.2.28 / 1.2.29 的便携版（报「SHA-256 校验未通过」）、
1.2.26 及更早（点「立即更新」没反应）。

## 怎么用

1. 从本页下载 **两个文件**，放进**同一个文件夹**：
   - `fix-update-to-latest.ps1`
   - `CertAccept.cs`
2. 右键 `fix-update-to-latest.ps1` →「使用 PowerShell 运行」。
   如果提示「无法加载，因为在此系统上禁止运行脚本」，在 PowerShell 里执行：
   `powershell -ExecutionPolicy Bypass -File ".\fix-update-to-latest.ps1"`
3. 看到「修复完成：旧版本 → 新版本」就好了。账号、配置、知识库数据都不会动。

只检查不修改：加 `-CheckOnly`。本机同时跑着多份 LanDocShare 时用 `-AppDir <安装目录>` 指定。

## 它做什么、不做什么

做：找安装目录 → 从登记中心下载最新包 → 校验大小 / SHA-256 / 发版签名 → 把当前程序整目录备份
（`LanDocShare.bak-<时间>`）→ 退出程序 → 覆盖 → 逐文件核对 → 重新启动。任何一步失败都停下并回滚。

不做：不碰 `%LOCALAPPDATA%\LanDocShare`（账号、设备身份、配置），不碰知识库数据，不修改、不解密任何原始文档。
如果知识库的数据目录恰好放在安装目录里面，脚本会拒绝继续（避免覆盖数据）。
