param(
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# ---- 防呆检查：版本号必须递增 ----
# 踩过的坑（2026-11-29）：改完代码忘了升版本号，中心发布的版本号与已装机器相同，
# 结果「已装机器永远看不到更新」，只能手工换包。这里硬拦：同一版本号不允许重新打包。
$newVersion = "1.2.25"
$distDir = Join-Path $root "distribution"
$prevManifestPath = Join-Path $distDir "latest.json"
$prevVersion = ""
if (Test-Path $prevManifestPath) {
    try {
        $prevJson = Get-Content -LiteralPath $prevManifestPath -Raw
        $prevVersion = ([string]($prevJson | ConvertFrom-Json).version).Trim()
    } catch {
        Write-Host "（未能读取上一次的 latest.json，跳过版本号检查）" -ForegroundColor DarkGray
        $prevVersion = ""
    }
}
if ($prevVersion -and $prevVersion -eq $newVersion) {
    Write-Host ""
    Write-Host "!! 版本号未递增：distribution\latest.json 里已经是 v$prevVersion" -ForegroundColor Red
    Write-Host "   改了代码就必须升版本号，否则已装好的机器永远看不到「有新版本」。" -ForegroundColor Yellow
    Write-Host "   请同步修改这三处后重跑：" -ForegroundColor Yellow
    Write-Host "     - Directory.Build.props (VersionPrefix / FileVersion / ProductVersion)" -ForegroundColor Yellow
    Write-Host "     - src/LanDocShare.Core/Models/AppModels.cs (AppConstants.Version)" -ForegroundColor Yellow
    Write-Host "     - packaging/build-release.ps1 里的 `$newVersion" -ForegroundColor Yellow
    throw "版本号 $newVersion 与上一次发布相同，已中止打包。"
}

Write-Host "=== [1/4] 清理旧前端产物并构建 React + Tailwind 一体化工作台前端 ===" -ForegroundColor Cyan
$wwwrootAssets = "$root\src\LanDocShare.Server\wwwroot\assets"
if (Test-Path $wwwrootAssets) { Remove-Item $wwwrootAssets -Recurse -Force }
Push-Location "$root\src\LanDocShare.Web"
npm run build
$npmExit = $LASTEXITCODE
Pop-Location
if ($npmExit -ne 0) { throw "前端构建失败（npm run build 退出码 $npmExit），已中止打包！" }
$wwwrootIndex = "$root\src\LanDocShare.Server\wwwroot\index.html"
if (-not (Test-Path $wwwrootIndex)) { throw "前端产物缺失：$wwwrootIndex 不存在，已中止打包！" }

if (-not $SkipTests) {
    Write-Host "=== [2/4] 运行自动化测试套件 ===" -ForegroundColor Cyan
    dotnet test "$root\LanDocShare.sln" -c Release --nologo
    if ($LASTEXITCODE -ne 0) { throw "自动化测试未通过，已中止打包！" }
}

Write-Host "=== [3/4] 发布 Windows x64 客户端包 ===" -ForegroundColor Cyan
$pubDir = "$root\publish\LanDocShare"
if (Test-Path $pubDir) { Remove-Item $pubDir -Recurse -Force }
dotnet publish "$root\src\LanDocShare.Desktop\LanDocShare.Desktop.csproj" `
    -c Release `
    -r win-x64 `
    --self-contained false `
    -p:PublishSingleFile=false `
    -o $pubDir `
    --nologo
if ($LASTEXITCODE -ne 0) { throw "dotnet publish 失败！" }

Write-Host "=== [4/4] 清理发布目录里的 skill 并生成压缩包与 latest.json ===" -ForegroundColor Cyan
# skill 已作为嵌入资源编进程序集，发布目录不再需要 skill 文件夹（普通用户用不到，徒增困惑）
$pubSkill = Join-Path $pubDir "skill"
if (Test-Path $pubSkill) { Remove-Item $pubSkill -Recurse -Force }
$localDefaultsPath = Join-Path $PSScriptRoot "site_defaults.local.json"
if (Test-Path $localDefaultsPath) {
    Copy-Item -LiteralPath $localDefaultsPath -Destination "$pubDir\site_defaults.json" -Force
    Write-Host "已注入本地预置中心信任配置: $localDefaultsPath" -ForegroundColor DarkGray

    # 发版公钥：优先读同目录 release_public_key.pem，其次读本地预置里的 release_public_key_pem。
    # 拿不到就【不写】这个字段 —— 客户端因此回退用中心公钥验签（阶段1的兼容行为），
    # 绝不能用中心公钥顶替，否则阶段3切签名时全部门会一起卡住。
    $releasePubPath = Join-Path $PSScriptRoot "release_public_key.pem"
    $releasePub = ""
    if (Test-Path $releasePubPath) {
        $releasePub = (Get-Content -LiteralPath $releasePubPath -Raw).Trim()
    }
    if ([string]::IsNullOrWhiteSpace($releasePub)) {
        try {
            $localCfg = Get-Content -LiteralPath $localDefaultsPath -Raw | ConvertFrom-Json
            if ($localCfg.PSObject.Properties.Name -contains 'release_public_key_pem') {
                $releasePub = ([string]$localCfg.release_public_key_pem).Trim()
            }
        } catch { }
    }
    $siteDefaultsAbs = Join-Path $pubDir "site_defaults.json"
    $siteCfg = Get-Content -LiteralPath $siteDefaultsAbs -Raw | ConvertFrom-Json
    if (-not [string]::IsNullOrWhiteSpace($releasePub)) {
        $siteCfg | Add-Member -NotePropertyName release_public_key_pem -NotePropertyValue $releasePub -Force
        Write-Host "已写入更新包发版公钥（阶段2/3 生效）" -ForegroundColor DarkGray
    } else {
        Write-Host "未提供发版公钥：本版客户端将回退用中心公钥验签（阶段1 预期行为）" -ForegroundColor Yellow
    }
    # 5.1 的 Set-Content 不认 utf8BOM（那是 7 的名字），统一用 .NET 写 UTF-8+BOM，两版都稳
    $siteJson = $siteCfg | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($siteDefaultsAbs, $siteJson, (New-Object System.Text.UTF8Encoding($true)))
} else {
    $siteDefaults = @{
        registry_url = ""
        backup_registry_urls = @()
        allow_intranet_http_pairing = $false
    } | ConvertTo-Json -Depth 3
    Set-Content -Path "$pubDir\site_defaults.json" -Value $siteDefaults -Encoding UTF8
}

New-Item -ItemType Directory -Force -Path $distDir | Out-Null
$zipPath = "$distDir\LanDocShare.zip"
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
Compress-Archive -Path "$pubDir\*" -DestinationPath $zipPath -Force

$newVersion = "1.2.22"

$sha = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLower()
$size = (Get-Item $zipPath).Length
$manifest = @{
    version = "1.2.25"
    file = "LanDocShare.zip"
    sha256 = $sha
    size = $size
    released_at = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    # 面向普通用户的更新说明：只写「这次修了什么、要不要动」，历史流水在 CHANGELOG.md
    notes = @(
        "更新包改用独立的发版签名校验，中心机器被入侵也推不动恶意更新",
        "审计页面按账号角色显示对应内容",
        "AI 助手查询结果里自己的库优先显示"
    )
    platform = "windows-x64"
} | ConvertTo-Json -Depth 4
Set-Content -Path "$distDir\latest.json" -Value $manifest -Encoding UTF8

# ---- 阶段2/3：用发版私钥给清单签名 ----
# 私钥不在本机时（例如在另一台保管密钥的机器上），跳过并提示，
# 此时中心会退回「用自己身份私钥签」（阶段1 行为），不会让已装机器升不了。
$signTool = Join-Path $PSScriptRoot "release_key_tool.py"
$keyDir = "D:\LanDocShare-release-key"
if ((Test-Path $signTool) -and (Test-Path (Join-Path $keyDir "release_private_key.dpapi"))) {
    Write-Host "用发版私钥签署发布清单…" -ForegroundColor Cyan
    & python $signTool --keydir $keyDir sign (Join-Path $distDir "latest.json")
    if ($LASTEXITCODE -ne 0) { throw "清单签名失败（exit $LASTEXITCODE），已中止打包！" }
} else {
    Write-Host "本机没有发版私钥：清单不带发版签名，中心将用自身身份私钥签（阶段1 行为）" -ForegroundColor Yellow
}

# ---- 打包后自检：清单与实际 zip 必须一致 ----
# 踩过的坑（2026-11-29）：脚本在「压缩完 zip 之后、写清单之前」抛异常，
# 结果磁盘上留了一个「新 zip + 旧清单」，中心照旧对外发版，
# 客户端下载后校验必然失败。这里做最后一道校验。
$checkManifest = Get-Content -LiteralPath (Join-Path $distDir "latest.json") -Raw | ConvertFrom-Json
$checkSha = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLower()
if ($checkManifest.sha256 -ne $checkSha -or [long]$checkManifest.size -ne (Get-Item $zipPath).Length) {
    throw "打包后自检失败：latest.json 与 LanDocShare.zip 不一致（清单 $($checkManifest.sha256) / 实际 $checkSha）。"
}
Write-Host "自检通过：latest.json 与实际安装包一致" -ForegroundColor DarkGray

Write-Host "发布完成: $zipPath ($([Math]::Round($size / 1MB, 2)) MB, sha256=$sha)" -ForegroundColor Green
