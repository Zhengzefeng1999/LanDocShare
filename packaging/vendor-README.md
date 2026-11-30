# 随包可选组件（`packaging\vendor\`）

这一目录**不进仓库**，由打包机本地提供。打包时原样拷进发布目录，程序按固定相对路径找它们。
目录不存在时，构建出来的包和以前一样（只是没有这两样能力）。

## 目录内容

```
packaging\vendor\
├─ tesseract\                 Tesseract 主程序 + 全部依赖 DLL（35 个文件，约 25 MB）
├─ tessdata\                  语言模型：chi_sim.traineddata、eng.traineddata（快速版，约 6 MB）
└─ 工具\
   ├─ acrobat.exe             读透明加密 PDF 用的解密辅助工具（单位内部工具，约 10 KB）
   └─ content.INI             空文件即可，但必须和 acrobat.exe 放在一起，否则工具静默失败
```

发布目录里的对应位置：`tools\tesseract\`、`tools\tessdata\`、`工具\`。

## 怎么找齐

| 组件 | 来源 | 校验 |
|---|---|---|
| Tesseract | `E:\Downloads整理\tesseract\`（v5.5.0.20241111，UB Mannheim 构建，35 个文件已是完整闭包） | `tesseract.exe --version` 在 PATH 只剩 System32 时也能跑 |
| 语言模型 | `C:\Program Files\Tesseract-OCR\tessdata\` 里的 `chi_sim.traineddata`（2.4 MB）、`eng.traineddata`（4.0 MB） | 文件头不能是 `17DA5FA0`（那是透明加密的密文） |
| 解密工具 | `E:\Downloads整理\acrobat.exe`（与 skill `decrypt-office-pdf\工具\单个解密\acrobat.exe` 是同一个文件） | SHA-256 以 `28c795c9` 开头 |

把上面这些拷过来即可：

```powershell
$c = 'D:\repositories\LanDocShare\packaging\vendor'
robocopy 'E:\Downloads整理\tesseract' "$c\tesseract" /E
New-Item -ItemType Directory -Force "$c\tessdata", "$c\工具" | Out-Null
Copy-Item 'C:\Program Files\Tesseract-OCR\tessdata\chi_sim.traineddata','C:\Program Files\Tesseract-OCR\tessdata\eng.traineddata' "$c\tessdata"
Copy-Item 'E:\Downloads整理\acrobat.exe' "$c\工具\acrobat.exe"
if (-not (Test-Path "$c\工具\content.INI")) { New-Item "$c\工具\content.INI" -ItemType File | Out-Null }
```

## 打包时的自检

`packaging\verify-bundled-tools.ps1 -Dir <发布目录>` 会检查：

- Tesseract 在净化 PATH（只剩 System32）下用随包模型能识别一张现场生成的中文图片；
- 解密工具和 `content.INI` 都在。

缺任何一样，正式打包脚本会中止，不会出一个「有 Tesseract 文件但跑不起来」的包。

## 注意

- 解密工具依赖单位透明加密驱动按「进程名」放行，离开这个环境没有意义；**它是单位内部工具，不要放进公开仓库**。
- 许可：Tesseract 与语言模型为 Apache-2.0，可随包分发。
