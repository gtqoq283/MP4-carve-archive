# 压缩包提取（Carve Archive）

把「真身是 MP4、尾部拼接了压缩包、扩展名被改成 `.mp4` 骗过播放器」的文件里的压缩包，按字节原样切出来。切出的文件用 7-Zip / WinRAR 直接打开即可。

- 只做字节级切割：**不解密、不破解、不改源文件、不联网**
- 纯 Python 标准库实现，免安装的 Windows 便携版（内嵌 Python 3.13.14）
- 许可证：[MIT](LICENSE)

## 下载与运行

1. 到 Releases 下载 `carve-archive-portable-v1.0.0.zip`（发布页附 SHA256 校验值）。
2. 解压到任意文件夹（路径可含中文、空格）。
3. 双击 `启动.bat`。首次启动显示「尚未选择目录」：
   - 直接输入文件夹路径或文件路径回车；
   - 或按 `d` 设置初始目录（写入 `settings.json`，下次启动自动进入）；
   - 或把目标 `.mp4` 直接拖到 `启动.bat` 上。

无需安装 Python、无需管理员权限，占用约 11 MB。

## 它做什么

对每个输入的 MP4，列出文件 / 大小 / 真实格式；发现内嵌压缩包后显示起止偏移、包体大小、条目数、载体与包的比例条、与 MP4 box 边界的对齐结论、ZIP 条目预览与加密标注。按回车即切出 `原名_carved.zip`（或 `.7z` / `.rar`）。

支持的内嵌格式：**ZIP（含 ZIP64）、7z、RAR / RAR5**。多个压缩包首尾串联时可选「全部切出」。

## 不支持 / 已知限制

- 载体只处理**真身 MP4**（文件头 `ftyp` 或合法顶层 box）。exe / dll / mkv / flv、本身就是压缩包的文件只显示真实格式并跳过。
- 不识别 gzip / xz / bz2 / zstd / tar：签名太短，在视频码流里极易误判。
- 加密包（ZipCrypto / WinZip AES）只报告加密方式，不提供也不尝试密码；分卷包需自行凑齐（如 `.7z.001`）。
- 7z / RAR 只校验切出字节数，RAR 的结束边界为逐块推算；实际打开验证请用 7-Zip。
- 切割前检查磁盘余量，不足包体 1.02 倍时直接报错不写文件。

## 为什么可能被杀软 / SmartScreen 拦

本工具由 `启动.bat` 调起 `python.exe` 运行本地脚本，并会扫魔数、按偏移切字节、往源目录写压缩包——这些特征与某些恶意加载器重合，且整个文件夹没有发布者签名，云查杀按哈希信誉打分必然偏低。这是误报，不是病毒：

- 程序**不联网**（内嵌 Python 连 `_socket.pyd` / `_ssl.pyd` 都没有）、**不写注册表**、**不改系统**；
- 只读你指定的文件，只在源文件目录（或你设置的输出目录）写切出的压缩包，配置只写同目录 `settings.json`；
- 下载解压后可能弹「Windows 已保护你的电脑」：点「更多信息」→「仍要运行」；
- 发布页附有 SHA256 校验值，可自行核对后再决定是否放行。

## 免责声明

本工具仅做字节级提取，不提供任何资源、不绕过任何访问控制。请只用于处理你有权处理的文件。

## 系统要求

- Windows 10 / 11 x64（在 Windows 11 x64 上实测）；不支持 Windows 7、不支持 32 位系统
- 无运行库依赖（`vcruntime140*.dll` 已内置）；无需联网

## 目录结构

本仓库即便携版内容。发布包解压后的文件夹名为 `压缩包提取-便携版/`，只含运行时文件（不含 `.gitignore`、`.gitattributes`、`release/`、`README.md`、`CHANGELOG.md`）。

```
启动.bat              入口（all-ASCII，CRLF）
launcher.py           界面主程序（TUI）
carve_archive.py      解析引擎（也可单独命令行使用）
settings.json         默认配置：out_dir / init_dir / carrier / all / md5
LICENSE               MIT 许可证
THIRD_PARTY_NOTICES.md  Python / PSF 许可证与精简说明
说明.txt              上手说明（含误报处理）
python/               嵌入式 Python 3.13.14（精简，约 11 MB）
  python.exe / python313.dll / python313.zip / python313._pth
  _ctypes.pyd / _hashlib.pyd / libffi-8.dll / unicodedata.pyd
  vcruntime140.dll / vcruntime140_1.dll
  LICENSE.txt         Python 许可文本，请勿删除
```

命令行直接调用引擎（无需界面）：

```powershell
.\python\python.exe -X utf8 carve_archive.py 文件.mp4 --list    # 只看不切
.\python\python.exe -X utf8 carve_archive.py 文件.mp4           # 切出
```

## 第三方组件

内含 Python 3.13.14 embeddable（PSF-2.0），并删除了部分未使用的模块以减小体积。来源、保留/删除清单与许可文本见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 与 `python/LICENSE.txt`。

## 变更记录

见 [CHANGELOG.md](CHANGELOG.md)。
