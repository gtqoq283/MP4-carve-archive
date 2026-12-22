# 第三方组件声明 / Third-Party Notices

本项目的「便携版」内含一个 Python 运行时，用于在没有安装 Python 的 Windows 电脑上直接运行 `launcher.py` 与 `carve_archive.py`。Python 不属于本项目代码，其版权与许可声明如下。

## Python 3.13.14（embeddable, amd64）

- 项目：Python Programming Language
- 版本：3.13.14，amd64 embeddable 发行包
- 来源：https://www.python.org/ftp/python/3.13.14/python-3.13.14-embed-amd64.zip
- 许可：Python Software Foundation License Version 2（PSF-2.0）
- 许可文本：`便携版/python/LICENSE.txt`（随包原样保留，请勿删除）

### 保留的文件

`python.exe`、`python3.dll`、`python313.dll`、`python313.zip`、`python313._pth`、`_ctypes.pyd`、`_hashlib.pyd`、`libffi-8.dll`、`unicodedata.pyd`、`vcruntime140.dll`、`vcruntime140_1.dll`、`LICENSE.txt`。

其中 `python.exe`、`python3.dll`、`python313.dll`、`_ctypes.pyd`、`_hashlib.pyd`、`libffi-8.dll`、`unicodedata.pyd` 带有 Python Software Foundation 的数字签名，`vcruntime140.dll`、`vcruntime140_1.dll` 带有 Microsoft 的数字签名。

### 删除的文件（仅为减小体积，未改动任何 Python 代码）

`_asyncio.pyd`、`_socket.pyd`、`_ssl.pyd`、`libcrypto-3.dll`、`libssl-3.dll`、`sqlite3.dll`、`_sqlite3.pyd`、`_bz2.pyd`、`_lzma.pyd`、`_decimal.pyd`、`_elementtree.pyd`、`pyexpat.pyd`、`_multiprocessing.pyd`、`_overlapped.pyd`、`_queue.pyd`、`_uuid.pyd`、`_zoneinfo.pyd`、`_wmi.pyd`、`select.pyd`、`winsound.pyd`、`pythonw.exe`、`python.cat`。

说明：删除这些文件不影响本工具功能（本工具只使用 JSON、ZIP、哈希与文件读写等标准能力）；副作用是本便携版中的 Python 无法建立网络连接（其 socket / ssl 模块已移除），本工具本身也不联网。

## 本项目的代码

`启动.bat`、`launcher.py`、`carve_archive.py`、`settings.json`、`说明.txt` 为本项目文件，按 MIT 许可发布，见根目录 `LICENSE`（便携版内为 `便携版/LICENSE`）。
