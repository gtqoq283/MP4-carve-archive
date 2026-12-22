#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
压缩包提取 · 启动器（命令行可视化界面）

    把一个「真身是 MP4、尾部拼接了压缩包」的文件丢进来，界面会：
  1. 认出真实格式（列表也会标明其他文件的真实格式，但只有 MP4 参与切割）
  2. 显示载体与压缩包的分界点、比例条、条目预览
  3. 一键把压缩包切出来，带实时进度条与校验

用法：
    双击 启动.bat
    或把目标文件直接拖到 启动.bat 上
    或 python launcher.py "D:\\path\\xxx.mp4"
"""

import json
import os
import shutil
import sys
import threading
import time
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import carve_archive as ca                                    # noqa: E402

ca.QUIET = True                     # 关掉引擎自带的进度输出，由界面接管

SETTINGS_FILE = os.path.join(HERE, "settings.json")
# 启动默认目录：不记录上次路径。主版固定 D:\yx\PC；便携版在 启动.bat 里设 CARVE_NO_HOME=1 → 空（不预设目录）。
DEFAULT_DIR = "" if os.environ.get("CARVE_NO_HOME") else (os.environ.get("CARVE_HOME") or r"D:\yx\PC")
CFG = {"out_dir": "", "init_dir": "", "carrier": False, "all": False, "md5": False}
SKIP_EXT = {".py", ".bat", ".cmd", ".json", ".lnk"}


# --------------------------------------------------------------------------
# 终端能力
# --------------------------------------------------------------------------

COLOR = True


def enable_ansi():
    global COLOR
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        COLOR = False
        return
    if os.name != "nt":
        return
    try:
        import ctypes
        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if k.GetConsoleMode(h, ctypes.byref(mode)):
            k.SetConsoleMode(h, mode.value | 0x0004)           # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        COLOR = False


def paint(txt, code):
    return f"\033[{code}m{txt}\033[0m" if COLOR else txt


def dim(t):     return paint(t, "2")
def bold(t):    return paint(t, "1")
def cyan(t):    return paint(t, "36")
def green(t):   return paint(t, "32")
def white(t):   return paint(t, "37")
def red(t):     return paint(t, "31")
def yellow(t):  return paint(t, "33")


def dw(s: str) -> int:
    """显示宽度：中文/全角算 2 列。"""
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in s)


def fit(s: str, width: int, align: str = "<") -> str:
    """按显示宽度截断并补齐（先补齐再加颜色，保证对齐）。"""
    if dw(s) > width:
        out = ""
        for ch in s:
            if dw(out) + dw(ch) > width - 1:
                break
            out += ch
        s = out + "…"
    pad = width - dw(s)
    return (" " * pad + s) if align == ">" else (s + " " * pad)


def term_width() -> int:
    cols = shutil.get_terminal_size((80, 25)).columns
    return max(56, min(cols, 96))


def clear():
    sys.stdout.write("\033[2J\033[H")
    sys.stdout.flush()


def rule(ch="─"):
    return dim(ch * (term_width() - 2))


LBL = 10          # 分析面板左侧标签宽度（含留白）


def lbl(s):
    return cyan(fit(s, LBL))


def header(sub=""):
    print()
    print("  " + bold("压缩包提取") + dim("  ·  ") + "从伪装的 MP4 中切出内嵌压缩包")
    print("  " + rule())
    if sub:
        print("  " + bold(sub))
    print()


def ask(prompt="  › "):
    try:
        return input(prompt).strip()
    except EOFError:
        raise SystemExit(0)


# --------------------------------------------------------------------------
# 配置
# --------------------------------------------------------------------------

def load_cfg():
    try:
        with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        for k in CFG:
            if k in data and isinstance(data[k], type(CFG[k])):
                CFG[k] = data[k]
    except Exception:
        pass


def save_cfg():
    try:
        with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
            json.dump(CFG, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


# --------------------------------------------------------------------------
# 目录浏览
# --------------------------------------------------------------------------

def scan_dir(d: str):
    dirs, files = [], []
    try:
        with os.scandir(d) as it:
            for e in it:
                try:
                    if e.is_dir():
                        dirs.append([e.name, -1])
                    else:
                        if os.path.splitext(e.name)[1].lower() in SKIP_EXT:
                            continue
                        files.append([e.name, e.stat().st_size])
                except OSError:
                    pass
    except OSError as ex:
        return [], [], str(ex)
    dirs.sort(key=lambda x: x[0].lower())
    files.sort(key=lambda x: -x[1])
    return dirs, files, None


FMT_LABEL = {
    "mp4": "MP4", "flv": "FLV", "mkv": "MKV", "ogg": "OGG", "flac": "FLAC",
    "mp3": "MP3", "avi": "RIFF", "gif": "GIF", "png": "PNG", "jpg": "JPEG",
    "pdf": "PDF", "exe": "PE", "elf": "ELF", "zip": "ZIP", "7z": "7Z", "rar": "RAR",
}
MP4_EXTS = ca.MP4_EXTS            # 与引擎同一口径：mp4 / m4v / mov 不算「伪装」
ID_W = 14                # 「识别」列宽


def quick_hint(path: str):
    """读头 64 字节 + 尾 256KB，返回 (真实格式扩展名, 尾部是否含 ZIP 目录)。"""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            head = f.read(64)
            n = min(size, 262144)
            if n:
                f.seek(size - n)
                tail = f.read(n)
            else:
                tail = b""
    except OSError:
        return "?", False
    ext, _desc = ca.detect_carrier(head)
    return ext, (b"PK\x05\x06" in tail)


def render_list(d: str, dirs, files, limit=16):
    W = term_width()
    name_w = W - 35                      # 2(缩进)+3(序号)+2+名字+12(大小)+2+14(识别)
    print("  " + dim(fit("目录  " + d, W - 2)))
    total = sum(s for _, s in files)
    print("  " + dim(fit(f"共 {len(dirs)} 个文件夹 / {len(files)} 个文件，合计 {ca.human(total)}", W - 2)))
    print()
    print("  " + dim(fit("#", 3, ">") + "  " + fit("名称", name_w) + fit("大小", 12, ">")
                     + "  " + fit("识别", ID_W)))
    print("  " + rule())

    rows = [(n, -2, "dir") for n, _ in dirs] + [(n, s, "file") for n, s in files]
    shown = rows[:limit]
    for i, (name, sz, kind) in enumerate(shown, 1):
        size_txt = "[目录]" if kind == "dir" else ca.human(sz)
        if kind == "dir":
            tip = dim(fit("进入", ID_W))
            nm = cyan(fit(name + "\\", name_w))
        else:
            real, has_zip = quick_hint(os.path.join(d, name))
            ext = os.path.splitext(name)[1].lower().lstrip(".")
            if real == "mp4":
                # 只有真身是 MP4 的文件才属于本工具的处理范围
                tag = "MP4"
                if ext not in MP4_EXTS:
                    tag += "·伪装"
                if has_zip:
                    tag += "·含ZIP"
                tip = green(fit(tag, ID_W))
                nm = green(fit(name, name_w))
            else:
                label = "?" if real in ("bin", "?") else FMT_LABEL.get(real, real.upper())
                tip = dim(fit(label, ID_W))
                nm = fit(name, name_w)
        print("  " + fit(str(i), 3, ">") + "  " + nm + fit(size_txt, 12, ">") + "  " + tip)

    if len(rows) > limit:
        print("  " + dim(f"… 还有 {len(rows) - limit} 项未显示，可直接输入路径或换目录"))
    print()
    render_hints()


# 底部按键提示项
HINT_KEYS = [("序号", "分析"), ("路径", "直接打开"), ("d", "设置初始目录"),
             ("s", "设置"), ("?/？", "帮助"), ("q", "退出")]
NO_DIR_KEYS = [("路径", "直接打开"), ("d", "设置初始目录"),
               ("s", "设置"), ("?/？", "帮助"), ("q", "退出")]


def key_hints(keys):
    """按键提示行：键名 cyan、- 默认白、说明白，条目之间用 dim(' | ') 分栏。"""
    return dim(" | ").join(cyan(k) + "-" + v for k, v in keys)


def render_hints():
    """底部两行注释：图例 + 按键提示（键与说明用 - 连接，条目之间用 | 分栏）。"""
    sep = dim(" | ")
    print("  " + green("绿色-已识别 MP4（·含ZIP 可切）") + sep
          + white("灰色-非 MP4，不处理"))
    print("  " + key_hints(HINT_KEYS))


# --------------------------------------------------------------------------
# 设置 / 帮助
# --------------------------------------------------------------------------

def settings_screen():
    while True:
        clear()
        header("设置（改动立即保存）")
        on_off = lambda b: (green("开启") if b else dim("关闭"))
        rows = [
            ("1", "输出目录", CFG["out_dir"] or "与源文件同目录（默认）"),
            ("2", "同时切出前段载体（视频）", on_off(CFG["carrier"])),
            ("3", "扫描并切出全部压缩包", on_off(CFG["all"])),
            ("4", "计算输出文件 MD5", on_off(CFG["md5"])),
        ]
        for k, name, val in rows:
            print(f"   {cyan(k)}   {fit(name, 30)} {val}")
        print()
        print("  " + dim("输入 1 到 4 修改，直接回车返回"))
        c = ask()
        if c == "":
            return
        if c == "1":
            p = ask("  新输出目录（留空：使用默认）: ").strip('"').strip("'")
            CFG["out_dir"] = p
        elif c == "2":
            CFG["carrier"] = not CFG["carrier"]
        elif c == "3":
            CFG["all"] = not CFG["all"]
        elif c == "4":
            CFG["md5"] = not CFG["md5"]
        save_cfg()


def help_screen():
    clear()
    header("说明")
    lines = [
        ("这是什么", "有的资源把「MP4 视频 + 压缩包」拼成一个文件，扩展名改成 .mp4 骗过播放器。"),
        ("", "本工具只处理载体为 MP4 的伪装文件，把那一段压缩包原样切出来。"),
        ("", ""),
        ("能处理", "MP4（ftyp 头）后拼接的 ZIP（含 ZIP64、自解压前缀）、7z、RAR / RAR5"),
        ("", ""),
        ("列表标识", "绿色-真身是 MP4（·含ZIP 表示尾部有 ZIP 目录）；灰色-非 MP4，不参与"),
        ("", ""),
        ("不能处理", "非 MP4 文件（exe / dll / 本身就是压缩包等）一律跳过"),
        ("", "加密包的解密（没有密码就解不开，本工具只切割不破解）"),
        ("", "gzip / xz / bz2 / zstd / tar：签名太短或没有结束边界，极易误判，不做自动识别"),
        ("", ""),
        ("", f"启动初始目录：{default_dir() or '未设置'}（按 d 可修改，不记录上次路径）"),
        ("", "直接把文件拖到 启动.bat 上也能用"),
    ]
    for k, v in lines:
        if k:
            print("  " + cyan(fit(k, 10)) + v)
        else:
            print("  " + " " * 10 + dim(v))
    print()
    ask("  回车返回")


# --------------------------------------------------------------------------
# 进度组件
# --------------------------------------------------------------------------

class Spinner:
    """定位阶段用，避免大文件扫描时界面看起来卡死。"""

    def __init__(self, text):
        self.text, self.stop_evt, self.th = text, threading.Event(), None

    def __enter__(self):
        if not sys.stdout.isatty():
            print(f"  {self.text}…")
            return self
        self.th = threading.Thread(target=self._run, daemon=True)
        self.th.start()
        return self

    def _run(self):
        frames, i, t0 = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏", 0, time.time()
        while not self.stop_evt.is_set():
            sys.stdout.write(f"\r  {frames[i % len(frames)]} {self.text}… {time.time() - t0:.1f}s\033[K")
            sys.stdout.flush()
            i += 1
            self.stop_evt.wait(0.1)

    def __exit__(self, *a):
        self.stop_evt.set()
        if self.th:
            self.th.join(timeout=1)
            sys.stdout.write("\r\033[K")
            sys.stdout.flush()


def make_bar(total: int, label="写出"):
    t0, last = time.time(), [0.0]
    W = term_width()

    def draw(done, total_):
        now = time.time()
        if done < total_ and now - last[0] < 0.08:
            return
        last[0] = now
        pct = done / total_ if total_ else 1.0
        barw = max(12, W - 48)
        filled = int(pct * barw)
        sp = done / max(1e-6, now - t0)
        line = ("  " + label + " "
                + green("█" * filled) + dim("░" * (barw - filled))
                + f" {pct * 100:5.1f}%  {ca.human(done)} / {ca.human(total_)}  {ca.human(int(sp))}/s")
        sys.stdout.write("\r" + line + "\033[K")
        sys.stdout.flush()
        if done >= total_:
            sys.stdout.write("\n")

    return draw


# --------------------------------------------------------------------------
# 分析 + 切割
# --------------------------------------------------------------------------

def show_analysis(path, size, c_ext, c_desc, boxes, archs, loc_t):
    W = term_width()
    ext_in = os.path.splitext(path)[1].lower().lstrip(".")
    # 「伪装」只认：真身 MP4 且扩展名不在 MP4_EXTS（与 render_list 同一口径）
    disguised = bool(ext_in) and c_ext == "mp4" and ext_in not in MP4_EXTS

    print("  " + lbl("文件") + os.path.basename(path))
    print("  " + lbl("路径") + dim(os.path.dirname(path)))
    print("  " + lbl("大小") + ca.size_str(size))
    fmt = c_desc + (yellow(f"   ← 扩展名 .{ext_in} 是伪装") if disguised else "")
    print("  " + lbl("真实格式") + fmt)
    print("  " + lbl("定位") + dim(f"{loc_t:.2f} 秒，发现 {len(archs)} 个压缩包"))

    if boxes and c_ext == "mp4":
        seg = "  ".join(f"{n}({b - a:,})" for n, a, b, ok in boxes[:5])
        print("  " + lbl("MP4 box") + dim(seg))
    print()

    for i, a in enumerate(archs, 1):
        start, end = a["start"], a["end"]
        body = end - start
        print("  " + bold(f"压缩包 {i}") + "  " + a["name"])
        print("  " + lbl("起止") + f"{ca.off_str(start)}  {dim('→')}  {ca.off_str(end)}")
        print("  " + lbl("大小") + ca.size_str(body)
              + (f"   条目 {a['entries']}" if a.get("entries") is not None else ""))
        if start > 0:
            barw = max(10, W - 18)
            n1 = max(1, min(barw, round(start / size * barw)))
            print("  " + lbl("结构") + dim("[") + "█" * n1 + "▓" * (barw - n1) + dim("]"))
            print("  " + " " * LBL + f"载体 {ca.human(start)} + 包 {ca.human(body)}")
            if c_ext == "mp4" and boxes:
                last = boxes[-1]
                if last[2] == start:
                    print("  " + lbl("对齐") + green("MP4 顶层 box 恰好在压缩包起点结束"))
                elif last[2] < start:
                    print("  " + lbl("对齐") + yellow(
                        f"box 在 {last[2]:,} 结束，中间夹了 {start - last[2]:,} 字节杂数据"))

        if a["kind"] == "zip":
            rows, extra = ca.zip_entries(path, 5)
            for j, r in enumerate(rows):
                line = f"· {r['name']}  {ca.human(r['usize'])}"
                if r["enc"]:
                    line += "  " + yellow("[" + r["enc"] + "]")
                print("  " + (lbl("条目") if j == 0 else " " * LBL) + line)
            if extra:
                print("  " + " " * LBL + dim(extra))
        print()


def carve_one(path, a, idx, n):
    out_dir = CFG["out_dir"] or os.path.dirname(os.path.abspath(path))
    try:
        os.makedirs(out_dir, exist_ok=True)
    except OSError as ex:
        print("  " + red(f"无法创建输出目录：{ex}"))
        return None

    tag = f"_{idx}" if n > 1 else ""
    dst = ca.unique_path(os.path.join(out_dir, f"{ca.base_stem(path)}_carved{tag}{a['ext']}"), False)
    need = a["end"] - a["start"]

    free = shutil.disk_usage(out_dir).free
    if free < need * 1.02:
        print("  " + red(f"磁盘空间不足：需要 {ca.human(need)}，可用 {ca.human(free)}"))
        return None

    print("  " + lbl("输出") + dst)
    print("  " + lbl("大小") + ca.size_str(need))
    print()
    t0 = time.time()
    try:
        ca.copy_range(path, dst, a["start"], a["end"], callback=make_bar(need))
    except (OSError, IOError) as ex:
        print("  " + red(f"写入失败：{ex}"))
        return None
    cost = time.time() - t0

    got = os.path.getsize(dst)
    ok = got == need
    print("  " + (green("✔") if ok else red("✘")) + " 写入 "
          + ca.size_str(got) + ("，与原包一致" if ok else "，大小不符！"))
    print("  " + dim(f"  用时 {cost:.2f} 秒，平均 {ca.human(int(need / max(cost, 1e-6)))}/s"))

    if a["kind"] == "zip":
        rows, _ = ca.zip_entries(dst, 3)
        if rows:
            print("  " + green("✔") + f" 切出的包可正常打开，共 {a['entries']} 个条目")
        else:
            print("  " + yellow("!") + " 切出的包无法作为 ZIP 打开，请用 7-Zip 复核")
    elif a["kind"] == "7z":
        print("  " + dim("  7z 可用 7-Zip 打开核对"))

    if CFG["md5"]:
        print("  " + lbl("MD5") + ca.md5_of(dst))
    return dst


def analyze(path):
    path = os.path.abspath(path)
    if not os.path.isfile(path):
        print("  " + red("文件不存在"))
        ask("  回车返回")
        return
    try:
        size = os.path.getsize(path)
    except OSError as ex:
        print("  " + red(f"无法读取：{ex}"))
        ask("  回车返回")
        return

    with open(path, "rb") as f:
        head = f.read(64)
    boxes = ca.mp4_boxes(path, size)
    c_ext, c_desc = ca.detect_carrier(head, boxes)

    if c_ext != "mp4":
        clear()
        header("分析结果")
        print("  " + lbl("文件") + os.path.basename(path))
        print("  " + lbl("真实格式") + c_desc)
        print()
        if c_ext in ("zip", "7z", "rar"):
            print("  " + yellow("该文件本身就是压缩包，不是伪装的 MP4；请直接用 7-Zip 打开。"))
        else:
            print("  " + yellow("本项目只切割伪装成 MP4 的载体，该文件不是 MP4，已跳过。"))
        ask("\n  回车返回")
        return

    t0 = time.time()
    with Spinner("正在定位压缩包"):
        try:
            archs = ca.discover(path, size, CFG["all"])
        except Exception as ex:                                # noqa: BLE001
            clear()
            header("分析失败")
            print("  " + red(f"{type(ex).__name__}: {ex}"))
            ask("\n  回车返回")
            return
    loc_t = time.time() - t0

    clear()
    header("分析结果")
    show_analysis(path, size, c_ext, c_desc, boxes, archs, loc_t)

    if not archs:
        print("  " + yellow("没有找到可识别的压缩包。"))
        print("  " + dim("  可能它本来就是普通视频；也可能压缩包被整体加密在别的容器里。"))
        ask("\n  回车返回")
        return

    if len(archs) == 1 and archs[0]["start"] == 0:
        print("  " + yellow("这个文件本身就是完整压缩包，不需要切割。"))
        ask("  回车返回")
        return

    c = ask("  " + bold("切出？") + " [Y/n] ").lower()
    if c not in ("", "y", "yes"):
        return

    if CFG["carrier"] and archs[0]["start"] > 0:
        print()
        print("  " + dim("顺便切出前段载体…"))
        cpath = ca.unique_path(
            os.path.join(CFG["out_dir"] or os.path.dirname(path),
                         f"{ca.base_stem(path)}_carrier.{c_ext}"), False)
        ca.copy_range(path, cpath, 0, archs[0]["start"], callback=make_bar(archs[0]["start"], "载体"))
        print("  " + green("✔") + " 载体 " + ca.size_str(os.path.getsize(cpath)))
        print("  " + lbl("路径") + dim(cpath))

    outs = []
    for i, a in enumerate(archs, 1):
        print()
        print("  " + dim(f"—— 压缩包 {i}/{len(archs)} ——"))
        dst = carve_one(path, a, i, len(archs))
        if dst:
            outs.append(dst)

    print()
    if outs:
        print("  " + green(bold("完成")) + f"，共切出 {len(outs)} 个文件")
        for p in outs:
            print("  " + cyan("· ") + p)
        c = ask("\n  回车返回，o 打开所在文件夹: ").lower()
        if c == "o":
            try:
                import subprocess
                subprocess.Popen(["explorer", "/select,", outs[0]])
            except Exception:
                pass
    else:
        ask("  回车返回")


# --------------------------------------------------------------------------
# 主循环
# --------------------------------------------------------------------------

def default_dir():
    """启动初始目录：settings.json 的 init_dir 优先，其次 DEFAULT_DIR；需目录存在，否则 None。"""
    for d in (CFG.get("init_dir") or "", DEFAULT_DIR):
        if d and os.path.isdir(d):
            return os.path.abspath(d)
    return None


def render_no_dir():
    """尚未选择目录时的首屏（便携版未设默认目录，或默认目录不存在）。"""
    header()
    print("  " + bold("尚未选择目录"))
    print("  " + dim("直接输入目录或文件路径后回车；也可以把文件拖到 启动.bat 上"))
    print()
    print("  " + key_hints(NO_DIR_KEYS))


def main(argv):
    enable_ansi()
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    if os.name == "nt":
        try:
            os.system(f"title 压缩包提取")
        except Exception:
            pass

    load_cfg()
    cur = default_dir()

    if len(argv) > 1 and os.path.isfile(argv[1]):
        analyze(argv[1])
        if cur is None:                                  # 无默认目录：分析完落在文件所在目录
            cur = os.path.dirname(os.path.abspath(argv[1]))
    elif len(argv) > 1 and os.path.isdir(argv[1]):
        cur = os.path.abspath(argv[1])

    while True:
        if cur is None:
            clear()
            render_no_dir()
            dirs, files = [], []
        else:
            dirs, files, err = scan_dir(cur)
            clear()
            header()
            if err:
                print("  " + red(f"无法打开目录：{err}"))
                print()
                ask("  输入要打开的目录，或回车返回上级: ")
                cur = os.path.dirname(cur.rstrip("\\/")) or cur
                continue
            render_list(cur, dirs, files)
        c = ask()
        c = c.strip().strip('"')

        if c == "":
            continue
        low = c.lower()
        if low in ("q", "quit", "exit", "退出"):
            clear()
            print("\n  已退出。\n")
            return 0
        if low in ("s", "设置"):
            settings_screen()
            continue
        if low in ("?", "？", "h", "help", "帮助"):
            help_screen()
            continue
        if low in ("d", "设置初始目录"):
            cur_init = CFG.get("init_dir") or ""
            hint = "留空取消"
            if cur_init:
                hint += "  ~：清除自定义"
            p = ask(f"  新的初始目录（当前：{cur_init or '未设置'}；{hint}）: ").strip('"').strip("'")
            if not p:
                continue
            if p == "~":
                CFG["init_dir"] = ""
                save_cfg()
                cur = default_dir()
                print("  " + green("已清除自定义初始目录" + (f"，回到 {cur}" if cur else "，启动回到未选择目录")))
                time.sleep(0.9)
                continue
            if os.path.isdir(p):
                CFG["init_dir"] = os.path.abspath(p)
                save_cfg()
                cur = CFG["init_dir"]
                print("  " + green(f"初始目录已设为：{cur}"))
                time.sleep(0.9)
            else:
                print("  " + red("目录不存在"))
                time.sleep(0.8)
            continue
        if low in ("..", "cd"):
            if cur is not None:
                cur = os.path.dirname(os.path.abspath(cur))
            continue

        # 序号选择
        if c.isdigit():
            if cur is None:
                print("  " + red("尚未选择目录，请先输入路径或按 d 设置初始目录"))
                time.sleep(0.8)
                continue
            idx = int(c)
            rows = dirs + files
            if 1 <= idx <= len(rows):
                name = rows[idx - 1][0]
                target = os.path.join(cur, name)
                if os.path.isdir(target):
                    cur = os.path.abspath(target)
                else:
                    analyze(target)
                continue
            print("  " + red(f"序号超出范围（1~{len(rows)}）"))
            time.sleep(0.8)
            continue

        # 当作路径（无目录时按当前工作目录解析相对路径）
        target = c if os.path.isabs(c) else os.path.join(cur or os.getcwd(), c)
        if os.path.isfile(target):
            analyze(target)
            if cur is None:
                cur = os.path.dirname(os.path.abspath(target))
        elif os.path.isdir(target):
            cur = os.path.abspath(target)
        else:
            print("  " + red("找不到这个文件或目录"))
            time.sleep(0.8)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except KeyboardInterrupt:
        print("\n\n  已取消。\n")
        sys.exit(130)
