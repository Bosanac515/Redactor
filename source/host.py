"""What this app needs from the computer it runs on: encryption, picture decoding and neural networks.
The website has its own version of this file, web/host.py. Everything else is shared."""
import io
import os
import threading
import time
from functools import lru_cache
from pathlib import Path

HERE = Path(__file__).parent
CORES = os.cpu_count() or 2
BASE, PER_FILE = 250, 450  # MB: the app itself, and the most that reading one picture takes on top
limits = {"cpu": 50, "ram": 0, "gpu": 0}  # percent, MB (a default is set below), percent (0: not used)
gpu_busy = 0.0  # seconds the graphics card has worked for us
_gpu, _loading = threading.Lock(), threading.Lock()


def copy_private(text):
    """Puts text on the Windows clipboard, marked to stay out of its history and off other devices. False where that can't be done."""
    if os.name != "nt":
        return False
    import ctypes
    from ctypes import wintypes as w
    user, kernel, pointer = ctypes.WinDLL("user32"), ctypes.WinDLL("kernel32"), ctypes.c_void_p
    kernel.GlobalAlloc.argtypes, kernel.GlobalAlloc.restype = (w.UINT, ctypes.c_size_t), pointer
    kernel.GlobalLock.argtypes, kernel.GlobalLock.restype = (pointer,), pointer
    kernel.GlobalUnlock.argtypes = kernel.GlobalFree.argtypes = (pointer,)
    user.SetClipboardData.argtypes, user.SetClipboardData.restype = (w.UINT, pointer), pointer
    user.CreateWindowExW.argtypes = (w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD, *[ctypes.c_int] * 4, w.HWND, pointer, pointer, pointer)
    user.CreateWindowExW.restype, user.OpenClipboard.argtypes, user.DestroyWindow.argtypes = w.HWND, (w.HWND,), (w.HWND,)
    user.RegisterClipboardFormatW.argtypes = (w.LPCWSTR,)

    def put(kind, data):
        memory = kernel.GlobalAlloc(2, len(data))
        if not memory:
            return False
        ctypes.memmove(kernel.GlobalLock(memory), data, len(data))
        kernel.GlobalUnlock(memory)
        if user.SetClipboardData(kind, memory):
            return True  # Windows owns the memory now
        kernel.GlobalFree(memory)
        return False

    window = user.CreateWindowExW(0, "STATIC", None, 0, 0, 0, 0, 0, None, None, None, None)  # the clipboard wants an owner
    try:
        for _ in range(10):
            if user.OpenClipboard(window):
                break
            time.sleep(0.05)  # another program is using it
        else:
            return False
        try:
            user.EmptyClipboard()
            marked = all(put(user.RegisterClipboardFormatW(name), bytes(4)) for name in (
                "ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"))
            return marked and put(13, (text.replace("\r\n", "\n").replace("\n", "\r\n") + "\0").encode("utf-16-le", "surrogatepass"))
        finally:
            user.CloseClipboard()
    finally:
        user.DestroyWindow(window)


def lanes():
    """Files checked at the same time. Half of the memory at most, so the files themselves fit in the rest."""
    # shortcut: 6 at most, since Python itself runs on one core; move checks to separate processes if a big computer sits idle
    return max(1, min(6, _threads() // 2, (limits["ram"] - BASE) // (2 * PER_FILE)))


def _threads():
    return max(1, int(CORES * limits["cpu"] / 100))


def room():
    """Bytes of files that may be kept in memory."""
    return max(50, limits["ram"] - BASE - lanes() * PER_FILE) * 1_000_000


def set_limits(cpu=None, ram=None, gpu=None):
    """Returns why the graphics card stays off, or how it did in the test."""
    note, before = "", dict(limits)
    clamp = lambda v, low, high: max(low, min(high, int(v)))
    if cpu is not None:
        limits["cpu"] = clamp(cpu, 5, 100)
    if ram is not None:
        limits["ram"] = clamp(ram, 1000, max(1000, total_memory()))
    if gpu is not None:
        limits["gpu"] = clamp(gpu, 0, 100)
    if limits != before:
        model.cache_clear()
    if limits["gpu"] and not before["gpu"]:
        note, works = test_gpu()
        if not works:
            limits["gpu"] = 0
    return note


def test_gpu():
    """The graphics card must read a test page exactly like the processor does, or it isn't used."""
    import numpy as np
    import ocr
    import screens
    page, letters = np.full((900, 1400, 3), 24, np.uint8), "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    for line in range(20):
        word = "".join(letters[(line * 7 + i * (line + 3)) % len(letters)] for i in range(12 + 2 * line))
        ink = np.concatenate([screens._glyphs()[c] for c in word], 1)[:, :, None]
        ink = ocr.resize(ink, ink.shape[1] // 2, 24)
        page[10 + 44 * line:34 + 44 * line, 20:20 + ink.shape[1]] = 24 + 220 * ink
    read = lambda run: [["".join(c[0] for c in chars) for _, chars in lines] for lines in ocr.drive(screens.read(page), run)["lines"]]
    results = []
    for run in (_run_gpu, _run_cpu):
        try:
            read(run)  # the first time includes loading
            start = time.perf_counter()
            results.append((read(run), time.perf_counter() - start))
        except Exception:
            return "No graphics card this app can use was found, so it stays off.", False
    (seen, fast), (wanted, slow) = results
    if seen != wanted or not any(wanted):
        return "This graphics card reads some letters differently than the processor, so it stays off.", False
    return f"Test page: graphics card {fast:.2f} s, processor {slow:.2f} s." + (" The processor is faster here, so you may want to turn this off." if fast > slow else ""), True


def total_memory():
    """In MB."""
    if os.name != "nt":
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // 1_000_000
    import ctypes
    status = (ctypes.c_ulonglong * 8)(64)  # MEMORYSTATUSEX: its size and the load as two 32-bit numbers, then the total
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))
    return status[1] // 1_000_000


limits["ram"] = max(1000, min(4000, total_memory() // 4))


def used_memory():
    """What this app takes right now, in MB."""
    if os.name != "nt":
        return int(Path("/proc/self/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE") // 1_000_000
    import ctypes
    counters = (ctypes.c_size_t * 9)(72)  # PROCESS_MEMORY_COUNTERS: size and page faults, peak, then the current working set
    ctypes.windll.kernel32.K32GetProcessMemoryInfo(ctypes.c_void_p(-1), ctypes.byref(counters), 72)
    return counters[2] // 1_000_000


def status():
    return {**limits, "cores": CORES, "total": total_memory(), "lanes": lanes(),
            "used": {"ram": used_memory(), "cpu": time.process_time() / CORES, "gpu": gpu_busy, "clock": time.monotonic()}}


def derive(passphrase, salt):
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(passphrase.encode())


def encrypt(key, nonce, data):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key).encrypt(nonce, data, None)


def decrypt(key, nonce, data):
    """Raises if the key is wrong or anything was changed."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key).decrypt(nonce, data, None)


@lru_cache(maxsize=4)
def model(name, gpu=False):
    import onnxruntime
    onnxruntime.set_default_logger_severity(4 if gpu else 3)
    options = onnxruntime.SessionOptions()
    # files checked at the same time share these threads, and each brings one of its own
    options.intra_op_num_threads, options.inter_op_num_threads = max(1, _threads() - lanes() + 1), 1
    options.enable_cpu_mem_arena = options.enable_mem_pattern = False  # a third less memory, same speed
    options.add_session_config_entry("session.intra_op.allow_spinning", "0")  # don't burn power while waiting
    providers = ["CPUExecutionProvider"]
    if gpu:  # on laptops with two, take the fast one
        if "DmlExecutionProvider" not in onnxruntime.get_available_providers():
            raise RuntimeError("no graphics card")
        providers.insert(0, ("DmlExecutionProvider", {"performance_preference": "high_performance", "device_filter": "gpu"}))
    session = onnxruntime.InferenceSession(str(HERE / "models" / f"{name}.onnx"), options, providers=providers)
    if gpu and "DmlExecutionProvider" not in session.get_providers():
        raise RuntimeError("no graphics card")  # it was there, but couldn't be used
    return session


def _loaded(name, gpu=False):
    with _loading:  # so two files starting together don't load it twice
        return model(name, gpu)


def _run_cpu(name, array):
    return _loaded(name).run(None, {"x": array})


def _run_gpu(name, array):
    global gpu_busy
    with _gpu:  # it takes one job at a time
        start = time.perf_counter()
        out = _loaded(name, True).run(None, {"x": array})
        spent = time.perf_counter() - start
        gpu_busy += spent
        time.sleep(spent * (100 / max(limits["gpu"], 1) - 1))  # the limit: rest in proportion to the work
    return out


def run(name, array):
    if limits["gpu"]:
        try:
            return _run_gpu(name, array)
        except Exception:  # driver reset or out of video memory: carry on without it
            limits["gpu"] = 0
    return _run_cpu(name, array)


def decode(data):
    """Picture file to an array of rows, columns and red-green-blue."""
    import numpy as np
    from PIL import Image, ImageOps
    Image.MAX_IMAGE_PIXELS = 40_000_000  # refuse decompression bombs
    picture = Image.open(io.BytesIO(data))
    if picture.width * picture.height > Image.MAX_IMAGE_PIXELS:
        raise ValueError
    picture = ImageOps.exif_transpose(picture)
    if picture.mode in ("RGBA", "LA", "P"):  # see-through pixels can hide text: flatten onto white
        picture = picture.convert("RGBA")
        picture = Image.alpha_composite(Image.new("RGBA", picture.size, "white"), picture)
    return np.array(picture.convert("RGB"))


# ---------- where saved clients live ----------
def pick_folder(title):
    """The Windows folder dialog. The window never sends a path itself, so it can't move files anywhere the user didn't pick."""
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    class Browse(ctypes.Structure):
        _fields_ = [("owner", wintypes.HWND), ("root", ctypes.c_void_p), ("name", ctypes.c_void_p), ("title", wintypes.LPCWSTR),
                    ("flags", wintypes.UINT), ("callback", ctypes.c_void_p), ("param", wintypes.LPARAM), ("image", ctypes.c_int)]

    shell, ole, user = ctypes.windll.shell32, ctypes.windll.ole32, ctypes.windll.user32
    shell.SHBrowseForFolderW.restype = ctypes.c_void_p
    shell.SHGetPathFromIDListW.argtypes = [ctypes.c_void_p, wintypes.LPWSTR]
    ole.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    user.GetForegroundWindow.restype = wintypes.HWND
    ole.CoInitialize(None)
    try:
        name, path = ctypes.create_unicode_buffer(260), ctypes.create_unicode_buffer(32768)
        ask = Browse(user.GetForegroundWindow(), None, ctypes.addressof(name), title, 0x41, None, 0, 0)  # folders only, new style
        item = shell.SHBrowseForFolderW(ctypes.byref(ask))
        if not item:
            return None
        found = shell.SHGetPathFromIDListW(item, path)
        ole.CoTaskMemFree(item)
        return path.value if found else None
    finally:
        ole.CoUninitialize()


def show_folder(folder):
    if os.name == "nt":
        os.startfile(folder)


def on_network(folder):
    """A network share would send the file over the network, which Redactor never does."""
    text = os.path.realpath(folder)
    if text.startswith(("\\\\", "//")):
        return True
    if os.name == "nt":
        import ctypes
        return ctypes.windll.kernel32.GetDriveTypeW(os.path.splitdrive(text)[0] + "\\") == 4
    return False


def cloud_synced(folder):
    names = ("onedrive", "dropbox", "google drive", "googledrive", "my drive", "icloud", "box sync")
    return any(part.casefold().startswith(names) for part in os.path.realpath(folder).replace("\\", "/").split("/"))
