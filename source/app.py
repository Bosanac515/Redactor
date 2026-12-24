"""Local app. Serves on 127.0.0.1 only, makes no outbound connections, and opens its own window."""
import json
import os

os.environ["OPENBLAS_NUM_THREADS"] = "1"  # numpy would otherwise use every core, whatever limit the user set
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote


def block_network():
    """Refuse every non-loopback connection from this process, including from libraries."""
    for name in ("connect", "connect_ex", "sendto"):
        real = getattr(socket.socket, name)

        def guarded(self, *args, _real=real):
            address = args[-1]
            if isinstance(address, tuple) and address[0] not in ("127.0.0.1", "::1", "localhost"):
                raise PermissionError("Outbound network access is blocked.")
            return _real(self, *args)

        setattr(socket.socket, name, guarded)


block_network()


def full_speed():
    """Windows may run a program without a window of its own on slow cores at low speed. Our window belongs to Edge, so say no to that."""
    import ctypes
    try:  # PROCESS_POWER_THROTTLING_STATE: version 1, about execution speed, throttling off
        ctypes.windll.kernel32.SetProcessInformation(ctypes.c_void_p(-1), 4, ctypes.byref((ctypes.c_ulong * 3)(1, 1, 0)), 12)
    except (AttributeError, OSError):  # Windows before 8
        pass


if os.name == "nt":
    full_speed()

HERE = Path(__file__).parent
DATA = Path(os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "Redactor"
KEY = secrets.token_urlsafe(32)  # proves a request comes from the page we opened
NONCE = secrets.token_urlsafe(16)
MAX_BODY = 110_000_000
CLOSE_AFTER = 10  # seconds without any open page before quitting; long enough to survive a reload
pages = set()
server = None
loaded = threading.Event()  # set once the engine can be used
core = app = None


def load():
    """Runs while the window is already opening. The screenshot reader loads after everything else is usable."""
    global core, app
    import core as core_
    import engine
    import host
    import numpy as np
    ready = core_.App(engine.Vault(DATA / "clients.vault"), host)
    try:
        saved = {k: int(v) for k, v in ready._settings().items() if k in host.limits}
    except (TypeError, ValueError):  # settings.json was edited by hand
        saved = {}
    host.set_limits(cpu=saved.get("cpu"), ram=saved.get("ram"))
    core, app = core_, ready
    engine.model_spans("Warm up.")
    loaded.set()
    host.run("find", np.zeros((1, 3, 32, 32), np.float32))
    host.run("read", np.zeros((1, 3, 48, 320), np.float32))
    host.set_limits(gpu=saved.get("gpu"))  # tested again at every start, because drivers change


def page_closed(page):
    """Quit once the last page is gone, closed or crashed, unless one comes back (a reload)."""
    pages.discard(page)

    def check():
        if not pages:
            server.shutdown()

    timer = threading.Timer(CLOSE_AFTER, check)
    timer.daemon = True
    timer.start()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # never log requests
        pass

    def head(self, status, type_, length=None):
        self.send_response(status)
        for header, value in (
            ("Content-Type", type_ + "; charset=utf-8"), ("Cache-Control", "no-store"),
            ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
            ("Content-Security-Policy", f"default-src 'none'; script-src 'nonce-{NONCE}'; style-src 'nonce-{NONCE}'; img-src blob:; "
                                        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
        ):
            self.send_header(header, value)
        if length is not None:
            self.send_header("Content-Length", str(length))
        self.end_headers()

    def reply(self, status, body, type_="application/json"):
        data = body.encode()
        self.head(status, type_, len(data))
        self.wfile.write(data)

    def hold_open(self):
        """Each page keeps this request open. When it breaks, that page is gone."""
        page = object()
        pages.add(page)
        try:
            self.head(200, "text/plain")
            while True:
                self.wfile.write(b".")
                time.sleep(2)
        except OSError:
            page_closed(page)

    def local_host(self):  # stops DNS-rebinding websites from reaching us
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

    def do_GET(self):
        if not self.local_host() or self.path != "/":
            return self.reply(404, "Not found", "text/plain")
        self.reply(200, (HERE / "index.html").read_text(encoding="utf-8").replace("__NONCE__", NONCE), "text/html")

    def do_POST(self):
        """Answers with one JSON object per line: any number of {"at": share done, "found": ...}, then {"done": answer} or {"error": text}."""
        if not self.local_host() or not secrets.compare_digest(self.headers.get("X-Key", "").encode(), KEY.encode()):
            return self.reply(403, '{"error": "Forbidden. Close this window and start Redactor again."}')
        try:
            length = int(self.headers.get("Content-Length", 0))
            if not length:
                raise ValueError("That file is empty.")
            if not 0 < length <= MAX_BODY:
                raise ValueError("That file is too large (100 MB at most).")
            data = self.rfile.read(length)
            if self.path == "/alive":
                return self.hold_open()
            loaded.wait(120)
            if self.path == "/add":  # the file itself, with its name in a header
                return self.reply(200, json.dumps({"done": app.add(unquote(self.headers.get("X-Name", "file")), data)}))
            body = json.loads(data)
            if not isinstance(body, dict):
                raise ValueError("Bad request")
        except ValueError as e:
            return self.reply(400, json.dumps({"error": str(e)}))
        import host
        self.head(200, "application/x-ndjson")
        try:
            say = lambda **line: self.wfile.write(json.dumps(line).encode() + b"\n")  # breaks off the work if the page went away
            answer = core.drive(core.handle(app, self.path[1:], body), host, lambda at, found: say(at=round(at, 4), found=found))
            say(done=answer)
        except OSError:
            pass
        except ValueError as e:
            say(error=str(e))
        except Exception as e:  # report the kind of error only, never the pasted data
            say(error=f"Internal error ({type(e).__name__}). Nothing was copied.")


class Server(ThreadingHTTPServer):
    request_queue_size = 32  # the default of 5 resets bursts of requests
    daemon_threads = True
    allow_reuse_address = os.name != "nt"  # on Windows this flag would let another program share the port


def browsers():
    """Edge ships with Windows; Chrome and Chromium take the same options."""
    for root in filter(None, (os.environ.get(v) for v in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"))):
        yield from (Path(root) / p for p in (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe"))
    yield from (Path(p) for p in map(shutil.which, ("microsoft-edge", "google-chrome", "chromium", "chromium-browser")) if p)


def monitors():
    """Every monitor as (its edges, its edges without the taskbar, scaling), and which of them the mouse is on. Windows only."""
    import ctypes
    from ctypes import wintypes as w

    class Info(ctypes.Structure):
        _fields_ = [("size", w.DWORD), ("all", w.RECT), ("work", w.RECT), ("flags", w.DWORD)]

    user, found, handles, at = ctypes.WinDLL("user32"), [], [], w.POINT()
    user.SetThreadDpiAwarenessContext(ctypes.c_void_p(-4))  # or Windows reports made-up sizes for scaled monitors
    user.MonitorFromPoint.restype = w.HMONITOR
    each = ctypes.WINFUNCTYPE(w.BOOL, w.HMONITOR, w.HDC, w.LPRECT, w.LPARAM)
    user.EnumDisplayMonitors(None, None, each(lambda handle, *_: handles.append(handle) or True), 0)
    for handle in handles:
        info, x, y = Info(ctypes.sizeof(Info)), w.UINT(96), w.UINT(96)
        user.GetMonitorInfoW(w.HMONITOR(handle), ctypes.byref(info))
        ctypes.WinDLL("shcore").GetDpiForMonitor(w.HMONITOR(handle), 0, ctypes.byref(x), ctypes.byref(y))
        found.append((*((r.left, r.top, r.right, r.bottom) for r in (info.all, info.work)), x.value / 96))
    user.GetCursorPos(ctypes.byref(at))
    return found, handles.index(user.MonitorFromPoint(at, 2))  # 2: the nearest one


def browser_layout(screens):
    """The top left corner of each monitor in the browser's own units. It divides each monitor by its scaling, which leaves gaps,
    then pushes them back together, working outwards from the main one at 0,0. screens: (edges, scaling)."""
    def slide(a, b, c, d, start, one, other):
        """Where a monitor from c to d sits along the side of one from a to b that begins at start."""
        end, length = start + (b - a) / one, (d - c) / other
        if d == b and c != a:
            return end - length
        if a <= c <= b:
            return start + (c - a) / one
        return end - (b - d) / one - length if a <= d <= b else start + (c - a) / other

    placed = {i: (0, 0) for i, (edges, _) in enumerate(screens) if edges[:2] == (0, 0)}
    todo = list(placed)
    while todo:
        i = todo.pop()
        (left, top, right, bottom), scale = screens[i]
        x, y = placed[i]
        for j, ((l, t, r, b), other) in enumerate(screens):
            if j in placed:
                continue
            if (l == right or r == left) and t <= bottom and b >= top:
                placed[j] = (x + (right - left) / scale if l == right else x - (r - l) / other, slide(top, bottom, t, b, y, scale, other))
            elif (t == bottom or b == top) and l <= right and r >= left:
                placed[j] = (slide(left, right, l, r, x, scale, other), y + (bottom - top) / scale if t == bottom else y - (b - t) / other)
            else:
                continue
            todo.append(j)
    return placed


def window_place():
    """Centred on the monitor the mouse is on, because that is where Redactor was started. The page corrects it if the browser put it elsewhere (index.html)."""
    try:
        found, i = monitors()
        edges, work, scale = found[i]
        x, y = browser_layout([(edges, scale) for edges, _, scale in found])[i]
        wide, high = (work[2] - work[0]) / scale, (work[3] - work[1]) / scale
        w, h = min(1440, wide * .9), min(940, high * .9)
        x, y = x + (work[0] - edges[0]) / scale + (wide - w) / 2, y + (work[1] - edges[1]) / scale + (high - h) / 2
        return [f"--window-size={w:.0f},{h:.0f}", f"--window-position={x:.0f},{y:.0f}"]
    except (AttributeError, ImportError, OSError, LookupError, ValueError):  # not Windows, or an old one
        return ["--window-size=1440,940"]


def window_options(url):
    return [f"--app={url}", f"--user-data-dir={DATA / 'window'}", "--inprivate", "--incognito", *window_place(),
            "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-sync", "--disable-background-networking",
            "--disable-component-update", "--disable-background-mode",
            # the window can reach this app and nothing else: every other address goes to a proxy that isn't there
            "--proxy-server=127.0.0.1:1", "--proxy-bypass-list=<-loopback>;127.0.0.1"]


def open_window(url):
    for browser in browsers():
        if browser.exists():
            subprocess.Popen([str(browser), *window_options(url)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
    webbrowser.open(url)


def stay_polite():
    """Give way to whatever else the user is doing."""
    if os.name == "nt":
        import ctypes
        below_normal = 0x4000
        ctypes.windll.kernel32.SetPriorityClass(ctypes.c_void_p(-1), below_normal)
    else:
        os.nice(5)


def main():
    global server
    try:
        server = Server(("127.0.0.1", 8765), Handler)
    except OSError:
        server = Server(("127.0.0.1", 0), Handler)
    url = f"http://127.0.0.1:{server.server_port}/#{KEY}"
    never_opened = threading.Timer(180, lambda: pages or server.shutdown())  # the window failed to start
    never_opened.daemon = True
    if "--no-browser" in sys.argv:
        print(url, flush=True)
    else:
        open_window(url)
        never_opened.start()
    stay_polite()  # after opening the window, which would otherwise inherit it
    threading.Thread(target=load, daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
