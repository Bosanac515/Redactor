"""Builds the website into docs/ of the repository, or web/site if there is none. Needs Node and pip. Run: npm ci, then python build.py"""
import gzip
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

WEB = Path(__file__).parent
APP, MODULES = WEB.parent, WEB / "node_modules"
DEMO = {"report.txt": "1_report.txt", "scan output.txt": "2_scan_output.txt", "screenshot.png": "5_screenshot.png", "Word report.docx": "6_report.docx"}  # made up
SITE = APP.parent / "docs" if (APP.parent / "docs").exists() else WEB / "site"
WHEELS = ["numpy==2.6.0rc1", "pypdfium2==5.16.0", "phonenumbers==9.0.46"]
SKIP = re.compile(r"(^|/)(tests?|testing|f2py|random|fft|polynomial|_examples|typing|pypdfium2_cli|geodata|tzdata|carrierdata)/|"
                  r"\.(pyi|pxd|h|a|lib|c|txt|toml|build)$|_tests\.|/METADATA$|/RECORD$")


def bundle(licences):
    """Everything Python needs in one zip. Adds the wheels' licence texts to licences."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z, tempfile.TemporaryDirectory() as folder:
        put = lambda name, data: z.writestr(zipfile.ZipInfo(name), data, zipfile.ZIP_DEFLATED, 9)  # no dates, so the same files make the same zip
        for name in ("core.py", "engine.py", "files.py", "names.py", "ocr.py", "screens.py", "words.txt"):
            put(name, (APP / name).read_bytes())
        for name in ("host.py", "bridge.py"):
            put(name, (WEB / name).read_bytes())
        for name in ("names.npz", "letters.json", "glyphs.npz", "suffixes.txt"):
            put("models/" + name, (APP / "models" / name).read_bytes())
        subprocess.run([sys.executable, "-m", "pip", "download", "-q", "--no-deps", "-d", folder, "--platform", "pyemscripten_2026_0_wasm32", "--platform", "any",
                        "--python-version", "3.14", "--implementation", "cp", "--abi", "cp314", "--abi", "none", "--only-binary=:all:", *WHEELS], check=True)
        for wheel in sorted(Path(folder).glob("*.whl")):
            with zipfile.ZipFile(wheel) as w:
                licences += [(f"{wheel.name.split('-')[0]}: {Path(name).name}", w.read(name).decode("utf-8", "replace")) for name in w.namelist()
                             if ".dist-info/licenses/" in name and not name.endswith("/")]
                for name in w.namelist():
                    if not SKIP.search(name) and not name.endswith("/"):
                        put("lib/" + name, w.read(name))
    return out.getvalue()


def main():
    address = (SITE / "CNAME").read_text() if (SITE / "CNAME").exists() else ""  # GitHub keeps the site's own address in this file
    shutil.rmtree(SITE, ignore_errors=True)
    (SITE / "assets").mkdir(parents=True)
    subprocess.run([str(MODULES / ".bin/esbuild"), str(WEB / "worker.js"), "--bundle", "--format=esm", "--minify", "--platform=browser", "--log-level=warning",
                    "--external:node:*", "--external:ws", "--external:fs", "--external:path", "--external:url", "--external:module", "--external:vm", "--external:child_process", "--external:crypto",
                    f"--outfile={SITE / 'worker.js'}"], check=True)
    licences = [("Pyodide", "Mozilla Public License 2.0, https://mozilla.org/MPL/2.0/. Unmodified. Source: https://github.com/pyodide/pyodide"),
                ("Python", (Path(json.__file__).parents[1] / "LICENSE.txt").read_text(encoding="utf-8")),
                *((f"@noble/{n}", (MODULES / "@noble" / n / "LICENSE").read_text(encoding="utf-8")) for n in ("hashes", "ciphers")),
                ("ONNX Runtime (its own parts: https://github.com/microsoft/onnxruntime/blob/main/ThirdPartyNotices.txt)", (WEB / "onnxruntime-LICENSE.txt").read_text(encoding="utf-8")),
                ("Models", (APP / "models/NOTICE.txt").read_text(encoding="utf-8")), ("Word list", (APP / "words-LICENSE.txt").read_text(encoding="utf-8"))]
    lock = json.loads((MODULES / "pyodide/pyodide-lock.json").read_text())
    lock["packages"] = {}
    parts = {"worker.js": (SITE / "worker.js").read_bytes(), "pyodide.asm.wasm": (MODULES / "pyodide/pyodide.asm.wasm").read_bytes(),
             "python_stdlib.zip": (MODULES / "pyodide/python_stdlib.zip").read_bytes(), "pyodide-lock.json": json.dumps(lock).encode(),
             "ort.wasm": (MODULES / "onnxruntime-web/dist/ort-wasm-simd-threaded.wasm").read_bytes(), "app.zip": bundle(licences),
             "find.onnx": (APP / "models/find.onnx").read_bytes(), "read.onnx": (APP / "models/read.onnx").read_bytes()}
    samples = next(p for p in (APP / "samples", APP.parent / "samples") if p.exists())
    parts |= {"demo_" + name.replace(" ", "_"): (samples / file).read_bytes() for name, file in DEMO.items()}
    (SITE / "worker.js").unlink()
    assets = []
    for name, data in parts.items():
        packed = gzip.compress(data, 9, mtime=0)
        (SITE / "assets" / (name + ".gz")).write_bytes(packed)
        assets.append([name, len(packed), hashlib.sha256(packed).hexdigest()])

    page = (APP / "index.html").read_text(encoding="utf-8")
    style = re.search(r'<style nonce="__NONCE__">\n(.*?)</style>', page, re.S)
    script = re.search(r'<script nonce="__NONCE__">\n(.*?)</script>', page, re.S)
    (SITE / "style.css").write_text(style.group(1), encoding="utf-8")
    (SITE / "app.js").write_text(script.group(1), encoding="utf-8")
    (SITE / "backend.js").write_text((WEB / "backend.js").read_text(encoding="utf-8").replace('"__ASSETS__"', json.dumps(assets)), encoding="utf-8")
    sums = {n: "sha256-" + __import__("base64").b64encode(hashlib.sha256((SITE / n).read_bytes()).digest()).decode() for n in ("style.css", "app.js", "backend.js")}
    policy = ("default-src 'none'; script-src 'self' blob: 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' blob:; connect-src 'self'; "
              "worker-src blob:; base-uri 'none'; form-action 'none'")
    page = page.replace(script.group(0), f'<script src="backend.js" integrity="{sums["backend.js"]}"></script>\n<script src="app.js" integrity="{sums["app.js"]}"></script>')
    page = page.replace(style.group(0), f'<meta http-equiv="Content-Security-Policy" content="{policy}">\n<meta name="referrer" content="no-referrer">\n'
                                        f'<link rel="icon" href="icon.png">\n<link rel="stylesheet" href="style.css" integrity="{sums["style.css"]}">')
    steps = "for the real names</li></ol>"
    assert page.count(steps) == 1
    page = page.replace(steps, steps + '\n    <p><a href="https://github.com/Bosanac515/redactor/releases/latest" target="_blank" rel="noopener noreferrer">Get the Windows app</a>: '
                                       'about twice as fast, and it can save clients.</p>')
    (SITE / "index.html").write_text(page, encoding="utf-8")
    shutil.copy(WEB / "icon.png", SITE / "icon.png")
    (SITE / ".nojekyll").write_text("")
    if address:
        (SITE / "CNAME").write_text(address)
    (SITE / "licenses.txt").write_text("\n\n".join(f"{'=' * 100}\n{name}\n\n{text.strip()}" for name, text in licences) + "\n", encoding="utf-8")
    print(f"{SITE}: {sum(f.stat().st_size for f in SITE.rglob('*') if f.is_file()) / 1e6:.1f} MB")
    for name, size, _ in assets:
        print(f"  {name:20} {size / 1e6:6.2f} MB")


if __name__ == "__main__":
    main()
