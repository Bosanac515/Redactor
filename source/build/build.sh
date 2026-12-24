#!/bin/sh
# Builds Redactor.exe on Linux. Needs: Go, mingw-w64, Python 3.13 with pip and Pillow, curl.
# The files in ../models are ready to use; export_*.py show how they were made.
set -e
cd "$(dirname "$0")"
W=${WORK:-/tmp/redactor-build}
PY=${PYTHON:-python3}
RUNTIME="https://github.com/astral-sh/python-build-standalone/releases/download/20251014/cpython-3.13.9%2B20251014-x86_64-pc-windows-msvc-install_only_stripped.tar.gz"
rm -rf "$W" && mkdir -p "$W/app"
curl -fsSL "$RUNTIME" -o "$W/python.tgz"
tar xzf "$W/python.tgz" -C "$W/app"
sed -e '/!= "win32"/d' -e 's/;.*//' ../requirements.txt > "$W/requirements.txt"  # pip would pick this computer's lines, not Windows'
"$PY" -m pip install -q --platform win_amd64 --python-version 3.13 --only-binary=:all: --target "$W/app/python/Lib/site-packages" -r "$W/requirements.txt"
cd "$W/app/python"
rm -rf Scripts include libs tcl DLLs/_tkinter.pyd DLLs/tcl* DLLs/tk* Lib/idlelib Lib/tkinter Lib/turtledemo Lib/ensurepip Lib/test Lib/lib2to3 Lib/turtle.py \
  Lib/site-packages/pip* Lib/site-packages/phonenumbers/geodata Lib/site-packages/phonenumbers/carrierdata \
  Lib/site-packages/phonenumbers/tzdata Lib/site-packages/numpy/f2py Lib/site-packages/bin Lib/site-packages/pypdfium2_cli
find . -name __pycache__ -type d -prune -exec rm -rf {} +
find Lib/site-packages -type d \( -name tests -o -name test \) -prune -exec rm -rf {} +
cd "$OLDPWD"
for f in app core engine files host names ocr screens; do cp ../$f.py "$W/app/"; done
cp -r ../index.html ../words.txt ../words-LICENSE.txt ../models "$W/app/"
"$PY" pack.py "$W/app"
rm -f payload.zip && (cd "$W/app" && zip -q -9 -r "$OLDPWD/payload.zip" .)
"$PY" - <<'PY'
from PIL import Image, ImageDraw
s = 256
i = Image.new("RGBA", (s, s)); d = ImageDraw.Draw(i)
d.rounded_rectangle((8, 8, s - 8, s - 8), 52, fill="#2457d6")
for y, a, b in ((66, 52, 204), (110, 52, 120), (154, 52, 170)):
    d.rounded_rectangle((a, y, b, y + 22), 11, fill="white")
d.rounded_rectangle((132, 104, 204, 138), 8, fill="#0d1424")
i.save("icon.ico", sizes=[(n, n) for n in (16, 24, 32, 48, 64, 128, 256)])
PY
x86_64-w64-mingw32-windres app.rc -O coff -o app_windows_amd64.syso
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-H windowsgui -s -w" -o ../Redactor.exe .
rm -f payload.zip icon.ico app_windows_amd64.syso
ls -la ../Redactor.exe
