"""Makes the bundled Python small and quick to start: compiled code only, and the standard library in one file.
Thousands of small files are slow on Windows, because the virus scanner looks at each one."""
import compileall
import shutil
import sys
import zipfile
from pathlib import Path

app = Path(sys.argv[1])
lib = app / "python/Lib"
packages = lib / "site-packages"
UNUSED = """onnxruntime/tools onnxruntime/transformers onnxruntime/quantization onnxruntime/backend onnxruntime/datasets google flatbuffers packaging
numpy/f2py numpy/typing numpy/_core/lib numpy/_core/include phonenumbers/geodata phonenumbers/carrierdata phonenumbers/tzdata pypdfium2_cli pycparser
bin sympy mpmath""".split()
for name in UNUSED:
    shutil.rmtree(packages / name, ignore_errors=True)
for name in ("msilib", "sqlite3", "curses", "dbm", "distutils", "pydoc_data", "venv", "wsgiref", "unittest", "asyncio/__none__"):
    if name != "unittest":  # numpy.testing wants it
        shutil.rmtree(lib / name, ignore_errors=True)
for pattern in ("*.pyi", "*.pxd", "*.lib", "*.h"):
    for file in packages.rglob(pattern):
        file.unlink()
compileall.compile_dir(str(app), quiet=1, legacy=True, force=True, invalidation_mode=__import__("py_compile").PycInvalidationMode.UNCHECKED_HASH)
for file in [*lib.rglob("*.py"), *app.glob("*.py")]:
    if file.with_suffix(".pyc").exists():
        (file.with_suffix(".pyc") if file.name == "app.py" else file).unlink()  # app.py is what the launcher starts
with zipfile.ZipFile(app / "python/python313.zip", "w", zipfile.ZIP_STORED) as z:
    for base, folder in ((lib, lib), (packages, packages / "phonenumbers")):
        for file in sorted(folder.rglob("*.pyc")):
            if folder is not lib or packages not in file.parents:
                z.write(file, file.relative_to(base).as_posix())
                file.unlink()
shutil.rmtree(packages / "phonenumbers")
for folder in sorted((p for p in app.rglob("*") if p.is_dir()), reverse=True):
    if not any(folder.iterdir()):
        folder.rmdir()
files = [f for f in app.rglob("*") if f.is_file()]
print(f"{len(files)} files, {sum(f.stat().st_size for f in files) / 1e6:.0f} MB")
