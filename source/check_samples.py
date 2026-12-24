"""Checks the made-up folders in samples/ against sample_answers.json: what must be hidden, and what must stay readable.
Run: python check_samples.py [client]      with "client", each client's name is typed in first, as a careful user would"""
import io
import json
import re
import sys
import time
from pathlib import Path

import numpy as np
from PIL import Image

import core
import host
from engine import normalize
from stress_screens import visible

HERE = Path(__file__).parent
SAMPLES = next(p for p in (HERE / "samples", HERE.parent / "samples") if p.exists())


def places(text, before, value):
    """Where a marked piece is. Line ends and spacing may differ, because Word and PDF text is rebuilt."""
    loose = lambda s: r"\s*".join(re.escape(c) for c in re.sub(r"\s", "", normalize(s)))
    for start in (loose(before), ""):
        found = [m.span(1) for m in re.finditer(f"{start}\\s*({loose(value)})", text)]
        if found:
            return found if not start else found[:1]
    return []


def main(typed):
    answers, total, leaked, blurred, kept = json.loads((HERE / "sample_answers.json").read_text(encoding="utf-8")), 0, [], [], 0
    for folder in dict.fromkeys(name.split("/")[0] for name in answers):
        app, client, start = core.App(None, host), folder.split(" - ")[1] if typed else "", time.time()
        parts = []
        for path in sorted((SAMPLES / folder).iterdir()):
            file = app.add(path.name, path.read_bytes())["id"]
            parts += [(f"{folder}/{path.name}", part) for part in core.drive(app.open(file), host)["parts"]]
        # in the window's order: every file once, then only those the app calls stale
        seen = {part["id"]: core.drive(app.scan(part["id"], client), host) for _, part in parts}
        while ids := app.stale()["ids"]:
            seen |= {i: core.drive(app.scan(i, client), host) for i in ids}
        count = [0, 0]
        for name, part in parts:
            marks = answers[name]
            if part["kind"] == "text":
                doc = app.parts[part["id"]]["doc"]
                dark = np.zeros(len(doc.text) + 1, bool)
                for s, e, key in doc.spans:
                    dark[s:e] |= not doc.items[key]["look"]
                state = lambda s, e: [dark[i] for i in range(s, e) if doc.text[i].isalnum()]
                results = [(value, kind, [state(*p) for p in places(doc.text, before, value)]) for before, value, kind, *_ in marks]
                safe = core.drive(app.build(part["id"], client), host)
                assert safe["safe"] is not None, (name, safe["leaks"])
            else:
                if len(marks[0]) < 4:
                    continue  # a picture inside a document that is also a file of its own
                covers = [dict(b, style="label") for b in seen[part["id"]]["boxes"] if b["hide"]]
                out = core.drive(app.build(part["id"], client, covers=covers), host)
                if out["png"] is None:
                    leaked.append((name, "picture blocked", out["leaks"]))
                    continue
                import base64
                pixels = app._pixels(app.parts[part["id"]])
                before, after = Image.fromarray(pixels), Image.open(io.BytesIO(base64.b64decode(out["png"])))
                size = next((m[3] for m in marks if m[2] == "size"), None)
                k = before.width / size[2] if size else 1
                results = []
                for _, value, kind, (x0, y0, x1, y1) in (m for m in marks if m[2] != "size"):
                    step = (x1 - x0) / len(value)
                    cells = [(round(k * (x0 + i * step)), round(k * y0), round(k * (x0 + (i + 1) * step)), round(k * y1)) for i, c in enumerate(value) if c.isalnum()]
                    results.append((value, kind, [[not visible(before, after, c, None) for c in cells]]))
            for value, kind, states in results:
                assert states, (name, value, "is not in the file")
                hidden = [sum(s) / max(len(s), 1) for s in states]
                if kind == "hide":
                    count[1] += 1
                    good = min(hidden) >= (1 if part["kind"] == "text" else 0.75)
                    count[0] += good
                    if not good:
                        leaked.append((name, value))
                else:
                    kept += 1
                    if max(hidden) > 0.3:
                        blurred.append((name, value))
        total += count[1]
        print(f"{folder}: {count[0]}/{count[1]} hidden, {time.time() - start:.1f} s")
    for name, *what in leaked:
        print("   MISSED", name.split("/")[1], *what)
    for name, value in blurred:
        print("   hidden for nothing", name.split("/")[1], value)
    print(f"== {total - len(leaked)}/{total} hidden, {kept - len(blurred)}/{kept} ordinary words left readable")
    return len(leaked)


if __name__ == "__main__":
    sys.exit(bool(main("client" in sys.argv)))
