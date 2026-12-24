"""Draw fake screenshots, cover them, and check the pixels where each secret was.
Run: python stress_screens.py [pictures] [first seed]      (all data is randomly generated)"""
import collections
import glob
import io
import random
import sys
import time

import numpy as np
from PIL import Image, ImageDraw, ImageFont

import host
import ocr
import screens
from engine import Session
from stress_test import FOURTH, HELD_OUT, TUNING, UNSEEN, World2

THEMES = [((12, 12, 12), (204, 204, 204)), ((255, 255, 255), (30, 30, 30)), ((0, 43, 54), (131, 148, 150)), ((48, 10, 36), (238, 238, 236)),
          ((30, 30, 30), (106, 200, 120)), ((243, 243, 243), (90, 90, 90))]


def fonts():
    found = [f for pattern in ("/usr/share/fonts/**/*.ttf", "C:/Windows/Fonts/*.ttf") for f in glob.glob(pattern, recursive=True)]
    good = [f for f in found if any(n in f.lower() for n in ("dejavusans", "liberation", "consola", "segoeui", "arial", "calibri", "cour"))]
    return sorted(good) or [None]


def draw(text, rng, files):
    """Returns the picture and a function giving the pixel box of each character."""
    size, path = rng.choice([11, 12, 13, 14, 16, 18, 22]), rng.choice(files)
    font = ImageFont.truetype(path, size) if path else ImageFont.load_default(size)
    back, ink = rng.choice(THEMES)
    lines, height = text.split("\n"), int(size * 1.45)
    width = int(max(font.getlength(line) for line in lines)) + 60
    picture = Image.new("RGB", (max(width, 320), height * len(lines) + 40), back)
    pen, cells, i = ImageDraw.Draw(picture), {}, 0
    for n, line in enumerate(lines):
        pen.text((20, 20 + n * height), line, fill=ink, font=font)
        for k in range(len(line)):
            cells[i + k] = (round(20 + font.getlength(line[:k])), 20 + n * height, round(20 + font.getlength(line[:k + 1])), 20 + (n + 1) * height)
        i += len(line) + 1
    if rng.random() < 0.3:  # some screenshots arrive as JPEG
        buffer = io.BytesIO()
        picture.save(buffer, "JPEG", quality=80)
        picture = Image.open(buffer).convert("RGB")
    return picture, cells, back


def visible(before, after, box, back):
    """Is this character still readable? True if its shape is still there."""
    a, b = (np.asarray(p.crop(box).convert("L")).astype(float) for p in (before, after))
    if a.std() < 4 or b.std() < 4:
        return False
    return np.corrcoef(a.ravel(), b.ravel())[0, 1] > 0.7


def main(count, first=0):
    templates, files = TUNING + HELD_OUT + UNSEEN + FOURTH, fonts()
    planted, leaked, blocked = collections.Counter(), collections.Counter(), 0
    spent = [0, 0]
    for n in range(first, first + count):
        rng = random.Random(f"screen-{n}")
        w = World2(rng)
        text = "\n".join(template(w) for template in rng.sample(templates, 2))
        picture, cells, back = draw(text, rng, files)
        session, terms = Session(), [w.domain]
        pixels, start = np.array(picture), time.time()
        reading = ocr.drive(screens.read(pixels), host.run)
        found = screens.find(session, pixels, reading, w.client, terms)
        spent[0] += time.time() - start
        covers = [dict(f, style=rng.choice(screens.STYLES)) for f in found if f["hide"]]
        start = time.time()
        png, leaks = ocr.drive(screens.build(session, pixels, covers, [f["value"] for f in found if not f["hide"]], w.client, terms, reading), host.run)
        spent[1] += time.time() - start
        if png is None:
            blocked += 1
            print("   blocked:", leaks[:3])
            continue
        after = Image.open(io.BytesIO(png))
        for value, category in w.secrets.items():
            start = text.find(value)
            if start < 0:
                continue
            planted[category] += 1
            seen = [visible(picture, after, cells[i], back) for i in range(start, start + len(value)) if text[i].isalnum()]
            if sum(seen) > max(2, 0.25 * len(seen)):
                leaked[category] += 1
                print(f"   {category}: {value!r} {sum(seen)}/{len(seen)} characters visible (picture {n})")
    total, missed = sum(planted.values()), sum(leaked.values())
    print(f"== {count} pictures: {total - missed}/{total} secrets covered ({100 * (total - missed) / total:.2f}%), {blocked} blocked, "
          f"{spent[0] / count:.2f} s to scan and {spent[1] / count:.2f} s to cover one")


if __name__ == "__main__":
    main(*map(int, sys.argv[1:] or [20]))
