"""Find and cover sensitive text in screenshots. The text reader (OCR) runs on this machine.
A picture is an array of rows, columns and red-green-blue. Functions marked "steps" are generators, see ocr.py."""
import difflib
import re
import secrets
import statistics
import struct
import zlib
from functools import lru_cache
from pathlib import Path

import numpy as np

import ocr
from engine import FILE_EXTS, MODEL_GUESS, NAME_GUESS, ODD_GUESS, SAFE_WORDS, WORD_NAMES, aliases, normalize, ordinary, regex_spans, term_spans

SPACE, WIDE_SPACE = 0.55, 0.9  # gap in character widths; between the two it may be a space or a split word
DOTTED = re.compile(r"(?<!\d)(?=[\d,]*\.)\d{1,3}(?:[.,]\d{1,3}){3}(?!\d)")  # an address where a tiny dot was read as a comma
SCALES = (1.0, 1.5)
SEPARATORS = ":@\\/,;=|()[]<>'\""  # kept visible next to a cover, so the command still reads
SOFT = {NAME_GUESS, ODD_GUESS, MODEL_GUESS, "mixed letters and numbers", "letters and numbers mixed", "part of an address",
        "long random-looking string"}  # not trusted when doubtful gaps are closed, because joined words look odd
STYLES = ("label", "blur", "black")
FLAG = re.compile(r"-{1,2}[A-Za-z]{1,12}")
NUMBER = re.compile(r"\W*\d{1,5}\W*")


def scales(picture):
    """Every picture is read twice, because the two readings make different mistakes. Small ones are enlarged for tiny fonts."""
    return SCALES if max(picture.shape[:2]) <= 1400 else (1.0, 0.8)


def read(picture, before=None, covered=()):
    """Steps. Returns {"lines": lines for each scale, "codes": QR codes}. Also yields ("lines", share done, new lines).
    before, covered: the reading of the original and the boxes since painted over, to skip lines that can't have changed."""
    out, plan = [], scales(picture)
    for n, scale in enumerate(plan):
        steps, answer = ocr.read(picture, scale, before and before["lines"][n], covered, out[0] if out else None), None
        while True:
            try:
                step = steps.send(answer)
            except StopIteration as end:
                out.append(end.value)
                break
            if step[0] == "lines":
                step = ("lines", (n + step[1]) / len(plan), step[2])
            answer = yield step
    return {"lines": out, "codes": [] if before else qr_codes(picture)}


def _bounds(chars):
    return min(c[1] for c in chars), min(c[2] for c in chars), max(c[3] for c in chars), max(c[4] for c in chars)


def _overlap(a, b):
    w, h = min(a[2], b[2]) - max(a[0], b[0]), min(a[3], b[3]) - max(a[1], b[1])
    return max(w, 0) * max(h, 0) / max((a[2] - a[0]) * (a[3] - a[1]), 1)


def _layout(lines, space):
    """One text with a box for every character. The reader drops spaces, so gaps put them back."""
    text, boxes = [], []
    rows = []
    for score, chars in sorted(lines, key=lambda l: _bounds(l[1])[1]):
        _, y0, _, y1 = _bounds(chars)
        row = next((r for r in rows if min(r[1], y1) - max(r[0], y0) > 0.6 * min(r[1] - r[0], y1 - y0)), None)
        if row:
            row[2].append(chars)
        else:
            rows.append((y0, y1, [chars]))
    for _, _, pieces in rows:
        for chars in sorted(pieces, key=lambda c: c[0][1]):
            width = statistics.median(c[3] - c[1] for c in chars)
            for i, c in enumerate(chars):
                if i and c[1] - chars[i - 1][3] > space * width and text[-1] != " ":
                    text.append(" ")
                    boxes.append(None)
                text.append(c[0])
                boxes.append(c[1:])
            text.append("   ")
            boxes += [None] * 3
        text.append("\n")
        boxes.append(None)
    return "".join(text), boxes


def texts(reading):
    """[(text, boxes, joined)] for each way of reading it, and boxes for text too unclear to trust."""
    passes, unclear = [], []
    for lines in reading["lines"]:
        unclear += [_bounds(chars) for score, chars in lines if score < 0.6]
        for space in (SPACE, WIDE_SPACE):
            clean = [(normalize(c), b) for c, b in zip(*_layout(lines, space))]  # keeps characters and boxes in step
            text = DOTTED.sub(lambda m: m.group().replace(",", "."), "".join(c for c, _ in clean))
            passes.append((text, [b for c, b in clean for _ in c], space == WIDE_SPACE))
    return passes, unclear


def _pieces(text, boxes, s, e):
    """Pixel boxes for text[s:e], one per line."""
    row, first, last = [], 0, 0
    for i in range(s, e + 1):
        if i == e or text[i] == "\n":
            if row:
                x0, y0, x1, y1 = min(b[0] for b in row), min(b[1] for b in row), max(b[2] for b in row), max(b[3] for b in row)
                pad = max(2, 0.14 * (y1 - y0))
                left, right = x0 - pad, x1 + pad  # stop short of a neighbouring : or @
                if first and boxes[first - 1] and text[first - 1] in SEPARATORS:
                    left = min(x0 - 1, max(left, boxes[first - 1][2]))
                if last + 1 < len(text) and boxes[last + 1] and text[last + 1] in SEPARATORS:
                    right = max(x1 + 1, min(right, boxes[last + 1][0]))
                yield left, y0 - pad / 2, right, y1 + pad / 2
            row = []
        elif boxes[i]:
            first, last = (i, i) if not row else (first, i)
            row.append(boxes[i])


def _close(boxes, a, b, covered):
    """Characters a and b sit either side of a doubtful gap, and exactly one of them is covered."""
    if a < 0 or b >= len(boxes) or not boxes[a] or not boxes[b] or (covered[a] == 1) == (covered[b] == 1):
        return False
    width = (boxes[a][2] - boxes[a][0] + boxes[b][2] - boxes[b][0]) / 2
    return boxes[b][0] - boxes[a][2] < WIDE_SPACE * width


def find(session, picture, reading, client="", terms=(), added=()):
    """Everything readable as boxes. hide=True: proposed for covering; the user can flip each one."""
    height, width = picture.shape[:2]
    passes, unclear = texts(reading)
    results = []

    def put(box, value, type_, reason, hide, joined=False):
        box = [max(0, int(box[0])), max(0, int(box[1])), min(width, int(box[2]) + 1), min(height, int(box[3]) + 1)]
        if box[2] <= box[0] or box[3] <= box[1]:
            return
        for r in results:
            if r["hide"] and _overlap(box, r["box"]) > 0.8:  # the other pass already covers it
                return
            row = min(box[3], r["box"][3]) - max(box[1], r["box"][1]) > 0.55 * min(box[3] - box[1], r["box"][3] - r["box"][1])
            if r["hide"] and hide and row and max(_overlap(box, r["box"]), _overlap(r["box"], box)) > 0.2:  # two readings of one thing
                old = (r["value"] or "").casefold()
                if joined and old and value and value.casefold().replace(old, "", 1).strip(".-_/ ") in FILE_EXTS:
                    return  # "secretsdump.py" run into the word after it
                a = r["box"]
                r["box"] = [min(a[0], box[0]), min(a[1], box[1]), max(a[2], box[2]), max(a[3], box[3])]
                if value and len(value) > len(r["value"] or ""):
                    r.update(value=value, type=type_, reason=reason)
                results[:] = [q for q in results if q is r or q["hide"] or _overlap(q["box"], r["box"]) < 0.8]
                return
        if hide:  # a cover replaces the plain words under it
            results[:] = [r for r in results if r["hide"] or _overlap(r["box"], box) < 0.8]
        results.append({"box": box, "value": value, "type": type_, "reason": reason, "hide": hide})

    detected, known = [], {v for v, _ in session.known.values() if len(v) >= 5}
    for text, boxes, joined in passes:
        text, _, items, spans = session.detect(text, client, terms, added)
        if joined:
            spans = [x for x in spans if not items[x[2]]["look"] and (items[x[2]]["reason"] not in SOFT or "mixed" in items[x[2]]["reason"])]
        detected.append((text, boxes, items, spans, joined))
        known |= {i["value"] for i in items.values() if not i["look"] and i["sure"] and len(i["value"]) >= 5}
    for text, boxes, items, spans, joined in sorted(detected, key=lambda d: d[4]):
        covered = bytearray(len(text))
        for s, e, key in spans:
            item = items[key]
            if item["look"] and all(ordinary(p) or p.casefold() in FILE_EXTS for p in re.findall(r"[^\W_]+", item["value"])):
                continue  # a plain word with a capital letter
            covered[s:e] = b"\x01" * (e - s)
            if joined and item["reason"] in SOFT and not any(  # only to complete something already partly covered
                    r["hide"] and _overlap(r["box"], box) > 0.5 for box in _pieces(text, boxes, s, e) for r in results):
                continue
            for box in _pieces(text, boxes, s, e):
                put(box, item["value"], item["type"], item["reason"], key not in session.kept, joined)
        for m in re.finditer(r"\S+", text) if not joined else ():
            word, hit = m.group(), any(covered[m.start():m.end()])
            before = text[:m.start()].rstrip(" ")
            after = text[m.end() + 1:m.end() + 2]
            if not hit and any(c.isalnum() for c in word) and not FLAG.fullmatch(word) and (
                    len(word) <= 4 or word[0].isupper() and (after.isupper() or after.isdigit()) or word[-1] in "_-.@\\" or word[0] in "_-.@\\") and (
                    _close(boxes, m.start() - 2, m.start(), covered) or _close(boxes, m.end() - 1, m.end() + 1, covered)):
                covered[m.start():m.end()] = b"\x02" * len(word)  # probably the tail of a split word
                for box in _pieces(text, boxes, m.start(), m.end()):
                    put(box, word, "CUSTOM", "touches something sensitive", True)
                continue
            if not hit and re.match(r"[A-Z][a-z]{2,}", word) and before and covered[len(before) - 1] and before[-1].isalpha() \
                    and re.match(r"[A-Za-z]+", word).group().casefold() not in SAFE_WORDS:
                hit = True  # a surname that is also a word, after a covered first name
                covered[m.start():m.end()] = b"\x01" * len(word)
                for box in _pieces(text, boxes, m.start(), m.end()):
                    put(box, word, "PERSON", "may be a surname", True)
            follow = m.end() + len(text[m.end():]) - len(text[m.end():].lstrip(" "))
            if not hit and word.casefold().strip(".,:;") in WORD_NAMES and word[0].isupper() and follow > m.end() and any(covered[follow:follow + 3]) \
                    and re.match(r"[A-Z0][a-z'\u2019]", text[follow:follow + 2]):
                covered[m.start():m.end()] = b"\x01" * len(word)  # "Grant" before a covered "O'Connor"
                for box in _pieces(text, boxes, m.start(), m.end()):
                    put(box, word, "PERSON", "may be a first name", True)
                continue
            # The reader joins words and splits values, so the unusual rest of a partly covered word goes too.
            runs = re.finditer(r"[^\s\"'<>(){}\[\],;|=\0]+", "".join("\0" if covered[i] else text[i] for i in range(m.start(), m.end())))
            for s, e in [(m.start() + r.start(), m.start() + r.end()) for r in runs] if hit else [m.span()]:
                rest = text[s:e]
                if not any(c.isalnum() for c in rest) or NUMBER.fullmatch(rest):  # a port or a user's number in a dump
                    continue
                label = re.search(r"[\w-]+\.$", rest) if e < m.end() and covered[e] else None
                if label:  # "gitlab." right before a covered domain
                    for box in _pieces(text, boxes, s + label.start(), e):
                        put(box, label.group().rstrip("."), "HOST", "host under a domain", True)
                    e = s + label.start()
                    rest = text[s:e]
                    if not any(c.isalnum() for c in rest):
                        continue
                touching = hit and (s > m.start() and covered[s - 1] and text[s - 1].isalnum() and rest[0].isalnum()
                                  or e < m.end() and covered[e] and text[e].isalnum() and rest[-1].isalnum())
                # it also confuses characters such as 0/O and l/1, so near matches count
                near = next((k for k in known if abs(len(k) - len(rest)) <= 2 and difflib.SequenceMatcher(
                    None, k.casefold(), rest.casefold()).ratio() >= 0.82), None) if len(rest) >= 5 else None
                odd = touching or hit and not all(ordinary(p) for p in re.findall(r"[^\W_]+", rest))
                for box in _pieces(text, boxes, s, e):
                    put(box, near or rest, "CUSTOM", f"looks like {near}" if near else "next to something sensitive" if odd else "plain text",
                        bool(near or odd))
    for box in unclear:
        put(box, None, None, "too unclear to read, so covered", True)
    for box in reading["codes"]:
        put(box, None, None, "QR code", True)
    size = lambda r: (r["box"][2] - r["box"][0]) * (r["box"][3] - r["box"][1])
    inside = lambda r: any(q is not r and q["hide"] and size(q) > size(r) and _overlap(r["box"], q["box"]) > 0.85 for q in results)
    return [r for r in results if not (r["hide"] and inside(r))]


def _marks(dark):
    """Centres of dark-light-dark-light-dark runs in the ratio 1:1:3:1:1 along each row, as (row, column, module size)."""
    flat = np.pad(dark, ((0, 0), (1, 1)), constant_values=False)
    edge = np.flatnonzero(flat.ravel()[1:] != flat.ravel()[:-1]) + 1
    if len(edge) < 6:
        return np.zeros((0, 3))
    runs = np.diff(edge)
    five = np.stack([runs[k:len(runs) - 4 + k] for k in range(5)], 1)
    start, size = edge[:len(five)], five.sum(1)
    unit, wide = size / 7, flat.shape[1]
    good = flat.ravel()[start] & (start // wide == (start + size) // wide) & (unit >= 1.5)
    good &= (np.abs(five[:, [0, 1, 3, 4]] - unit[:, None]) <= 0.55 * unit[:, None] + 0.5).all(1) & (np.abs(five[:, 2] - 3 * unit) <= unit)
    return np.stack([start // wide, start % wide - 1 + size / 2, unit], 1)[good]


def qr_codes(picture):
    """Boxes around QR codes, found by their three corner squares. Light-on-dark ones count too."""
    grey, found = picture.sum(2, dtype=np.uint16), []  # brightness times three
    for dark in (grey < 300, grey < 480, grey > 384):
        across, down = _marks(dark), _marks(dark.T)
        corners = []
        for y, x, unit in across:
            if len(down) and ((np.abs(down[:, 0] - x) < 1.6 * unit) & (np.abs(down[:, 1] - y) < 1.6 * unit) & (np.abs(down[:, 2] / unit - 1) < 0.35)).any():
                near = next((c for c in corners if abs(c[0] - x) < 3 * unit and abs(c[1] - y) < 3 * unit), None)
                if near is None:
                    corners.append((x, y, unit))
        for i, a in enumerate(corners[:60]):  # a is the corner between the other two
            for j, b in enumerate(corners[:60]):
                for c in corners[j + 1:60]:
                    if i == j or a == c or max(a[2], b[2], c[2]) > 1.5 * min(a[2], b[2], c[2]):
                        continue
                    p, q = (b[0] - a[0], b[1] - a[1]), (c[0] - a[0], c[1] - a[1])
                    m, n = np.hypot(*p), np.hypot(*q)
                    if m > 10 * a[2] and abs(m / n - 1) < 0.15 and abs(p[0] * q[0] + p[1] * q[1]) < 0.15 * m * n:
                        xs, ys = (a[0], b[0], c[0], b[0] + c[0] - a[0]), (a[1], b[1], c[1], b[1] + c[1] - a[1])
                        pad = 5.5 * a[2]
                        found.append((min(xs) - pad, min(ys) - pad, max(xs) + pad, max(ys) + pad))
    return found


@lru_cache(maxsize=1)
def _glyphs():
    with np.load(Path(__file__).parent / "models" / "glyphs.npz") as data:
        return {chr(int(k[1:])): data[k].astype(np.float32) / 255 for k in data.files}


def _cover(picture, box, label, style):
    """Replace the pixels. Nothing from the original survives except two colours, so there is nothing to un-blur."""
    x0, y0, x1, y1 = box
    w, h = x1 - x0, y1 - y0
    if style == "blur":
        region = picture[y0:y1, x0:x1].reshape(-1, 3).astype(np.float32)
        back = np.median(region, axis=0)
        ink = region[np.abs(region - back).sum(axis=1).argmax()]
        size = max(2, h // 7), max(2, w // 6), 1
        cells = np.frombuffer(secrets.token_bytes(size[0] * size[1]), np.uint8).reshape(size) / np.float32(255)
        cells = ocr.resize(ocr.resize(np.pad(cells, ((1, 1), (1, 1), (0, 0)), "edge"), max(4, w // 3), max(4, h // 3)), w, h)
        picture[y0:y1, x0:x1] = (back + (ink - back) * cells * 0.55).clip(0, 255)
        return
    dark = np.array([0, 0, 0] if style == "black" else [32, 36, 46], np.float32)
    picture[y0:y1, x0:x1] = dark
    if style == "black":
        return
    text = np.concatenate([_glyphs()[c] for c in label if c in _glyphs()], 1)
    size = min(h * 0.86, 48, (w - 4) * 48 / text.shape[1])
    size = max(size, min(h * 0.86, 11))
    tw, th = min(int(text.shape[1] * size / 48), w - 4), int(size)
    if th >= 6 and tw >= 6:
        ink = ocr.resize(text[:, :, None], tw, th)
        x, y = x0 + (w - tw) // 2, y0 + (h - th) // 2
        picture[y:y + th, x:x + tw] = dark + (255 - dark) * ink


def png(picture):
    """A fresh PNG file: no metadata, no hidden thumbnail."""
    h, w = picture.shape[:2]
    rows = np.zeros((h, 1 + 3 * w), np.uint8)
    flat = picture.reshape(h, -1)
    rows[:, 0] = 2  # each row is stored as the difference to the one above
    rows[:, 1:] = flat
    rows[1:, 1:] -= flat[:-1]
    part = lambda name, data: struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))
    return (b"\x89PNG\r\n\x1a\n" + part(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + part(b"IDAT", zlib.compress(rows.tobytes(), 3)) + part(b"IEND", b""))


def build(session, picture, covers, visible=(), client="", terms=(), before=None, by_hand=False):
    """Steps. Cover the boxes, read the result again and cover anything that still shows. Returns (png, still readable).
    Each cover has a style. by_hand: cover only what was asked and just report the rest, instead of refusing."""
    if any(c.get("style", "label") not in STYLES for c in covers):
        raise ValueError("Unknown style")
    height, width = picture.shape[:2]
    alias_map = aliases(normalize(client), [normalize(t) for t in terms])
    shown = {v.casefold() for v in visible}
    in_a_row = "".join(re.sub(r"\s", "", v) for v in visible).casefold()  # plain words the reader may join this time
    todo, done, leaks = list(covers), [], []
    result = picture.copy()
    for _ in range(1 if by_hand else 3):
        for c in todo:
            x0, y0, x1, y1 = (int(v) for v in c["box"])
            box = max(0, x0), max(0, y0), min(width, x1), min(height, y1)
            if box[2] - box[0] < 1 or box[3] - box[1] < 1:
                continue
            label = f"[{session.token_for(c['value'], c.get('type') or 'CUSTOM')}]" if c.get("value") else f"[{c.get('text') or 'HIDDEN'}]"
            _cover(result, box, label, c.get("style", "label"))
            done.append(box)
        todo, leaks = [], []
        hidden = {(c["value"], c.get("type") or "CUSTOM") for c in covers if c.get("value") and len(c["value"]) >= 4}
        reading = yield from read(result, before, done)
        tall = 2.2 * statistics.median([b[3] - b[1] for lines in reading["lines"] for _, chars in lines for b in [_bounds(chars)]] or [20])
        marks = [(1.0, [("\u2022", *(float(v) for v in d))]) for d in done if d[3] - d[1] < tall]  # so an emptied "Password:" isn't read as the next line
        reading = {"lines": [list(lines) + marks for lines in reading["lines"]]}
        for text, boxes, joined in texts(reading)[0]:
            # skip characters sitting on a cover: those are our own labels
            text = "".join(ch if not b or not any(_overlap(b, d) > 0.4 for d in done) else "\u2022" for ch, b in zip(text, boxes))
            low = text.casefold()
            hits = [(i, i + len(v), t) for v, t in hidden for i in [low.find(v.casefold())] if i >= 0]
            hits += [(s, e, t) for s, e, t, _, reason in regex_spans(text) if reason != NAME_GUESS
                     and not (reason in SOFT and (joined or text[s:e].casefold() in in_a_row))]
            hits += [(s, e, t) for s, e, t, _, _ in term_spans(text, alias_map)]
            for s, e, type_ in hits:
                value = text[s:e]
                if "\u2022" in value or not re.search(r"\w{2}", value) or value.casefold() in shown or any(value.casefold() in v for v in shown):
                    continue
                leaks.append(value)
                style = statistics.mode([c.get("style", "label") for c in covers] or ["label"])
                todo += [{"box": b, "value": value, "type": type_, "style": style} for b in _pieces(text, boxes, s, e)]
        if not leaks:
            break
    leaks = sorted(set(leaks))
    return (None, leaks) if leaks and not by_hand else (png(result), leaks)
