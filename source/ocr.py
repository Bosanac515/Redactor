"""Reads the text in a picture with two small neural networks (PP-OCRv6, Apache 2.0): one finds lines, one reads them.

read() is a generator so that the desktop app and the website can run the networks their own way and show progress:
it yields ("run", network, input) and must be sent the outputs, or ("lines", done, total, new lines) for display."""
import json
from functools import lru_cache
from pathlib import Path

import numpy as np

HEIGHT = 48  # the reading network wants every line at this height
SURE = 0.95
NO_SPACE = 4  # empty columns at the reading height; a real space is wider


@lru_cache(maxsize=1)
def letters():
    return json.loads((Path(__file__).parent / "models" / "letters.json").read_text(encoding="utf-8"))


def _taps(old, new):
    at = np.clip((np.arange(new) + 0.5) * old / new - 0.5, 0, old - 1)
    low = np.floor(at).astype(np.intp)
    return low, np.minimum(low + 1, old - 1), (at - low).astype(np.float32)


def resize(a, width, height):
    """Bilinear, as float32. Averages first when shrinking a lot, so thin strokes don't vanish."""
    while a.shape[0] >= 2 * height and a.shape[1] >= 2 * width:
        h, w = a.shape[0] // 2 * 2, a.shape[1] // 2 * 2
        a = (a[:h:2, :w:2].astype(np.float32) + a[1:h:2, :w:2] + a[:h:2, 1:w:2] + a[1:h:2, 1:w:2]) / 4  # never the full size as floats
    a = a.astype(np.float32)
    if a.shape[1] != width:
        low, high, f = _taps(a.shape[1], width)
        a = a[:, low] * (1 - f)[None, :, None] + a[:, high] * f[None, :, None]
    if a.shape[0] != height:
        low, high, f = _taps(a.shape[0], height)
        a = a[low] * (1 - f)[:, None, None] + a[high] * f[:, None, None]
    return a


def blobs(mask):
    """Connected areas of a mask: (runs, blob of each run) where a run is (row, first column, last column)."""
    edge = np.diff(np.pad(mask, ((0, 0), (1, 1))).astype(np.int8), axis=1)
    rows, first = np.nonzero(edge == 1)
    last = np.nonzero(edge == -1)[1] - 1
    if not len(rows):
        return np.zeros((0, 3), int), np.zeros(0, int)
    wide = mask.shape[1] + 4
    lo = np.searchsorted(rows * wide + last, (rows - 1) * wide + first - 1)  # runs in the row above that touch this one
    hi = np.searchsorted(rows * wide + first, (rows - 1) * wide + last + 1, "right")
    parent = list(range(len(rows)))

    def root(i):
        while parent[i] != i:
            parent[i] = i = parent[parent[i]]
        return i

    for i in np.flatnonzero(hi > lo):
        for j in range(lo[i], hi[i]):
            a, b = root(i), root(j)
            if a != b:
                parent[max(a, b)] = min(a, b)
    label = np.unique([root(i) for i in range(len(rows))], return_inverse=True)[1]
    return np.stack([rows, first, last], 1), label


def find_lines(prob, sx, sy, low=0.2, sure=0.35, grow=1.6):
    """Lines of text in the finder's output, as (corner, along, down): the top left point and two edge vectors."""
    mask = prob > low
    grown = mask.copy()
    grown[1:] |= mask[:-1]
    grown[:, 1:] |= mask[:, :-1]
    grown[1:, 1:] |= mask[:-1, :-1]
    runs, label = blobs(grown)
    if not len(runs):
        return []
    y, a, b = runs.T.astype(np.float64)
    size, n = b - a + 1, label.max() + 1
    total = lambda v: np.bincount(label, v, n)
    count, mid = total(size), (a + b) / 2
    mx, my = total(size * mid) / count, total(size * y) / count
    cov = total(size * mid * y) / count - mx * my
    var = total(size * (mid * mid + (size * size - 1) / 12)) / count - mx * mx
    pick = lambda f, v, start: (lambda out: (f.at(out, label, v), out)[1])(np.full(n, start))
    x0, x1 = pick(np.minimum, a, np.inf), pick(np.maximum, b, -np.inf)
    y0, y1 = pick(np.minimum, y, np.inf), pick(np.maximum, y, -np.inf)
    summed = np.pad(np.cumsum(prob, 1, dtype=np.float64), ((0, 0), (1, 0)))
    inside = total(summed[runs[:, 0], runs[:, 2] + 1] - summed[runs[:, 0], runs[:, 1]]) / count
    out = []
    for i in range(n):
        w, h = x1[i] - x0[i], y1[i] - y0[i]
        slope = cov[i] / max(var[i], 1e-6) if w > 4 * h or w > 60 else 0.0
        if abs(slope) * w < 0.35 * count[i] / max(w, 1) or abs(slope) > 0.6:
            slope = 0.0  # level, as in nearly every screenshot
        else:  # a photo of a screen: follow the tilt
            off = runs[label == i]
            lean = np.concatenate([off[:, 0] - slope * off[:, 1], off[:, 0] - slope * off[:, 2]])
            y0[i], h = lean.min() + slope * x0[i], lean.max() - lean.min()
        if min(w, h) < 2 or inside[i] < sure:
            continue
        d = w * h * grow / (2 * (w + h))
        out.append((((x0[i] - d) * sx, (y0[i] - d - slope * d) * sy), ((w + 2 * d) * sx, (w + 2 * d) * slope * sy), (h + 2 * d) * sy))
    return out


def cut(picture, line):
    """The pixels of one line, scaled to the reading height, and its place in the picture."""
    H, W = picture.shape[:2]
    (x, y), (ax, ay), h = line
    if not ay:
        x0, y0 = max(int(round(x)), 0), max(int(round(y)), 0)
        x1, y1 = min(int(round(x + ax)), W), min(int(round(y + h)), H)
        if x1 - x0 < 2 or y1 - y0 < 2:
            return None
        width = max(int(np.ceil(HEIGHT * (x1 - x0) / (y1 - y0))), 8)
        return resize(picture[y0:y1, x0:x1], width, HEIGHT), ((x0, y0), (x1 - x0, 0.0), y1 - y0)
    width = max(int(np.ceil(HEIGHT * ax / h)), 8)
    u, v = (np.arange(width) + 0.5) / width, (np.arange(HEIGHT) + 0.5) / HEIGHT
    px = np.clip(np.broadcast_to(x + ax * u, (HEIGHT, width)) - 0.5, 0, W - 1)
    py = np.clip(y + ay * u + h * v[:, None] - 0.5, 0, H - 1)
    ix, iy = px.astype(np.intp), py.astype(np.intp)
    fx, fy = (px - ix)[..., None], (py - iy)[..., None]
    jx, jy = np.minimum(ix + 1, W - 1), np.minimum(iy + 1, H - 1)
    top = picture[iy, ix] * (1 - fx) + picture[iy, jx] * fx
    return (top * (1 - fy) + (picture[jy, ix] * (1 - fx) + picture[jy, jx] * fx) * fy).astype(np.float32), line


def _gaps(image):
    """How many empty columns end at each column of a line. The bottom is ignored, so underlines don't fill the gaps."""
    grey = image[int(0.12 * HEIGHT):int(0.72 * HEIGHT)].mean(2)
    ink = np.abs(grey - np.median(grey)).max(0)
    empty = ink < 0.22 * ink.max()
    count = np.arange(1, len(empty) + 1)
    return count - np.maximum.accumulate(np.where(empty, 0, count))


def _decode(ids, scores, used, place, image):
    """One line: (confidence, [(letter, x0, y0, x1, y1)])."""
    keep = ids != 0
    keep[1:] &= ids[1:] != ids[:-1]
    at = np.flatnonzero(keep)
    if not len(at):
        return None
    (x, y), (ax, ay), h = place
    words, last = [[]], None
    for col in at:  # words: runs of letters without a space or a wide gap
        letter = letters()[ids[col]]
        if letter.isspace() or last is not None and col - last > 5:
            words.append([])
        if not letter.isspace():
            words[-1].append((letter, col))
        last = col
    steps = [(w[-1][1] - w[0][1]) / (len(w) - 1) for w in words if len(w) > 1]
    half = (float(np.mean(steps)) if steps else used / len(at)) / 2 / used
    chars = []
    for letter, col in (c for w in words for c in w):
        middle = (col + 0.5) / used
        a, b = max(middle - half, 0.0), min(middle + half, 1.0)
        rise = sorted((y + ay * a, y + ay * b))
        chars.append((letter, x + ax * a, rise[0], x + ax * b, rise[1] + h))
    gaps, wide = _gaps(image), image.shape[1]  # letters that nearly touch have no space between them, whatever the network says
    middles = [(col + 0.5) / used * wide for w in words for _, col in w]
    for i in range(1, len(chars)):
        left, right = chars[i - 1], chars[i]
        between = gaps[max(int(middles[i - 1]), 0):int(np.ceil(middles[i])) + 1]
        if right[1] > left[3] and len(between) and between.max() < NO_SPACE:
            seam = (left[3] + right[1]) / 2
            chars[i - 1], chars[i] = (*left[:3], seam, left[4]), (right[0], seam, *right[2:])
    return (float(scores[at].mean()), chars) if chars else None


def _same(a, b):
    """Is it the same line with the same ends? Both level."""
    (ax, ay), (aw, _), ah = a
    (bx, by), (bw, _), bh = b
    return (abs(ax - bx) < 0.4 * ah and abs(ax + aw - bx - bw) < 0.4 * ah
            and min(ay + ah, by + bh) - max(ay, by) > 0.75 * max(ah, bh))


def _touched(place, boxes, share):
    """Does one of the boxes cover more than this share of the line?"""
    (x, y), (w, rise), h = place
    y, h = min(y, y + rise), h + abs(rise)
    return any((min(x + w, b[2]) - max(x, b[0])) * (min(y + h, b[3]) - max(y, b[1])) > share * w * h
               for b in boxes if min(x + w, b[2]) > max(x, b[0]) and min(y + h, b[3]) > max(y, b[1]))


def _left_over(place, boxes):
    """The parts of a line that the boxes don't fully cover."""
    (x, y), (w, rise), h = place
    if rise:
        return [place]
    parts = [(x, x + w)]
    for b in boxes:
        if min(y + h, b[3]) - max(y, b[1]) > 0.85 * h:
            parts = [p for s, e in parts for p in ((s, min(e, b[0])), (max(s, b[2]), e)) if p[1] > p[0]]
    return [((s, y), (e - s, 0.0), h) for s, e in parts if e - s > 0.3 * h]


def read(picture, scale=1.0, before=None, covered=(), first=None, limit=2000):
    """Lines as (confidence, [(letter, x0, y0, x1, y1)]) in picture coordinates.
    before: the lines read from an earlier version of this picture. covered: the boxes painted over since then.
    Then only what is left of the lines under those boxes is read; the pixels of all others are the same as before.
    first: the lines of an earlier reading of this picture. Lines it read with confidence are not read twice."""
    H, W = picture.shape[:2]
    lines, found = Lines(), []
    if before is None:
        scale = min(scale, limit / max(H, W))
        h, w = (max(int(round(v * scale / 32)) * 32, 32) for v in (H, W))
        small = resize(picture[:, :, ::-1], w, h) / 127.5 - 1
        prob = (yield "run", "find", small.transpose(2, 0, 1)[None])[0][0, 0]
        for line in find_lines(prob, W / w, H / h):
            old = next((l for l, place in zip(first, first.places) if l[0] > SURE and not line[1][1] and not place[1][1] and _same(line, place)),
                       None) if first else None
            if old:
                lines.add(old, line)
            else:
                found.append(line)
    else:
        for line, place in zip(before, before.places):
            if _touched(place, covered, 0):
                found += _left_over(place, covered)
            else:
                lines.add(line, place)
    cuts = [c for c in (cut(picture, line) for line in found) if c]
    cuts.sort(key=lambda c: c[0].shape[1])
    total, done = sum(c[0].shape[1] for c in cuts), 0
    yield "lines", 0.0, list(lines)
    while cuts:
        n = 1
        while n < min(8, len(cuts)) and cuts[n][0].shape[1] <= max(1.35 * cuts[0][0].shape[1], 320) and cuts[n][0].shape[1] * (n + 1) <= 2400:
            n += 1
        batch, cuts = cuts[:n], cuts[n:]
        wide = max(max(c[0].shape[1] for c in batch), 320)
        pixels = np.zeros((n, 3, HEIGHT, wide), np.float32)
        for i, (image, _) in enumerate(batch):
            pixels[i, :, :, :image.shape[1]] = image[:, :, ::-1].transpose(2, 0, 1) / 127.5 - 1
        ids, scores = yield "run", "read", pixels
        new = []
        for i, (image, place) in enumerate(batch):
            got = _decode(np.asarray(ids[i]), np.asarray(scores[i]), ids.shape[1] * image.shape[1] / wide, place, image)
            if got:
                lines.add(got, place)
                new.append(got)
            done += image.shape[1]
        yield "lines", done / total, new
    return lines


class Lines(list):
    """The lines read from a picture, and where each was cut out."""

    def __init__(self):
        self.places = []

    def add(self, line, place):
        self.append(line)
        self.places.append(place)


def drive(steps, run, show=None):
    """Runs a generator such as read() to the end. run(network, input) returns the outputs."""
    answer = None
    while True:
        try:
            step = steps.send(answer)
        except StopIteration as end:
            return end.value
        answer = run(*step[1:]) if step[0] == "run" else show(*step) if show else None
