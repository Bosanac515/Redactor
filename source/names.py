"""Finds names of people, companies and places with the small neural network from spaCy's en_core_web_md (MIT licence).
Same tokenizer rules and weights, run directly with numpy, so nothing else has to be installed or loaded."""
import json
import re
from functools import lru_cache
from pathlib import Path

import numpy as np

MASK = (1 << 64) - 1


def string_hash(text):
    """MurmurHash64A with seed 1: how the network identifies words."""
    data = text.encode()
    m, size = 0xC6A4A7935BD1E995, len(data)
    h = 1 ^ (size * m & MASK)
    end = size & ~7
    for i in range(0, end, 8):
        k = int.from_bytes(data[i:i + 8], "little") * m & MASK
        h = (h ^ ((k ^ (k >> 47)) * m & MASK)) * m & MASK
    if size & 7:
        h = (h ^ int.from_bytes(data[end:], "little")) * m & MASK
    h = (h ^ (h >> 47)) * m & MASK
    return h ^ (h >> 47)


def table_rows(keys, seed, size):
    """MurmurHash3 (128 bit) of each 64-bit key: four rows in a hash table."""
    u = np.uint64
    h1 = keys * u(0x87C37B91114253D5)
    h1 = ((h1 << u(31)) | (h1 >> u(33))) * u(0x4CF5AD432745937F) ^ u(seed) ^ u(8)
    h2 = np.full(len(keys), seed ^ 8, u)
    h1 = h1 + h2
    h2 = h2 + h1

    def mix(h):
        h = (h ^ (h >> u(33))) * u(0xFF51AFD7ED558CCD)
        h = (h ^ (h >> u(33))) * u(0xC4CEB9FE1A85EC53)
        return h ^ (h >> u(33))

    h1, h2 = mix(h1), mix(h2)
    h1 = h1 + h2
    h2 = h2 + h1
    low = u(0xFFFFFFFF)
    return np.stack([h1 & low, h1 >> u(32), h2 & low, h2 >> u(32)], 1) % u(size)


def shape(text):
    if len(text) >= 100:
        return "LONG"
    out, last, run = [], "", 0
    for c in text:
        s = ("X" if c.isupper() else "x") if c.isalpha() else "d" if c.isdigit() else c
        run = run + 1 if s == last else 0
        last = s
        if run < 4:
            out.append(s)
    return "".join(out)


class Names:
    def __init__(self, path):
        with np.load(path) as data:
            self.p = {k: data[k].astype(np.float32) if data[k].dtype == np.float16 else data[k] for k in data.files}
        text = json.loads(bytes(self.p.pop("text")))
        self.prefix, self.suffix = re.compile(text["prefix"]).search, re.compile(text["suffix"]).search
        self.infix, self.url = re.compile(text["infix"]).finditer, re.compile(text["url"]).match
        self.norms, self.symbols = {int(k): v for k, v in text["norms"].items()}, text["symbols"]
        self.special = {k: [tuple(p) for p in v] for k, v in text["exceptions"].items()}
        self.moves = [m.partition("-")[::2] for m in text["moves"]]
        self.pieces = lru_cache(maxsize=50_000)(self._pieces)
        self.features = lru_cache(maxsize=50_000)(self._features)
        self.phrases = {}  # exceptions that ordinary splitting would cut, looked up again afterwards
        for k in self.special:
            if " " in k or self._affix(self.prefix, k) or self._affix(self.suffix, k) or any(self.infix(k)):
                cut = tuple(w for w, _ in self._tokenize(k, False))
                self.phrases.setdefault(cut[0], []).append((cut, k))
        kind = np.array([m[0] for m in self.moves])
        self.starts = np.isin(kind, ["B", "U", "O"]) & np.array([m != ("U", "") for m in self.moves])
        self.not_last = ~np.isin(kind, ["B", "I"])
        self.follow = {label: np.array([m[0] in "IL" and m[1] == label for m in self.moves]) for label in {m[1] for m in self.moves}}

    @staticmethod
    def _affix(rx, text):
        m = rx(text)
        return m.end() - m.start() if m else 0

    def _pieces(self, span, specials=True):
        """Split one run of characters without spaces into words."""
        if specials and span in self.special:
            return tuple(self.special[span])
        head, tail, size = [], [], -1
        while span and len(span) != size:
            if specials and span in self.special:
                break
            size = len(span)
            pre = self._affix(self.prefix, span)
            if pre and specials and span[pre:] in self.special:
                head.append(span[:pre])
                span = span[pre:]
                break
            suf = self._affix(self.suffix, span[pre:])
            if suf and specials and span[:-suf] in self.special:
                tail.append(span[-suf:])
                span = span[:-suf]
                break
            if pre and suf and pre + suf <= len(span):
                head.append(span[:pre])
                tail.append(span[-suf:])
                span = span[pre:-suf]
            elif pre:
                head.append(span[:pre])
                span = span[pre:]
            elif suf:
                tail.append(span[-suf:])
                span = span[:-suf]
        middle = []
        if span:
            if specials and span in self.special:
                middle = self.special[span]
            elif self.url(span):
                middle = [(span, None)]
            else:
                start = 0
                for m in self.infix(span):
                    if m.start() == 0:
                        continue
                    if m.start() != start:
                        middle.append((span[start:m.start()], None))
                    if m.end() != m.start():
                        middle.append((m.group(), None))
                    start = m.end()
                if span[start:]:
                    middle.append((span[start:], None))
        return (*((w, None) for w in head), *middle, *((w, None) for w in reversed(tail)))

    def _tokenize(self, text, specials=True):
        return [piece for m in self._runs(text) for piece in self.pieces(m[1], specials)]

    @staticmethod
    def _runs(text):
        """Words and runs of white space. A single space after a word belongs to that word."""
        for m in re.finditer(r"\S+|\s+", text):
            run, start = m.group(), m.start()
            if start and run[0] == " ":
                run, start = run[1:], start + 1
            if run:
                yield start, run

    def words(self, text):
        """[(start, word, norm)]"""
        out = []
        for start, run in self._runs(text):
            for word, norm in self.pieces(run, True):
                out.append((start, word, norm))
                start += len(word)
        found = []
        for i, (_, word, _) in enumerate(out):
            for cut, whole in self.phrases.get(word, ()):
                if len(cut) + i <= len(out) and all(out[i + n][1] == w for n, w in enumerate(cut)):
                    found.append((len(cut), -i, whole))
        if found:
            used, swaps = set(), []
            for size, i, whole in sorted(found, reverse=True):
                i = -i
                if i not in used and i + size - 1 not in used:
                    start, last = out[i][0], out[i + size - 1]
                    if text[start:last[0] + len(last[1])] == whole:
                        swaps.append((i, size, whole))
                used.update(range(i, i + size))
            for i, size, whole in sorted(swaps, reverse=True):
                start, new = out[i][0], []
                for word, norm in self.special[whole]:
                    new.append((start, word, norm))
                    start += len(word)
                out[i:i + size] = new
        return out

    def _features(self, word, norm):
        """Word, normal form, first letter, last three letters and shape, as numbers."""
        number = lambda s: self.symbols[s] if s in self.symbols else string_hash(s)
        return (number(word), number(norm or self.norms.get(number(word)) or word.lower()), number(word[0]), number(word[-3:]), number(shape(word)))

    def _block(self, i, x):
        p = self.p
        W, b = p[f"block{i}_W"], p[f"block{i}_b"]
        y = (x @ W.reshape(-1, W.shape[2]).T + b.reshape(-1)).reshape(len(x), *b.shape).max(2)
        y -= y.mean(1, keepdims=True)
        y /= np.sqrt((y * y).mean(1, keepdims=True) + 1e-8)
        return y * p[f"block{i}_G"] + p[f"block{i}_shift"]

    def find(self, text):
        """[(start, end, label)] for each name in the text."""
        words = self.words(text)
        if not words:
            return []
        p, n = self.p, len(words)
        ids = np.array([self.features(word, norm) for _, word, norm in words], dtype=np.uint64)
        parts = [p[f"hash{i}"][table_rows(ids[:, i + 1], 8 + i, len(p[f"hash{i}"]))].sum(1) for i in range(4)]
        at = np.minimum(np.searchsorted(p["vector_keys"], ids[:, 0]), len(p["vector_keys"]) - 1)
        known = p["vector_keys"][at] == ids[:, 0]
        x = self._block(0, np.concatenate([*parts, p["vectors"][p["vector_rows"][at]] * known[:, None]], 1))
        x = np.pad(x, ((4, 4), (0, 0)))  # the network was trained with four blanks on each side
        for i in range(1, 5):  # each round looks one word further in both directions
            around = np.zeros((n + 8, 3, 96), np.float32)
            around[1:, 0], around[:, 1], around[:-1, 2] = x[:-1], x, x[1:]
            x = x + self._block(i, around.reshape(n + 8, -1))
        x = x[4:-4] @ p["down_W"].T + p["down_b"]
        W, bias, pad = p["state_W"], p["state_b"], p["state_pad"][0]
        slots = (x @ W.reshape(-1, W.shape[3]).T).reshape(n, *W.shape[:3])
        score = lambda state: (state + bias).max(-1) @ p["up_W"].T + p["up_b"]
        # Outside a name the choice at each word doesn't depend on earlier choices, so make them all at once.
        outside = score(slots[:, 0] + pad[1] + pad[2])
        spaces = np.array([word.isspace() for _, word, _ in words])
        outside[:, ~self.starts] = -np.inf
        only_o = np.array([m[0] == "O" for m in self.moves])
        outside[np.ix_(spaces, ~only_o)] = -np.inf
        outside[-1, ~self.not_last] = -np.inf
        choice, found, i = outside.argmax(1), [], 0
        for i0 in np.flatnonzero(~only_o[choice]):
            if i0 < i:
                continue
            i, (move, label) = i0, self.moves[choice[i0]]
            while move in "BI":
                i += 1
                s = score(slots[i, 0] + slots[i0, 1] + slots[i - 1, 2])
                allowed = self.follow[label] & self.not_last if i == n - 1 else self.follow[label]
                move = self.moves[np.where(allowed, s, -np.inf).argmax()][0]
            found.append((words[i0][0], words[i][0] + len(words[i][1]), label))
            i += 1
        return found


@lru_cache(maxsize=1)
def finder():
    return Names(Path(__file__).parent / "models" / "names.npz")
