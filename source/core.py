"""Everything the window can ask for. Shared by the desktop app (app.py) and the website (web/worker.js).

handle() is a generator (see ocr.py). It yields requests to the computer ("run", "decode") and progress for the window
("at", share done, details), and returns the answer."""
import base64
import hashlib
import json
import re
import secrets
import statistics
import zlib
from pathlib import Path

import numpy as np

import engine
import files
import screens

MAX_FILE = 100_000_000
COLORS = ("bg", "card", "ink", "mute", "line", "accent", "on", "hide", "guess", "keep", "look", "bad", "badbg", "good", "cover")


def _is_theme(theme):
    """A theme is fifteen colours and nothing else, so it can't carry anything into the page."""
    colors = theme.get("colors") if isinstance(theme, dict) else None
    return isinstance(colors, dict) and set(colors) == set(COLORS) and isinstance(theme.get("dark"), bool) and set(theme) == {"dark", "colors"} \
        and all(isinstance(c, str) and re.fullmatch("#[0-9a-fA-F]{6}", c) for c in colors.values())


class App:
    def __init__(self, vault=None, host=None):
        self.vault = vault  # saved clients; the website has none
        self.home = vault and vault.path.parent  # settings stay here, wherever the saved clients are moved
        self.picked = None  # a folder chosen in the dialog, waiting for a yes
        if vault:
            folder = self._settings().get("folder")
            if isinstance(folder, str) and folder:
                vault.path = Path(folder) / vault.path.name
        self.host = host    # for the limits; the website runs under the browser's own
        self.forget()

    def forget(self):
        self.session = engine.Session()
        self.files = {}  # id -> {"name", "data"}: what was dropped in, kept so nothing has to be added twice
        self.parts = {}  # id -> {"name", "file", "text" or "packed" pixels, results of the check}
        engine.model_spans.cache_clear()
        engine.phones.cache_clear()
        engine._lower.cache_clear()
        engine._joined.cache_clear()

    # ---------- files ----------
    def add(self, name, data):
        """Just keeps the file, so adding a folder is quick. Reading it comes later."""
        if len(data) > MAX_FILE:
            raise ValueError("That file is too large (100 MB at most).")
        self._make_room(len(data))
        digest = hashlib.sha256(name.encode() + b"\0")
        digest.update(data)
        digest = digest.hexdigest()[:24]
        again = digest in self.files
        self.files.setdefault(digest, {"name": name, "data": data})
        return {"id": digest, "again": again}

    def _make_room(self, size):
        held = sum(len(f["data"]) for f in self.files.values()) + sum(len(p["packed"]) for p in self.parts.values() if "packed" in p)
        if held + size > (self.host.room() if self.host else 600_000_000):
            raise ValueError("Memory limit reached. Remove some files" + (", or raise it under Limits." if self.host else "."))

    def _part(self, file, name, text=None, pixels=None):
        id_ = secrets.token_hex(8)
        if text is not None:
            self.parts[id_] = {"name": name, "file": file, "text": text}
            return {"id": id_, "name": name, "kind": "text", "text": text, "size": len(text)}
        packed = zlib.compress(pixels.tobytes(), 1)  # waiting pictures would fill the memory otherwise
        self._make_room(len(packed))
        self.parts[id_] = {"name": name, "file": file, "packed": packed, "shape": pixels.shape}
        h, w = pixels.shape[:2]
        return {"id": id_, "name": name, "kind": "picture", "width": w, "height": h, "size": w * h}

    def open(self, id, pages=False):
        """Splits a file into the parts to check: its text and each of its pictures."""
        file = self.files[id]
        name = file["name"].rsplit("/", 1)[-1]
        if pages:
            pictures = yield from files.pdf_pages(file["data"])
            return {"parts": [self._part(id, f"{name}, page {i}", pixels=p) for i, p in enumerate(pictures, 1)], "notes": []}
        text, pictures, notes = yield from files.read(file["name"], file["data"])
        if text and pictures:
            text += f"\n\n(Not in this text: {len(pictures)} picture{'s' * (len(pictures) > 1)} from this document.)"
        parts = [self._part(id, name, text=engine.normalize(text))] if text else []
        for i, p in enumerate(pictures, 1):
            parts.append(self._part(id, name if len(pictures) == 1 and not text else f"{name}, picture {i}", pixels=p))
        return {"parts": parts, "notes": notes}

    def _pixels(self, part):
        return np.frombuffer(zlib.decompress(part["packed"]), np.uint8).reshape(part["shape"])

    # ---------- checking ----------
    def scan(self, id, client="", terms=(), added=()):
        part = self.parts[id]
        who = client, terms, added
        if "text" in part:
            for done, found in (steps := _Steps(self.session.check_steps(part["text"], *who))):
                yield "at", done, found
            part["doc"] = steps.value
            return self.session.view(part["doc"])
        pixels = self._pixels(part)
        if "reading" not in part:  # reading a picture is slow, so it happens once, whatever changes later, and once for a logo in ten files
            twin = next((p for p in list(self.parts.values()) if "reading" in p and p["shape"] == part["shape"] and p["packed"] == part["packed"]), None)
            part["reading"] = twin["reading"] if twin else (yield from _with_progress(screens.read(pixels), 0.95))
        with self.session.lock:
            part["age"] = self.session.age
            boxes = screens.find(self.session, pixels, part["reading"], *who)
        part["covered"] = [(b["value"] or "").casefold() for b in boxes if b["hide"]]
        return {"boxes": boxes}

    def build(self, id, client="", terms=(), added=(), visible=(), extra=(), covers=(), by_hand=False):
        """visible: values the user wants to keep. extra: second-look values to hide. covers: boxes for a picture."""
        part, who = self.parts[id], (client, terms, added)
        if "text" in part:
            doc = part.get("doc")
            if doc is None or doc.age != self.session.age and not by_hand:  # another file taught us new things to hide
                for done, _ in (steps := _Steps(self.session.check_steps(part["text"], *who))):
                    yield "at", done, []
                doc = part["doc"] = steps.value
            visible, extra = set(visible), set(extra)
            keep = {k for k, item in doc.items.items() if item["value"] in visible}
            hide = {k for k, item in doc.items.items() if item["look"] and item["value"] in extra}
            safe, leaks = self.session.build_doc(doc, keep, hide, by_hand)
            part["safe"] = safe
            return {"safe": safe, "leaks": leaks}
        covers, pixels = list(covers), self._pixels(part)
        if not by_hand and "reading" in part and part.get("age") != self.session.age:
            seen = {v.casefold() for v in visible}
            for box in screens.find(self.session, pixels, part["reading"], *who):
                if box["hide"] and (box["value"] or "").casefold() not in seen and not any(screens._overlap(box["box"], c["box"]) > 0.8 for c in covers):
                    if box["reason"] in ("you marked this", "hidden before", "found in another file"):  # hidden in another file since
                        covers.append(dict(box, style=statistics.mode([c.get("style", "label") for c in covers] or ["label"])))
        data, leaks = yield from _with_progress(screens.build(
            self.session, pixels, covers, visible, client, terms, part.get("reading"), by_hand), 1)
        part["safe"] = data
        return {"png": data and base64.b64encode(data).decode(), "leaks": leaks}

    def copy(self, text):
        return {"done": self.host.copy_private(text)}

    def stale(self):
        """Parts that show something a later file gave away, so the window checks them again."""
        out = []
        with self.session.lock:
            for id_, part in self.parts.items():
                if part.get("told") == len(self.session.seen):
                    continue  # asked already, and nothing has been learned since
                part["told"] = len(self.session.seen)
                if "doc" in part:
                    if self.session.missing(part["doc"].text, part["doc"].spans):
                        out.append(id_)
                elif "covered" in part:
                    shown = " ".join(text for text, _, _ in screens.texts(part["reading"])[0]).casefold()
                    if any(v.casefold() in shown and not any(v.casefold() in c for c in part["covered"])
                           for v, _ in self.session.seen.values()):
                        out.append(id_)
        return {"ids": out}

    def image(self, id):
        return {"png": base64.b64encode(screens.png(self._pixels(self.parts[id]))).decode()}

    def pdf(self, ids):
        """The finished pictures as one PDF."""
        pages = []
        for id_ in ids:
            pages.append((yield "decode", self.parts[id_]["safe"]))
        return {"pdf": base64.b64encode(files.write_pdf(pages)).decode()}

    def remove(self, ids):
        for id_ in ids:
            part = self.parts.pop(id_, None)
            if part and not any(p["file"] == part["file"] for p in self.parts.values()):
                self.files.pop(part["file"], None)
        return {}

    def drop(self, id):
        """Forget a file that could not be opened, or all parts of one."""
        self.files.pop(id, None)
        self.parts = {k: p for k, p in self.parts.items() if p["file"] != id}
        return {}

    def restore(self, text):
        text, unknown = self.session.restore(text)
        return {"text": text, "unknown": unknown, "loose": self.session.loose, "other": self.session.other}

    # ---------- keeping work ----------
    def _settings(self, **new):
        """Holds no client data."""
        path = self.home / "settings.json"
        try:
            settings = json.loads(path.read_text())
        except (OSError, ValueError):
            settings = {}
        if new:
            settings.update(new)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(settings))
        return settings

    def prefs(self, save=None):
        """How the user likes the window set up."""
        if self.vault is None:
            return {}
        new = {k: save[k] for k in ("mode", "style", "lock", "theme") if save and isinstance(save.get(k), str) and len(save[k]) < 20}
        if save and _is_theme(save.get("custom")):
            new["custom"] = save["custom"]
        return {k: v for k, v in self._settings(**new).items() if k != "folder"}

    def limits(self, save=None):
        """How much of the computer to use, and what is used right now. None on the website."""
        if self.host is None:
            return None
        note = ""
        if save:
            note = self.host.set_limits(**{k: save[k] for k in ("cpu", "ram", "gpu") if k in save})
            self._settings(**self.host.limits)
        return {**self.host.status(), "note": note}

    def export(self, passphrase):
        return {"file": self.session.export(passphrase)}

    def load(self, file, passphrase):
        fresh = engine.Session()
        fresh.load(file, passphrase)
        self.session = fresh
        return {}

    def wipe(self, lock=False):
        """lock: saved clients need their passphrase again too."""
        self.forget()
        if lock and self.vault:
            self.vault.clients = self.vault.lock = None
        return {}

    def clients(self):
        v = self.vault
        where = v and v.path.parent
        return {"available": v is not None, "exists": v is not None and v.path.exists(), "unlocked": v is not None and v.clients is not None,
                "folder": str(where) if v else "", "standard": where == self.home, "missing": v is not None and self._missing(),
                "names": sorted(v.clients or {}, key=str.casefold) if v else []}

    def clients_folder(self, standard=False, yes=False):
        """Moves saved clients. The folder comes from a dialog on this computer, never from the page."""
        v = self.vault
        if v.path.exists() and v.clients is None:
            raise ValueError("Unlock your saved clients first.")
        if standard:
            self.home.mkdir(parents=True, exist_ok=True)
            folder = str(self.home)
        else:
            folder = self.picked if yes else self.host.pick_folder("Where should Redactor keep your saved clients?")
        self.picked = None
        if not folder:
            return self.clients()
        if self.host.on_network(folder):
            raise ValueError("That is a network drive. Pick a folder on this computer.")
        if self.host.cloud_synced(folder) and not (yes or standard):
            self.picked = folder
            return {**self.clients(), "ask": folder}
        moved = v.move(folder)
        self._settings(folder="" if Path(folder) == self.home else folder)
        return {**self.clients(), "moved": moved}

    def clients_show(self):
        self.host.show_folder(str(self.vault.path.parent))
        return {}

    def _missing(self):
        return self.vault.path.parent != self.home and not self.vault.path.parent.is_dir()

    def clients_unlock(self, passphrase):
        if self._missing():
            raise ValueError(f"Your saved clients are in {self.vault.path.parent}, which isn't there right now. "
                             "Plug in that drive, or choose another folder.")
        self.vault.unlock(passphrase)
        return self.clients()

    def clients_open(self, name, clear=False):
        """Returns the client's list and any files kept with it. They still have to be opened. clear: forget the files of the client before."""
        self.vault._need()
        saved = self.vault.clients[name]
        session = engine.Session()
        session.set_state(json.loads(json.dumps(saved["state"])))  # a copy, so unsaved work can't change the vault
        kept = self.vault.load_files(name) if saved.get("files") else []
        self.session = session
        if clear:
            self.files, self.parts = {}, {}
        return {"terms": saved["terms"], "keep": bool(saved.get("files")),
                "files": [dict(self.add(n, data), name=n, size=len(data)) for n, data in kept]}

    def clients_save(self, name, terms=(), keep=False):
        with self.session.lock:
            state = json.loads(json.dumps(self.session.state()))
        self.vault.save(name, list(terms), state, [(f["name"], f["data"]) for f in self.files.values()] if keep else None)
        return self.clients()

    def clients_delete(self, name):
        self.vault.delete(name)
        return self.clients()


ACTIONS = {"open", "scan", "build", "image", "pdf", "remove", "drop", "restore", "copy", "export", "load", "wipe", "clients",
           "prefs", "limits", "stale", "clients_folder", "clients_show", "clients_unlock", "clients_open", "clients_save", "clients_delete"}


def handle(app, action, body):
    if action not in ACTIONS:
        raise ValueError("Unknown action")
    answer = getattr(app, action)(**body)
    return (yield from answer) if hasattr(answer, "send") else answer


class _Steps:
    """Loops over a generator and keeps what it returned in .value"""

    def __init__(self, steps):
        self.steps, self.value = steps, None

    def __iter__(self):
        self.value = yield from self.steps


def _with_progress(steps, share):
    """Passes on the reader's requests, and turns its lines into boxes the window can draw."""
    answer = None
    while True:
        try:
            step = steps.send(answer)
        except StopIteration as end:
            return end.value
        if step[0] == "lines":
            step = ("at", step[1] * share, [[int(v) for v in screens._bounds(chars)] for _, chars in step[2]])
        answer = yield step


def drive(steps, host, show=None):
    """Runs a generator to the end with this computer's version of "run" and "decode"."""
    answer = error = None
    while True:
        try:
            step = steps.throw(error) if error else steps.send(answer)
        except StopIteration as end:
            return end.value
        answer = error = None
        if step[0] in ("run", "decode"):
            try:
                answer = getattr(host, step[0])(*step[1:])
            except Exception as e:
                error = e
        elif show:
            show(step[1], step[2] if len(step) > 2 else None)
