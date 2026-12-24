"""Read text and pictures out of documents, on this machine. Only visible content is used, never metadata.
The functions are generators (see ocr.py): they yield ("decode", picture file) and ("at", share done)."""
import io
import re
import zipfile
import zlib
from xml.etree import ElementTree

import numpy as np

MAX_UNZIPPED = 300_000_000
MAX_PICTURES = 200
PICTURES = ("png", "jpg", "jpeg", "bmp", "webp", "gif", "tif", "tiff")
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
FALLBACK = "{http://schemas.openxmlformats.org/markup-compatibility/2006}Fallback"
TEXT_FILES = ("txt", "md", "log", "csv", "json", "xml", "html", "htm", "nmap", "gnmap", "yml", "yaml", "ini", "conf", "nessus")


def open_picture(data):
    try:
        return (yield "decode", data)
    except Exception:
        raise ValueError("That picture can't be read (unsupported, damaged or too large).") from None


def _walk(node, out):
    if node.tag == FALLBACK:  # a second copy of text boxes for old Word versions
        return
    if node.tag in (W + "t", W + "delText"):
        out.append(node.text or "")
    elif node.tag == W + "tab":
        out.append("\t")
    elif node.tag in (W + "br", W + "cr"):
        out.append("\n")
    elif node.tag == W + "noBreakHyphen":
        out.append("-")
    for child in node:
        _walk(child, out)
    if node.tag == W + "p":
        out.append("\n")
    elif node.tag == W + "tc" and out and out[-1] == "\n":
        out[-1] = "\t"  # table cells side by side
    elif node.tag == W + "tr":
        out.append("\n")


def read_docx(data):
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        names = z.namelist()
        if "word/document.xml" not in names:
            raise ValueError
    except (zipfile.BadZipFile, ValueError):
        raise ValueError("That is not a Word .docx file. Older .doc files need to be saved as .docx first.") from None
    if sum(i.file_size for i in z.infolist()) > MAX_UNZIPPED:
        raise ValueError("That document is too large.")
    out, pictures, notes = [], [], []
    parts = ["word/document.xml"] + sorted(
        n for n in names if re.fullmatch(r"word/(?:header|footer|footnotes|endnotes|comments)\d*\.xml", n))
    for name in parts:
        xml = z.read(name)
        if b"<!DOCTYPE" in xml or b"<!ENTITY" in xml:
            raise ValueError("That document contains unsafe XML.")
        _walk(ElementTree.fromstring(xml), out)
        out.append("\n")
    media = [n for n in names if n.startswith("word/media/")]
    for i, name in enumerate(media):
        yield "at", i / len(media)
        if name.lower().endswith((".emf", ".wmf", ".svg")):
            notes.append(f"{name.rsplit('/', 1)[1]} is a drawing, which can't be checked. Look at it by hand.")
        else:
            try:
                pictures.append((yield from open_picture(z.read(name))))
            except ValueError:
                notes.append(f"{name.rsplit('/', 1)[1]} can't be read. Check it by hand.")
    return re.sub(r"\n{3,}", "\n\n", "".join(out)).strip(), pictures, notes


def _open_pdf(data):
    import pypdfium2 as pdfium
    try:
        return pdfium.PdfDocument(data)
    except pdfium.PdfiumError:
        raise ValueError("That PDF can't be opened. If it has a password, remove it first.") from None


def _pixels(bitmap):
    """A PDF bitmap as rows, columns and red-green-blue."""
    a = np.array(bitmap.to_numpy())
    if a.ndim == 2 or a.shape[2] == 1:
        return np.repeat(a.reshape(*a.shape[:2], 1), 3, 2)
    return a[:, :, :3] if bitmap.rev_byteorder else a[:, :, 2::-1]


def read_pdf(data):
    import pypdfium2 as pdfium
    pdf = _open_pdf(data)
    pages, pictures, notes = [], [], []
    try:
        for number, page in enumerate(pdf, 1):
            yield "at", (number - 1) / len(pdf)
            text = page.get_textpage().get_text_range().replace("\r\n", "\n")
            pages.append(re.sub("[\ufffe\ufffb]", "-", text))  # pdfium's marker for a hyphen at a line end
            big = [o for o in page.get_objects([pdfium.raw.FPDF_PAGEOBJ_IMAGE]) if min(o.get_px_size()) >= 40]
            if not text.strip():
                notes.append(f"Page {number} is only a picture, so it was added as one.")
                pictures.append(_pixels(page.render(scale=2.5)))
                continue
            for image in big:
                try:
                    pictures.append(_pixels(image.get_bitmap(render=True)))
                except pdfium.PdfiumError:
                    notes.append(f"A picture on page {number} can't be read. Check it by hand.")
    finally:
        pdf.close()
    return "\n\n".join(pages).strip(), pictures, notes


def pdf_pages(data):
    """Every page as a picture, for redacting a PDF by hand."""
    pdf, out = _open_pdf(data), []
    try:
        if len(pdf) > MAX_PICTURES:
            raise ValueError(f"That PDF has more than {MAX_PICTURES} pages.")
        for number, page in enumerate(pdf):
            yield "at", number / len(pdf)
            out.append(_pixels(page.render(scale=2)))
    finally:
        pdf.close()
    return out


def write_pdf(pictures):
    """A new PDF with one picture per page and nothing else in it: no text layer, no metadata."""
    out, places = bytearray(b"%PDF-1.4\n"), []

    def add(body, stream=None):
        places.append(len(out))
        out.extend(b"%d 0 obj\n" % len(places) + body + (b"\nstream\n" + stream + b"\nendstream" if stream is not None else b"") + b"\nendobj\n")

    kids = b" ".join(b"%d 0 R" % (3 + 3 * i) for i in range(len(pictures)))
    add(b"<</Type/Catalog/Pages 2 0 R>>")
    add(b"<</Type/Pages/Kids[" + kids + b"]/Count %d>>" % len(pictures))
    for i, a in enumerate(pictures):
        h, w = a.shape[:2]
        pw, ph = w / 2, h / 2  # points; pages were drawn at two pixels per point
        n = 3 + 3 * i
        add(b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 %.2f %.2f]/Resources<</XObject<</P %d 0 R>>>>/Contents %d 0 R>>" % (pw, ph, n + 1, n + 2))
        data = zlib.compress(a.tobytes(), 6)
        add(b"<</Type/XObject/Subtype/Image/Width %d/Height %d/ColorSpace/DeviceRGB/BitsPerComponent 8/Filter/FlateDecode/Length %d>>" % (w, h, len(data)), data)
        draw = b"q %.2f 0 0 %.2f 0 0 cm /P Do Q" % (pw, ph)
        add(b"<</Length %d>>" % len(draw), draw)
    start = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(places) + 1) + b"".join(b"%010d 00000 n \n" % p for p in places)
    out += b"trailer\n<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % (len(places) + 1, start)
    return bytes(out)


def read(name, data):
    """Steps. Returns (text, pictures, notes)."""
    ext = name.rsplit(".", 1)[-1].lower()
    if ext == "docx":
        text, pictures, notes = yield from read_docx(data)
    elif ext == "pdf":
        text, pictures, notes = yield from read_pdf(data)
    elif ext in PICTURES:
        text, pictures, notes = "", [(yield from open_picture(data))], []
    elif ext in TEXT_FILES:
        encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
        text, pictures, notes = data.decode(encoding, "replace"), [], []
    else:
        raise ValueError(f"Can't open .{ext} files. Use .docx, .pdf, a picture or a text file, or paste the text.")
    if text:
        pictures = [p for p in pictures if min(p.shape[:2]) >= 24]  # skip bullets and spacer pixels
    if len(pictures) > MAX_PICTURES:
        notes.append(f"Only the first {MAX_PICTURES} pictures were added.")
        pictures = pictures[:MAX_PICTURES]
    if not text and not pictures:
        raise ValueError("Nothing readable in that file.")
    return text, pictures, notes
