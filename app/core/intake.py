"""What an officer may dispatch: a PDF, or an image sent as a one-page PDF.

Everything downstream (encryption, per-session watermark, reader, tracer)
works on rendered PDF pages, so an image is placed on an A4 page first, the
way "Print to PDF" would, and then travels exactly like any other document.
"""
import io
import os

import fitz
import PIL.Image as PILImage
import PIL.ImageOps as ImageOps

MAX_BYTES = 25 * 1024 * 1024    # per dispatch
MAX_PAGES = 40                  # marking and tracing cost grows with pages
A4 = (595.0, 842.0)             # points
MARGIN = 36.0


class Rejected(ValueError):
    """The file cannot be dispatched; the message is shown to the officer."""


def _is_image(data: bytes) -> bool:
    return (data[:8] == b"\x89PNG\r\n\x1a\n" or data[:3] == b"\xff\xd8\xff" or
            (data[:4] == b"RIFF" and data[8:12] == b"WEBP"))


def image_to_pdf(data: bytes) -> bytes:
    """One A4 page with the image fitted inside the margins, orientation
    taken from the photo's EXIF tag. Landscape images get a landscape page."""
    try:
        img = ImageOps.exif_transpose(PILImage.open(io.BytesIO(data)))
    except Exception:
        raise Rejected("the image could not be read")
    img = img.convert("RGB")
    w, h = A4 if img.height >= img.width else A4[::-1]
    buf = io.BytesIO()
    img.save(buf, "PNG")
    out = fitz.open()
    page = out.new_page(width=w, height=h)
    page.insert_image(fitz.Rect(MARGIN, MARGIN, w - MARGIN, h - MARGIN),
                      stream=buf.getvalue(), keep_proportion=True)
    return out.tobytes()


def prepare(name: str, data: bytes) -> tuple:
    """(document name, PDF bytes) ready to dispatch, or Rejected."""
    if not data:
        raise Rejected("the file is empty")
    if len(data) > MAX_BYTES:
        raise Rejected(f"the file is larger than {MAX_BYTES // (1024 * 1024)} MB")
    if _is_image(data):
        return os.path.splitext(name or "image")[0] + ".pdf", image_to_pdf(data)
    if not data.startswith(b"%PDF-"):
        raise Rejected("only PDF documents or images (PNG, JPEG, WebP) can be sent")
    try:
        with fitz.open(stream=data, filetype="pdf") as d:
            if d.needs_pass:
                raise Rejected("the PDF is password-protected; remove the password and send it again")
            if d.page_count == 0:
                raise Rejected("the PDF has no pages")
            if d.page_count > MAX_PAGES:
                raise Rejected(f"the PDF has {d.page_count} pages; the limit is {MAX_PAGES} per dispatch")
    except Rejected:
        raise
    except Exception:
        raise Rejected("the PDF could not be read")
    return name, data
