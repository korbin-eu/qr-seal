"""Render a sealed URL as a QR PNG with a small human-readable caption."""
from __future__ import annotations
import io
import qrcode
from qrcode.constants import ERROR_CORRECT_M
from PIL import Image, ImageDraw, ImageFont


def _font(size):
    for f in ("/System/Library/Fonts/Supplemental/Arial.ttf",
              "/System/Library/Fonts/Helvetica.ttc",
              "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"):
        try:
            return ImageFont.truetype(f, size)
        except OSError:
            continue
    return ImageFont.load_default()


def qr_png(text: str, caption: str = "", box: int = 8) -> bytes:
    q = qrcode.QRCode(error_correction=ERROR_CORRECT_M, box_size=box, border=4)
    q.add_data(text)
    q.make(fit=True)
    img = q.make_image(fill_color="black", back_color="white").convert("RGB")
    if caption:
        f = _font(max(14, img.width // 22))
        h = int(f.size * 2.2)
        out = Image.new("RGB", (img.width, img.height + h), "white")
        out.paste(img, (0, 0))
        d = ImageDraw.Draw(out)
        w = d.textlength(caption, font=f)
        d.text(((img.width - w) / 2, img.height - box * 2), caption, fill="black", font=f)
        img = out
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def qr_version(text: str) -> int:
    q = qrcode.QRCode(error_correction=ERROR_CORRECT_M)
    q.add_data(text)
    q.make(fit=True)
    return q.version


def decode_image(data: bytes) -> list[str]:
    import zxingcpp
    img = Image.open(io.BytesIO(data)).convert("RGB")
    return [r.text for r in zxingcpp.read_barcodes(img)]
