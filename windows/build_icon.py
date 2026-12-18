
"""Build the Windows shortcut icon from the original CyberGuard favicon."""
from io import BytesIO
from pathlib import Path
from struct import pack

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
SIZES = (16, 24, 32, 48, 64, 128, 256)


def build():
    icon_dir = ROOT / "windows"
    source = Image.open(ROOT / "frontend" / "public" / "favicon.ico")
    largest = source.ico.getimage(max(source.ico.sizes())).convert("RGBA")
    flat_background = largest.getpixel((0, 0))
    largest.putdata([(0, 0, 0, 0) if pixel == flat_background else pixel for pixel in largest.getdata()])
    entries, payloads = [], []
    offset = 6 + 16 * len(SIZES)
    for size in SIZES:
        shape = (size, size)
        mark = largest.resize(shape, Image.Resampling.LANCZOS)
        buffer = BytesIO()
        mark.save(buffer, format="PNG")
        payload = buffer.getvalue()
        entries.append(pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(payload), offset))
        offset += len(payload)
        payloads.append(payload)
    (icon_dir / "CyberGuard.ico").write_bytes(pack("<HHH", 0, 1, len(SIZES)) + b"".join(entries + payloads))


if __name__ == "__main__":
    build()
