"""Rebuild an untrusted attachment from its visible pixels."""

from pathlib import Path
from tempfile import NamedTemporaryFile

import cv2
import numpy as np
from PIL import Image, ImageFilter, ImageOps


RGB_LEVELS = [value & 0xFC for value in range(256)] * 3


def read_attachment(path, steganalysis=None):
    if not path.is_file() or path.stat().st_size > 25 * 1024 * 1024:
        raise ValueError("Provide a local image file no larger than 25 MiB")
    return decode_attachment(path, steganalysis)


def decode_attachment(source, steganalysis=None):
    with Image.open(source, formats=("PNG", "JPEG", "WEBP")) as image:
        if max(image.size) > 4096 or image.width * image.height > 16_000_000:
            raise ValueError("Image exceeds the scan limit of 4096 px per side or 16 MP")
        if min(image.size) < 16:
            raise ValueError("Both image dimensions must be at least 16 px")
        if getattr(image, "is_animated", False) or getattr(image, "n_frames", 1) > 1:
            raise ValueError("Multi-frame images require review")
        signal = steganalysis.inspect(image) if steganalysis else None
        pixels = ImageOps.exif_transpose(image).convert("RGBA")
        background = Image.new("RGBA", pixels.size, "white")
        return Image.alpha_composite(background, pixels).convert("RGB"), signal


def open_image(path):
    return read_attachment(path)[0]


def contains_qr(views):
    detector = cv2.QRCodeDetector()
    try:
        for view in views:
            gray = view.convert("L")
            gray.thumbnail((1500, 1500))
            found, _ = detector.detectMulti(np.asarray(gray))
            if found:
                return True
    except cv2.error as error:
        raise ValueError("QR inspection failed") from error
    return False


def rebuild_pixels(image):
    # Quantize before filtering so the discarded RGB bits cannot affect adjacent pixels.
    quantized = image.point(RGB_LEVELS)
    filtered = quantized.filter(ImageFilter.GaussianBlur(0.5)).point(RGB_LEVELS)
    clean = Image.new("RGB", filtered.size)
    clean.paste(filtered)
    return clean


def save_prepared_image(image, directory):
    directory.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(suffix=".png", prefix="ethos-", dir=directory, delete=False) as handle:
        path = Path(handle.name)
        try:
            image.save(handle, format="PNG")
            handle.flush()
        except (OSError, ValueError):
            handle.close()
            path.unlink(missing_ok=True)
            raise
    return path
