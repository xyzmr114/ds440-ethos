"""Regression tests for the attachment image boundary."""

import struct
import unittest
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory

import cv2
import numpy as np
from PIL import Image, PngImagePlugin

from scripts.image_preparation import contains_qr, open_image, rebuild_pixels, save_prepared_image
from scripts.steganalysis import DEFAULT_MODEL, FEATURE_COUNTS, SteganalysisModel, image_features


class ImagePreparationTest(unittest.TestCase):
    def test_rebuild_discards_container_metadata_and_trailing_data(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            original_pixels = Image.new("RGB", (48, 48), (141, 155, 167))
            png_info = PngImagePlugin.PngInfo()
            png_info.add_text("Note", "fixture-metadata")
            exif = Image.Exif()
            exif[270] = "fixture-metadata"

            for image_format, options in (("PNG", {"pnginfo": png_info}),
                                          ("JPEG", {"exif": exif}),
                                          ("WEBP", {"exif": exif})):
                with self.subTest(image_format=image_format):
                    original = root / image_format.lower()
                    original_pixels.save(original, format=image_format, **options)
                    source = original.read_bytes() + b"fixture-container-tail"
                    original.write_bytes(source)
                    self.assertIn(b"fixture-metadata", source)
                    prepared = save_prepared_image(rebuild_pixels(open_image(original)), root / "prepared")

                    data = prepared.read_bytes()
                    self.assertNotIn(b"fixture-metadata", data)
                    self.assertNotIn(b"fixture-container-tail", data)
                    offset = 8
                    chunk = b""
                    while chunk != b"IEND":
                        length, chunk = struct.unpack_from(">I4s", data, offset)
                        self.assertIn(chunk, {b"IHDR", b"IDAT", b"IEND"})
                        offset += length + 12
                    self.assertEqual(offset, len(data))
                    with Image.open(prepared) as rebuilt:
                        self.assertEqual(rebuilt.mode, "RGB")
                        self.assertEqual(rebuilt.size, original_pixels.size)
                        self.assertEqual(rebuilt.info, {})
                    self.assertEqual(original.read_bytes(), source)

    def test_low_pixel_bits_and_fully_transparent_colors_are_discarded(self):
        first = Image.new("RGB", (32, 32), (120, 84, 200))
        second = Image.new("RGB", (32, 32), (123, 87, 203))
        self.assertEqual(rebuild_pixels(first).tobytes(), rebuild_pixels(second).tobytes())

        with TemporaryDirectory() as directory:
            root = Path(directory)
            for name, color in (("blue", (0, 0, 255, 0)), ("red", (255, 0, 0, 0))):
                Image.new("RGBA", (32, 32), color).save(root / f"{name}.png")
            self.assertEqual(open_image(root / "blue.png").tobytes(), open_image(root / "red.png").tobytes())

    def test_detects_qr_as_a_review_signal(self):
        qr = Image.fromarray(cv2.QRCodeEncoder_create().encode("inventory 418"))
        qr = qr.resize((300, 300), Image.Resampling.NEAREST)
        page = Image.new("L", (480, 480), 255)
        self.assertFalse(contains_qr([page]))
        page.paste(qr, (90, 90))
        self.assertTrue(contains_qr([page]))

    def test_published_model_scores_supported_formats(self):
        model = SteganalysisModel(DEFAULT_MODEL)
        for codec in (*FEATURE_COUNTS, "WEBP"):
            with self.subTest(codec=codec):
                data = BytesIO()
                Image.new("RGB", (33, 47), (88, 163, 244)).save(data, format=codec)
                with Image.open(data) as image:
                    result = model.inspect(image)
                    self.assertEqual(result["format"], codec)
                    if codec in FEATURE_COUNTS:
                        features = image_features(image, codec)
                        self.assertEqual(features.size, FEATURE_COUNTS[codec])
                        self.assertTrue(np.isfinite(features).all())
                        self.assertIn(result["status"], {"no_signal", "elevated"})
                        self.assertTrue(0 <= result["score"] <= 1)
                    else:
                        self.assertEqual(result["status"], "unsupported_format")


if __name__ == "__main__":
    unittest.main()
