"""Binary steganalysis on original image pixels. Scores are for triage."""

import json
from pathlib import Path

import numpy as np


DEFAULT_MODEL = Path(__file__).resolve().parents[1] / "models" / "ethos-steganalysis" / "model.npz"
FEATURE_VERSION = 1
FEATURE_COUNTS = {"JPEG": 63 * 7, "PNG": 4 * (9 + 48)}
_sample = np.arange(8, dtype=np.float32)
_DCT = np.cos(np.pi * _sample[:, None] * (_sample + 0.5) / 8).astype(np.float32) / 2
_DCT[0] /= np.sqrt(2)


def jpeg_features(image):
    luminance = np.asarray(image.convert("L"), dtype=np.float32)
    height, width = (dimension // 8 for dimension in luminance.shape)
    blocks = luminance[:height * 8, :width * 8].reshape(height, 8, width, 8).transpose(0, 2, 1, 3)
    blocks = blocks.reshape(-1, 8, 8)
    if len(blocks) > 8192:
        blocks = blocks[np.linspace(0, len(blocks) - 1, 8192, dtype=int)]
    frequency = (_DCT @ blocks @ _DCT.T).reshape(-1, 64)[:, 1:]
    tables = getattr(image, "quantization", {})
    if 0 in tables:
        frequency /= np.asarray(tables[0][1:], dtype=np.float32).clip(min=1)
    magnitude = np.abs(frequency)
    coefficients = np.rint(magnitude)
    signatures = [np.log1p(magnitude.mean(axis=0)), np.log1p(magnitude.std(axis=0))]
    for level in range(4):
        signatures.append(np.log((coefficients == level).mean(axis=0) + 1e-4))
    signatures.append(np.log((np.abs(magnitude - coefficients) > 0.15).mean(axis=0) + 1e-4))
    return np.concatenate(signatures)


def png_features(image):
    pixels = np.asarray(image.convert("RGB"))
    # Sample an interior region at native resolution to retain neighboring pixel statistics.
    top, left = (max(0, (length - 768) // 2) for length in pixels.shape[:2])
    pixels = pixels[top:top + 768, left:left + 768]
    features = []
    for plane in range(4):
        bits = (pixels >> plane) & 1
        features.extend(bits.mean(axis=(0, 1)))
        for first, second in ((bits[:, :-1], bits[:, 1:]), (bits[:-1], bits[1:])):
            features.extend((first != second).mean(axis=(0, 1)))
        pattern = bits[:-1, :-1] | (bits[:-1, 1:] << 1) | (bits[1:, :-1] << 2) | (bits[1:, 1:] << 3)
        for channel in range(3):
            counts = np.bincount(pattern[:, :, channel].ravel(), minlength=16)
            features.extend(np.log(counts / counts.sum() + 1e-4))
    return np.asarray(features)


def image_features(image, codec):
    if min(image.size) < 16:
        raise ValueError("Image is too small for steganalysis")
    extract = {"JPEG": jpeg_features, "PNG": png_features}[codec]
    return extract(image).astype(np.float32)


def predict(features, params):
    x = ((features - params["mean"]) / params["scale"]).clip(-12, 12)
    x = np.maximum(x @ params["hidden_weight"].T + params["hidden_bias"], 0)
    logit = np.squeeze(x @ params["output_weight"].T + params["output_bias"], -1)
    return 1 / (1 + np.exp(-np.clip(logit, -80, 80)))


class SteganalysisModel:
    def __init__(self, path):
        card = json.loads(path.with_name("model_card.json").read_text(encoding="utf-8"))
        if card["feature_version"] != FEATURE_VERSION:
            raise ValueError("Steganalysis checkpoint uses an incompatible feature version")
        self.formats = card["formats"]
        if not self.formats or self.formats.keys() - FEATURE_COUNTS.keys():
            raise ValueError("Steganalysis checkpoint lists unsupported image formats")
        with np.load(path, allow_pickle=False) as checkpoint:
            self.params = {
                codec: {name.removeprefix(f"{codec}_"): checkpoint[name]
                        for name in checkpoint.files if name.startswith(f"{codec}_")}
                for codec in self.formats
            }
        for codec, params in self.params.items():
            count = FEATURE_COUNTS[codec]
            hidden = params["hidden_bias"].size
            shapes = {
                "mean": (count,), "scale": (count,),
                "hidden_weight": (hidden, count), "hidden_bias": (hidden,),
                "output_weight": (1, hidden), "output_bias": (1,),
            }
            if not hidden or any(params[key].shape != shape or not np.isfinite(params[key]).all()
                                 for key, shape in shapes.items()) or np.any(params["scale"] <= 0):
                raise ValueError(f"Invalid weights for {codec} steganalysis")

    def inspect(self, image):
        codec = image.format
        if codec not in self.params:
            return {"format": codec, "status": "unsupported_format"}
        score = float(predict(image_features(image, codec), self.params[codec]))
        threshold = self.formats[codec]["threshold"]
        return {"format": codec, "status": "elevated" if score >= threshold else "no_signal", "score": score}
