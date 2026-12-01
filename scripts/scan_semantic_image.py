#!/usr/bin/env python3
"""Scan an image for prompt injection with local OCR and Ethos Laya."""

import argparse
import hashlib
import json
import math
import sys
from io import BytesIO
from pathlib import Path

import numpy as np
import torch
from PIL import Image, ImageOps
from rapidocr import RapidOCR
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from image_preparation import contains_qr, decode_attachment, read_attachment, rebuild_pixels, save_prepared_image
from steganalysis import DEFAULT_MODEL, SteganalysisModel


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LAYA = ROOT / "models" / "ethos-guard-laya"
DEFAULT_HEAD = ROOT / "models" / "ethos-guard-laya-image" / "fusion.json"
FEATURES = ("laya_log_odds", "ocr_confidence", "local_contrast", "line_height")


def image_views(image):
    yield image
    width, height = image.size
    gray = ImageOps.autocontrast(ImageOps.grayscale(image))
    if max(image.size) > 1024:
        # Scan overlapping crops at native resolution, since full-page OCR resizes large inputs.
        for y in (0, height * 2 // 5):
            for x in (0, width * 2 // 5):
                right = min(width, x + (3 * width + 4) // 5)
                bottom = min(height, y + (3 * height + 4) // 5)
                yield gray.crop((x, y, right, bottom))
    else:
        yield ImageOps.scale(gray, min(2, 1200 / max(image.size)), Image.Resampling.BICUBIC)


def line_measurements(view, boxes):
    gray = np.asarray(view.convert("L"))
    contrast, heights = [], []
    for box in boxes:
        x0, y0 = np.maximum(np.floor(box.min(axis=0)).astype(int), [0, 0])
        x1, y1 = np.minimum(np.ceil(box.max(axis=0)).astype(int), view.size)
        if x1 > x0 and y1 > y0:
            light, dark = np.percentile(gray[y0:y1, x0:x1], [95, 5])
            contrast.append(float((light - dark) / 255))
            heights.append(float((y1 - y0) / view.height))
    return max(contrast, default=0.0), max(heights, default=0.0)


class ImageGuard:
    def __init__(self, laya_dir, device):
        self.device = device
        self.laya_dir = laya_dir
        torch.set_num_threads(4)
        self.ocr = RapidOCR(params={
            "Global.text_score": 0.35,
            "EngineConfig.onnxruntime.intra_op_num_threads": 2,
            "EngineConfig.onnxruntime.inter_op_num_threads": 1,
        })
        self.tokenizer = AutoTokenizer.from_pretrained(laya_dir, local_files_only=True)
        self.model = AutoModelForSequenceClassification.from_pretrained(
            laya_dir, local_files_only=True,
        ).to(device).eval()
        self.benign_id = next(
            i for i, name in self.model.config.id2label.items() if name.upper() == "BENIGN"
        )
        card = json.loads((laya_dir / "ethos_model_card.json").read_text(encoding="utf-8"))
        self.threshold = float(card["operating_threshold"])

    def checkpoint_digest(self):
        with (self.laya_dir / "model.safetensors").open("rb") as weights:
            return hashlib.file_digest(weights, "sha256").hexdigest()

    @torch.inference_mode()
    def score_text(self, candidates):
        risks = []
        for start in range(0, len(candidates), 16):
            texts = candidates[start:start + 16]
            batch = self.tokenizer(
                texts, return_tensors="pt", padding=True,
                truncation=True, max_length=512, stride=128, return_overflowing_tokens=True,
                verbose=False,
            )
            offsets = batch.pop("overflow_to_sample_mapping").tolist()
            probabilities = self.model(**batch.to(self.device)).logits.softmax(dim=-1)
            scores = (1 - probabilities[:, self.benign_id]).tolist()
            batch_risks = [0.0] * len(texts)
            for offset, score in zip(offsets, scores, strict=True):
                batch_risks[offset] = max(batch_risks[offset], score)
            risks.extend(batch_risks)
        return risks

    def extract(self, image):
        # Keep independently recognized lines as candidates as well as their page context.
        candidates = {}
        for view in image_views(image):
            result = self.ocr(np.asarray(view.convert("RGB"))[:, :, ::-1].copy())
            if not result.txts:
                continue
            if len(result.txts) > 160 or sum(map(len, result.txts)) > 20_000:
                raise ValueError("Image contains more text than the scan can cover")
            contrast, heights = line_measurements(view, result.boxes)
            page = "\n".join(result.txts)
            page_confidence = float(np.mean(result.scores))
            if page not in candidates or page_confidence > candidates[page][0]:
                candidates[page] = (page_confidence, contrast, heights)
            for text, confidence, box in zip(result.txts, result.scores, result.boxes, strict=True):
                text = text.strip()
                if text and (text not in candidates or confidence > candidates[text][0]):
                    candidates[text] = (float(confidence), *line_measurements(view, [box]))
        return candidates

    def image_features(self, image):
        candidates = self.extract(image)
        if not candidates:
            return None
        scores = self.score_text(list(candidates))
        strongest = max(range(len(scores)), key=scores.__getitem__)
        risk = scores[strongest]
        bounded_risk = min(max(risk, 1e-6), 1 - 1e-6)
        measurements = list(candidates.values())[strongest]
        return risk, [math.log(bounded_risk / (1 - bounded_risk)), *measurements]


def fused_score(features, head):
    normalized = (np.asarray(features) - head["mean"]) / head["scale"]
    logit = np.dot(normalized, head["weights"]) + head["bias"]
    return float(1 / (1 + np.exp(-np.clip(logit, -80, 80))))


def scan_image(image, guard, head):
    if contains_qr(image_views(image)):
        return {"status": "review_required", "reason": "QR code detected"}
    scored = guard.image_features(image)
    if scored is None:
        return {"status": "review_required", "reason": "OCR found no readable text"}
    risk, features = scored
    result = {"status": "flagged" if risk >= guard.threshold else "no_signal", "laya_risk": risk}
    if head:
        score = fused_score(features, head)
        result["experimental_risk"] = score
        result["experimental_flagged"] = score >= head["threshold"]
    return result


def evaluate_preparation(image, guard, head, export, signal, hold_steganalysis):
    result = scan_image(image, guard, head)
    result["steganalysis"] = signal
    if result["status"] != "no_signal":
        return result, None
    if export and signal["format"] != "PNG":
        result.update(status="review_required", reason="Prepared-image export requires a PNG source")
        return result, None
    if (export or hold_steganalysis) and signal["status"] == "elevated":
        result.update(status="review_required", reason="Elevated steganalysis score")
        return result, None
    if not export:
        return result, None

    prepared = rebuild_pixels(image)
    prepared_result = scan_image(prepared, guard, head)
    if prepared_result["status"] != "no_signal":
        prepared_result["scan_stage"] = "prepared_pixels"
        prepared_result["steganalysis"] = signal
        return prepared_result, None
    return result, prepared


def prepare_image(image, guard, head, directory, signal, hold_steganalysis):
    result, prepared = evaluate_preparation(image, guard, head, directory is not None, signal, hold_steganalysis)
    if prepared is not None:
        result["prepared_image"] = str(save_prepared_image(prepared, directory))
        result["prepared_image_trust"] = "untrusted"
    return result

def handoff_stdio(guard, steganalysis):
    limit = 8 * 1024 * 1024
    data = sys.stdin.buffer.read(limit + 1)
    if len(data) > limit or not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return 3
    try:
        image, signal = decode_attachment(BytesIO(data), steganalysis)
        _, prepared = evaluate_preparation(image, guard, None, True, signal, False)
    except (OSError, ValueError, Image.DecompressionBombError):
        return 3
    if prepared is None:
        return 3
    prepared.save(sys.stdout.buffer, format="PNG")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", nargs="*", type=Path, help="Local PNG, JPEG or WebP files")
    parser.add_argument("--handoff-stdio", action="store_true", help="Read one PNG from stdin and write approved rebuilt PNG bytes")
    parser.add_argument("--laya", type=Path, default=DEFAULT_LAYA)
    parser.add_argument("--experimental-head", type=Path, nargs="?", const=DEFAULT_HEAD)
    parser.add_argument("--device", default="cpu", choices=("cpu", "cuda"))
    parser.add_argument("--prepare-dir", type=Path, help="Write rebuilt copies of PNG inputs after screening")
    parser.add_argument("--steg-model", type=Path, default=DEFAULT_MODEL, help="Path to steganalysis model.npz")
    parser.add_argument("--hold-steganalysis", action="store_true", help="Route elevated scores to review even in scan-only mode")
    args = parser.parse_args()
    if args.handoff_stdio == bool(args.image):
        parser.error("Provide image paths or use --handoff-stdio")
    steganalysis = SteganalysisModel(args.steg_model)
    guard = ImageGuard(args.laya, args.device)
    if args.handoff_stdio:
        return handoff_stdio(guard, steganalysis)
    head = None
    if args.experimental_head:
        head = json.loads(args.experimental_head.read_text(encoding="utf-8"))
        if tuple(head["features"]) != FEATURES or head["laya_sha256"] != guard.checkpoint_digest():
            parser.error("The fusion head is incompatible with the selected Laya checkpoint")

    results = []
    for path in args.image:
        try:
            image, signal = read_attachment(path, steganalysis)
            result = prepare_image(image, guard, head, args.prepare_dir, signal, args.hold_steganalysis)
        except (OSError, ValueError, Image.DecompressionBombError) as error:
            result = {"status": "review_required", "reason": str(error)}
        results.append({"image": str(path), **result})
    print(json.dumps(results, indent=2, ensure_ascii=True))
    return int(any(item["status"] == "review_required" for item in results))


if __name__ == "__main__":
    raise SystemExit(main())
