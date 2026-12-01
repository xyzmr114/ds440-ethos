#!/usr/bin/env python3
"""Train and test the Ethos binary image detector on published labeled pairs."""

import argparse
import hashlib
import json
import re
import tarfile
import zipfile
from collections import Counter, defaultdict
from io import BytesIO
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq
import torch
from huggingface_hub import HfApi
from PIL import Image
from sklearn.metrics import roc_auc_score

from steganalysis import DEFAULT_MODEL, FEATURE_VERSION, image_features, predict


JPEG_DATASET = "Rinovative/pd12m_dct_based_synthetic_stegano"
PNG_DATASET = "emirozturk/LSBStegoDataset"
BAFLE_DATASET = "https://doi.org/10.5281/zenodo.22776317"
SEED = 440


def digest(path):
    with path.open("rb") as reader:
        return hashlib.file_digest(reader, "sha256").hexdigest()


def jpeg_samples(path, revision):
    # The Parquet export kept only basenames. Identify each original file by its content digest.
    files = {
        item.lfs.sha256: item.path for item in HfApi().list_repo_tree(
            JPEG_DATASET, repo_type="dataset", revision=revision, recursive=True
        ) if getattr(item, "lfs", None) and item.path.endswith(".jpg")
    }
    groups = {Path(name).stem: checksum for checksum, name in files.items()
              if name.startswith("Cover/")}
    paired = Counter()
    seen = set()
    for batch in pq.ParquetFile(path).iter_batches(batch_size=32):
        for row in batch.to_pylist():
            data = row["image"]["bytes"]
            checksum = hashlib.sha256(data).hexdigest()
            if checksum in seen:
                continue
            seen.add(checksum)
            name = files[checksum]
            source, file = name.split("/", 1)
            label = int(source != "Cover")
            group = groups[Path(file).stem]
            paired[group, label] += 1
            yield group, source, label, data
    if not groups or any(paired[group, 0] != 1 or paired[group, 1] != 3 for group in groups.values()):
        raise ValueError("JPEG archive does not contain the expected cover and three same-source variants")


def png_samples(cover_path, positive_path):
    groups = {}
    with tarfile.open(cover_path) as covers:
        for member in covers:
            if not member.isfile() or not member.name.endswith(".png"):
                continue
            with covers.extractfile(member) as reader:
                data = reader.read()
            image_id = Path(member.name).stem
            group = hashlib.sha256(data).hexdigest()
            groups[image_id] = group
            yield group, "cover", 0, data
    positive_count = Counter()
    with tarfile.open(positive_path) as positives:
        for member in positives:
            # Keep one-bit examples at all three rates and both placement types.
            match = re.fullmatch(r"(\d+)_hr_(\d\.\d\d)_hb_1_(random|sequential)\.png", Path(member.name).name)
            if not member.isfile() or not match or match[1] not in groups:
                continue
            group = groups[match[1]]
            with positives.extractfile(member) as reader:
                data = reader.read()
            positive_count[group] += 1
            yield group, f"{match[3]}_{match[2]}", 1, data
    if len(groups) != 973 or any(positive_count[group] != 6 for group in groups.values()):
        raise ValueError("PNG archive does not contain all expected variants for each clean PNG")


def bafle_samples(archive, source_split, reserved_hashes, reserved_names):
    with zipfile.ZipFile(archive) as files:
        pairs = defaultdict(list)
        for entry in files.namelist():
            match = re.fullmatch(r"BAFLE-DCT DATA/([1-5]00)bits/(train|val)/original/(.+)_original\.jpeg", entry)
            if match and match[2] == source_split:
                rate, _, name = match.groups()
                stego = f"BAFLE-DCT DATA/{rate}bits/{source_split}/stego/{name}_stego.jpeg"
                files.getinfo(stego)
                pairs[name].append((rate, entry, stego))
        if not pairs:
            raise ValueError(f"BAFLE archive is missing {source_split} covers")
        names = sorted(pairs)
        np.random.default_rng(SEED).shuffle(names)
        groups = 0
        for name in names:
            if name in reserved_names:
                continue
            reserved_names.add(name)
            covers = {}
            for _, clean, _ in pairs[name]:
                data = files.read(clean)
                covers[hashlib.sha256(data).hexdigest()] = data
            if reserved_hashes.intersection(covers):
                continue
            reserved_hashes.update(covers)
            group = f"bafle:{name}"
            for data in covers.values():
                yield group, "bafle_cover", 0, data
            for rate, _, stego in pairs[name]:
                yield group, f"bafle_{rate}bits", 1, files.read(stego)
            groups += 1
            if source_split == "train" and groups == 2000:
                break


def extract_features(samples, codec):
    features, groups, labels, variants = [], [], [], []
    for group, variant, label, data in samples:
        with Image.open(BytesIO(data), formats=[codec]) as image:
            features.append(image_features(image, codec))
        labels.append(label)
        groups.append(group)
        variants.append(variant)
    return np.stack(features), np.asarray(labels), np.asarray(variants), np.asarray(groups)


def split_samples(extracted):
    x, y, variants, groups = extracted
    group_ids = sorted(set(groups))
    np.random.default_rng(SEED).shuffle(group_ids)
    train_end = int(len(group_ids) * 0.7)
    calibration_end = int(len(group_ids) * 0.85)
    splits = []
    for subset in (group_ids[:train_end], group_ids[train_end:calibration_end], group_ids[calibration_end:]):
        selected = np.isin(groups, subset)
        splits.append((x[selected], y[selected], variants[selected], len(subset)))
    return splits


def merge_split(first, second):
    arrays = [np.concatenate((a, b)) for a, b in zip(first[:3], second[:3], strict=True)]
    return (*arrays, first[3] + second[3])


def train(train_split, calibration_split, device):
    x, y, _, _ = train_split
    mean, scale = x.mean(axis=0), x.std(axis=0).clip(min=1e-4)
    training = torch.as_tensor(((x - mean) / scale).clip(-12, 12), device=device)
    labels = torch.tensor(y, dtype=torch.float32, device=device)
    val_x, val_y, _, _ = calibration_split
    validation = torch.as_tensor(((val_x - mean) / scale).clip(-12, 12), device=device)
    torch.manual_seed(SEED)
    net = torch.nn.Sequential(torch.nn.Linear(x.shape[1], 48), torch.nn.ReLU(), torch.nn.Linear(48, 1)).to(device)
    optimizer = torch.optim.AdamW(net.parameters(), lr=0.002, weight_decay=0.025)
    balance = (1 - labels).sum() / labels.sum()
    best, stale, params = float("-inf"), 0, None
    for _ in range(100):
        for batch in torch.randperm(len(training), device=device).split(256):
            optimizer.zero_grad()
            logits = net(training[batch]).squeeze(1)
            loss = torch.nn.functional.binary_cross_entropy_with_logits(logits, labels[batch], pos_weight=balance)
            loss.backward()
            optimizer.step()
        with torch.inference_mode():
            probabilities = net(validation).squeeze(1).cpu().numpy()
        metric = roc_auc_score(val_y, probabilities, max_fpr=0.1)
        if metric > best + 0.0001:
            best, stale = metric, 0
            layers = [parameter.detach().cpu().numpy().copy() for parameter in net.parameters()]
            params = dict(zip(["hidden_weight", "hidden_bias", "output_weight", "output_bias"], layers, strict=True))
        else:
            stale += 1
            if stale >= 12:
                break
    return {**params, "mean": mean, "scale": scale}


def evaluate(splits, weights, extra_tests):
    train_split, calibration, test = splits
    cal_x, cal_y, _, _ = calibration
    cover_scores = np.sort(predict(cal_x, weights)[cal_y == 0])
    max_false_alarms = int(0.05 * len(cover_scores))
    threshold = float(np.nextafter(cover_scores[-1 - max_false_alarms], np.float32(1)))
    return {
        "threshold": threshold,
        "groups": {"train": train_split[3], "calibration": calibration[3], "test": test[3]},
        "test": test_metrics(test, weights, threshold),
        "additional_tests": {name: test_metrics(rows, weights, threshold) for name, rows in extra_tests.items()},
    }


def test_metrics(test, weights, threshold):
    x, labels, variants, count = test
    scores = predict(x, weights)
    selected = scores >= threshold
    return {
        "source_groups": count, "auroc": float(roc_auc_score(labels, scores)),
        "positives": int(labels.sum()), "negatives": int((1 - labels).sum()),
        "true_positives": int(np.sum(selected & (labels == 1))),
        "false_positives": int(np.sum(selected & (labels == 0))),
        "by_variant": {
            name: {"count": int(np.sum(variants == name)), "flagged": int(np.sum(selected & (variants == name)))}
            for name in sorted(set(variants[labels == 1]))
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jpeg-parquet", type=Path, required=True)
    parser.add_argument("--jpeg-revision", required=True, help="Source dataset commit before Parquet conversion")
    parser.add_argument("--png-cover", type=Path, required=True)
    parser.add_argument("--png-positive", type=Path, required=True)
    parser.add_argument("--reference-jpeg", type=Path)
    parser.add_argument("--bafle-zip", type=Path, help="Add BAFLE-DCT training pairs and test on its public validation set")
    parser.add_argument("--out", type=Path, default=DEFAULT_MODEL.parent)
    parser.add_argument("--device", choices=("cpu", "cuda"), default="cpu")
    args = parser.parse_args()
    torch.set_num_threads(4)
    card = {
        "feature_version": FEATURE_VERSION, "seed": SEED,
        "sources": {
            "JPEG": {"dataset": JPEG_DATASET, "revision": args.jpeg_revision, "parquet_sha256": digest(args.jpeg_parquet)},
            "PNG": {"dataset": PNG_DATASET, "cover_sha256": digest(args.png_cover), "positive_sha256": digest(args.png_positive)},
        },
        "formats": {},
    }
    checkpoint = {}
    for codec, samples in (("JPEG", jpeg_samples(args.jpeg_parquet, args.jpeg_revision)),
                           ("PNG", png_samples(args.png_cover, args.png_positive))):
        extracted = extract_features(samples, codec)
        print(f"{codec}: {len(extracted[0])} images across {len(set(extracted[3]))} source groups", flush=True)
        splits = split_samples(extracted)
        extra_tests = {}
        if codec == "JPEG" and args.bafle_zip:
            card["sources"]["BAFLE-DCT"] = {"dataset": BAFLE_DATASET, "archive_sha256": digest(args.bafle_zip)}
            reserved_hashes = set(extracted[3])
            reserved_names = set()
            external = extract_features(bafle_samples(args.bafle_zip, "val", reserved_hashes, reserved_names), codec)
            bafle = extract_features(bafle_samples(args.bafle_zip, "train", reserved_hashes, reserved_names), codec)
            bafle_train, bafle_calibration, bafle_unused = split_samples(bafle)
            splits[0] = merge_split(splits[0], bafle_train)
            splits[1] = merge_split(splits[1], bafle_calibration)
            extra_tests["bafle_public_validation"] = (*external[:3], len(set(external[3])))
            extra_tests["bafle_reserved_from_training_source"] = bafle_unused
            print(f"BAFLE-DCT: {len(bafle[0])} development and {len(external[0])} public validation images", flush=True)
        weights = train(splits[0], splits[1], args.device)
        card["formats"][codec] = evaluate(splits, weights, extra_tests)
        checkpoint.update({f"{codec}_{key}": value for key, value in weights.items()})
        if args.reference_jpeg is not None and codec == "JPEG":
            with Image.open(args.reference_jpeg, formats=[codec]) as image:
                score = float(predict(image_features(image, codec), weights))
            card["reference_jpeg"] = {
                "sha256": digest(args.reference_jpeg), "score": score,
                "flagged": score >= card["formats"][codec]["threshold"],
            }
    args.out.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(args.out / "model.npz", **checkpoint)
    (args.out / "model_card.json").write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(card, indent=2), flush=True)


if __name__ == "__main__":
    main()
