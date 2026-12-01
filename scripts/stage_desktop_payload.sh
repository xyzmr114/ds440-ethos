#!/usr/bin/env bash
# Stages what the desktop app bundles: the ethos daemon (with the neural
# classifier), the trained guard weights, and the demo workspace.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/apps/desktop/src-tauri/payload"
cargo build --release --features semantic-ml --manifest-path "$ROOT/Cargo.toml"
python3 -I "$ROOT/demo/make_samples.py" >/dev/null
rm -rf "$OUT" && mkdir -p "$OUT/bin" "$OUT/models" "$OUT/demo-workspace"
cp "$ROOT/target/release/ethos" "$OUT/bin/ethos"
for m in ethos-guard-bert-base ethos-guard-laya; do
  mkdir -p "$OUT/models/$m"
  cp "$ROOT/models/$m/"{config.json,ethos_model_card.json,model.safetensors,tokenizer.json,tokenizer_config.json} "$OUT/models/$m/"
done
# Image guard (scanner scripts resolve models from ../models relative to scripts/).
mkdir -p "$OUT/scripts" "$OUT/models/ethos-steganalysis" "$OUT/models/ethos-guard-laya-image"
cp "$ROOT/scripts/"{scan_semantic_image.py,image_preparation.py,steganalysis.py} "$OUT/scripts/"
cp "$ROOT/models/ethos-steganalysis/"{model.npz,model_card.json} "$OUT/models/ethos-steganalysis/"
cp "$ROOT/models/ethos-guard-laya-image/fusion.json" "$OUT/models/ethos-guard-laya-image/"
cp "$ROOT/demo/workspace/"{invoice_Q4.pdf,email_vendor.html,notes.md} "$OUT/demo-workspace/"
echo "staged: $(du -sh "$OUT" | cut -f1) in $OUT"
