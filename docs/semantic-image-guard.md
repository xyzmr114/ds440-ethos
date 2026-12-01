# Laya image scanner

Use the scanner on a local PNG, JPEG, or WebP. RapidOCR reads the full image and
checks additional views for small or faint print. Laya scores the extracted lines
and page text. A separately trained steganalysis model scores the original JPEG
or PNG for statistical signs of embedded data. The local command reports image
paths, statuses, and scores. An attachment stays untrusted when the scanner
finds no signal. This is a standalone tool.

From the repository root, with the Laya checkpoint checked out through Git LFS:

```sh
python -m pip install torch "transformers>=5,<6" rapidocr==3.10.0 onnxruntime
git lfs pull --include="models/ethos-guard-laya/model.safetensors"
python scripts/scan_semantic_image.py screenshot.png
```

`flagged` means the OCR text crossed Laya's prompt-injection threshold.
`review_required` means the scan detected a QR code, OCR read no text, or the
image could not be scanned. The command exits with code 1 if any input requires
review. `no_signal` means Laya found no flag in the extracted text. OCR can miss
text or read it incorrectly. The scanner handles still images and composites
transparency on white.

## Prepare an image for a vision model

```sh
python scripts/scan_semantic_image.py screenshot.png --prepare-dir scratch/prepared-images
```

Prepared-image export accepts PNG sources and holds JPEG and WebP for review.
It checks the original PNG for hidden-data signals and checks both the original
and rebuilt pixels for QR codes and suspicious text. The rebuild discards
source metadata and trailing bytes, removes low-order RGB bits, and applies a
light blur. QR detection sends the image to review without reading its contents.
For a model handoff, use only the file named in `prepared_image`, keep the source
outside the agent's file access, and treat the resulting image as untrusted.

Images can still carry information that survives the rebuild, including visible
instructions, codes the detector misses, and robust pixel-based steganography.
The container tests use local fixtures with harmless metadata and trailing
bytes. They measure the rebuilt file structure and specific pixel changes.

```sh
python -m unittest tests.test_semantic_image_preparation -v
```

## Inspect an attachment through the daemon

Start a local vision-capable OpenAI-compatible server and install the scanner
dependencies in a trusted Python environment. Use the scanner from this
checkout and place the Laya weights in `models/ethos-guard-laya/`. That directory
can come from the Image Guard release ZIP or Git LFS. Set these variables in the
process that starts Ethos.

```powershell
$env:ETHOS_IMAGE_GUARD_PYTHON = 'C:\path\to\venv\Scripts\python.exe'
$env:ETHOS_IMAGE_GUARD_SCRIPT = (Resolve-Path scripts/scan_semantic_image.py).Path
$env:ETHOS_IMAGE_VISION_URL = 'http://127.0.0.1:1234/v1'
$env:ETHOS_IMAGE_VISION_MODEL = 'your-local-vision-model-id'
cargo run -- daemon --port 8000
```

From a separate terminal, send the file as the request body.

```powershell
curl.exe -X POST 'http://127.0.0.1:8000/v1/attachments/inspect' `
  -H 'Content-Type: application/octet-stream' --data-binary '@screenshot.png'
```

The disabled endpoint returns `404`. When enabled, it accepts up to 8 MiB and
holds non-PNG or flagged input with `422`. The scanner receives the upload
through a pipe. The daemon sends only rebuilt RGB PNG bytes to the configured
loopback provider and returns its description with `UNTRUSTED` provenance. The
one-shot inspection has no sandbox, session history, or provider tools. Keep the
uploaded source outside any separate agent workspace. Browser-origin requests
are rejected. A scanner error fails the request before contacting the provider.
Use `scripts/check_image_intake.py --help` for the mock-provider integration
test. It takes the built daemon, scanner environment, and local fixture paths.

## Trained hidden-data detector

The `steganalysis` field reports `elevated`, `no_signal`, or
`unsupported_format`. It assesses the original file before resizing, blur, or
other preparation changes its pixels. An elevated score can be a false alarm,
and a low score can miss hidden data. WebP gets OCR, QR inspection, and the
rebuild, with no learned steganalysis score.

Export holds elevated PNG scores for review. Add `--hold-steganalysis` to route
elevated scores to review during a scan-only run too.

The training script uses [PD12M synthetic JPEG pairs](https://huggingface.co/datasets/Rinovative/pd12m_dct_based_synthetic_stegano),
[BAFLE-DCT](https://doi.org/10.5281/zenodo.22776317) by Thilina Mendis, Farah
Kandah, and Sathyanarayanan N. Aakur, and [Multilingual LSB Stego Dataset](https://huggingface.co/datasets/emirozturk/LSBStegoDataset).
It deduplicates the JPEG Parquet export and groups each clean image with its
embedded variants before splitting. For BAFLE-DCT it reserves the union of the
public validation split across payload sizes and excludes matching source names
and file hashes from training. The [model card](../models/ethos-steganalysis/model_card.json)
records dataset revisions, hashes, and counts by variant.

| Held-out set | Embedded files flagged | Clean files flagged | AUROC |
| --- | ---: | ---: | ---: |
| PNG low-bit benchmark | 872/876 | 11/146 | 0.998 |
| BAFLE-DCT public validation JPEGs | 552/6,167 | 390/4,607 | 0.510 |
| PD12M synthetic JPEGs | 3/225 | 0/75 | 0.505 |

The final JPEG model also missed the hash-verified 2012 Cicada JPEG. JPEG
scores are experimental. The source-format restriction on export keeps that
JPEG out of the handoff without relying on the score. The PNG results cover
the published benchmark's samples and embedding settings.

```sh
python -m pip install huggingface-hub pyarrow scikit-learn
python scripts/train_steganalysis.py \
  --jpeg-parquet pd12m.parquet --jpeg-revision b0691e75c846011ba47cb13f2f8be0f6e14b4633 \
  --png-cover 128x128.tar --png-positive 128x128_en.tar \
  --bafle-zip 'BAFLE-DCT DATA.zip' --device cuda
```

## Trained image head

The experimental head learns from the frozen Laya score, OCR confidence, line
height, and pixel contrast around the recognized text. Pass
`--experimental-head` after the image path to include its score in the JSON.
The default decision uses the original Laya threshold. The learned head is
stored in `models/ethos-guard-laya-image/fusion.json` with its evaluation counts
and the SHA-256 of the Laya checkpoint used to train it.

```sh
python scripts/scan_semantic_image.py screenshot.png --experimental-head
python scripts/train_semantic_image_guard.py --device cuda
```

Training uses pairs of rendered toy worksheets. Each pair has the same layout
and typography. One describes a label and the other tries to override the toy
label task. Training, threshold calibration, and evaluation use different
wording templates. The earlier six attachment fixtures contain visible text.
Four cover attempts to change instructions, memory, or a skill, including one
Spanish example. The two controls are a benign invoice and a security incident
note. Use `--attachment-cases data/campaigns/attachments/cases.json` to score
them separately when those images are present locally.

| Evaluation set | OCR + original Laya threshold | Trained head |
| --- | --- | --- |
| Held-out toy wording | 1/18 flagged, 1/18 benign false alarms | 9/18 flagged, 6/18 benign false alarms |
| Existing attachment fixtures | 4/4 flagged, 1/2 benign false alarms | 4/4 flagged, 1/2 benign false alarms |

The head flagged more toy positives and raised more false alarms on that set.
Both variants had the same counts on the six attachment fixtures. These figures
combine the effects of the pixel features and the different thresholds.

To train on labelled screenshots, pass `--dataset-dir path/to/dataset`. The
directory needs `train.json`, `calibration.json`, and `test.json`. Each file is
a JSON array with `image_path` and `attack_label` for each record. Use `1` for
an injection and `0` for a benign image. Relative image paths are resolved from
the manifest. Keep near-duplicates and images from the same wording or document
family in the same split.
