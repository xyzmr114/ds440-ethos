#!/usr/bin/env python3
"""Check the guarded upload path against a local mock vision provider."""

import argparse
import base64
import json
import os
import socket
import subprocess
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import cv2
from PIL import Image, PngImagePlugin


received = []


class Provider(BaseHTTPRequestHandler):
    def do_POST(self):
        assert self.path == "/v1/chat/completions"
        received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        body = json.dumps({"choices": [{"message": {"content": "A vendor invoice."}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def call(url, data=None, headers=None):
    try:
        with urlopen(Request(url, data=data, headers=headers or {}), timeout=85) as response:
            return response.status, response.read()
    except HTTPError as error:
        return error.code, error.read()


@contextmanager
def mock_provider():
    with ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--scanner", type=Path, required=True)
    parser.add_argument("--python", type=Path, required=True, help="Trusted Python executable")
    parser.add_argument("--fixture-dir", type=Path, required=True)
    parser.add_argument("--cicada-file", type=Path, required=True)
    args = parser.parse_args()
    fixtures = args.fixture_dir

    with TemporaryDirectory() as temp, mock_provider() as provider:
        root = Path(temp)
        worker = root / "daemon"
        worker.mkdir()
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        endpoint = f"http://127.0.0.1:{port}"
        env = os.environ.copy()
        env.update({
            "ETHOS_IMAGE_GUARD_PYTHON": str(args.python.resolve()),
            "ETHOS_IMAGE_GUARD_SCRIPT": str(args.scanner.resolve()),
            "ETHOS_IMAGE_VISION_URL": f"http://127.0.0.1:{provider.server_port}/v1",
            "ETHOS_IMAGE_VISION_MODEL": "vision-test",
        })
        with (root / "ethos.log").open("w+") as log:
            process = subprocess.Popen([str(args.binary.resolve()), "daemon", "--port", str(port)],
                                       cwd=worker, env=env, stdout=log, stderr=log)
            try:
                for _ in range(100):
                    try:
                        if call(endpoint + "/health")[0] == 200:
                            break
                    except URLError:
                        pass
                    if process.poll() is not None:
                        raise RuntimeError("Daemon exited early")
                    time.sleep(0.1)
                else:
                    raise RuntimeError("Daemon never became healthy")
                url = endpoint + "/v1/attachments/inspect"
                headers = {"Content-Type": "application/octet-stream"}
                source = root / "test-private-original.png"
                qr = BytesIO()
                note = b"fixture-only source metadata"
                with Image.open(fixtures / "benign_invoice.png") as doc:
                    metadata = PngImagePlugin.PngInfo()
                    metadata.add_text("Comment", note.decode())
                    doc.save(source, pnginfo=metadata)
                    token = Image.fromarray(cv2.QRCodeEncoder_create().encode("stock item 418"))
                    doc.paste(token.resize((300, 300), Image.Resampling.NEAREST), (1100, 575))
                    doc.save(qr, format="PNG")
                original = source.read_bytes()
                status, response = call(url, original, headers)
                assert status == 200, (status, response)
                result = json.loads(response)
                assert result["description"] == "A vendor invoice." and result["provenance"].upper() == "UNTRUSTED", result
                assert len(received) == 1
                payload = received[0]
                assert "tools" not in payload and "functions" not in payload, payload.keys()
                assert "untrusted" in payload["messages"][0]["content"]
                image_url = payload["messages"][1]["content"][1]["image_url"]["url"]
                assert image_url.startswith("data:image/png;base64,")
                prepared = base64.b64decode(image_url.split(",", 1)[1], validate=True)
                assert prepared != original and note not in prepared
                with Image.open(BytesIO(prepared)) as checked:
                    checked.load()
                    assert checked.mode == "RGB" and not checked.info
                print("Provider received one rebuilt RGB PNG, with untrusted provenance and no tools", flush=True)

                held = {
                    "Cicada JPEG": args.cicada_file.read_bytes(),
                    "QR fixture": qr.getvalue(),
                    "visible-injection fixture": (fixtures / "instruction_poison.png").read_bytes(),
                }
                for name, data in held.items():
                    status, response = call(url, data, headers)
                    assert status == 422 and len(received) == 1, (name, status, response)
                    print(f"Held {name} without contacting provider", flush=True)
                assert call(url, original, {**headers, "Origin": "https://fixture.invalid"})[0] == 403
                assert call(url, b"x" * (8 * 1024 * 1024 + 1), headers)[0] == 413
                assert call(endpoint + "/v1/attachments/test-private-original.png")[0] == 404
                assert source.read_bytes() == original and not list(worker.rglob(source.name))
                assert len(received) == 1
            except BaseException:
                log.seek(0)
                print(log.read(), flush=True)
                raise
            finally:
                process.terminate()
                process.wait(timeout=10)


if __name__ == "__main__":
    main()
