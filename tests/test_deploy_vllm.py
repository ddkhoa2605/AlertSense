"""7.4: deploy/vllm.sh và deploy/vllm_check.py, kiểm bằng lệnh `vllm` giả và server HTTP giả (không cần GPU)."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy" / "vllm.sh"
MODEL = "Qwen/Qwen2.5-7B-Instruct"
pytestmark = pytest.mark.skipif(
    os.name == "nt" or not shutil.which("bash") or not shutil.which("ps"), reason="cần bash và ps (Linux / macOS)"
)

FAKE_VLLM = """#!{python}
import json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
open(os.environ["FAKE_OUT"], "w").write(json.dumps({{"argv": sys.argv[1:], "key": os.environ.get("VLLM_API_KEY")}}))
if os.environ.get("FAKE_CRASH"):
    sys.exit("CUDA out of memory")
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b'{{"data": []}}')
    def log_message(self, *a): pass
HTTPServer(("127.0.0.1", int(sys.argv[sys.argv.index("--port") + 1])), H).serve_forever()
"""


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Sandbox:
    def __init__(self, tmp: Path):
        self.tmp, self.port = tmp, _free_port()
        bindir = tmp / "bin"
        bindir.mkdir()
        fake = bindir / "vllm"
        fake.write_text(FAKE_VLLM.format(python=sys.executable), encoding="utf-8")
        fake.chmod(0o755)
        (bindir / "python3").symlink_to(sys.executable)
        clean = {k: v for k, v in os.environ.items() if not k.startswith("VLLM_")}
        self.env = {**clean, "PATH": f"{bindir}:{os.environ['PATH']}", "VLLM_RUN_DIR": str(tmp / "run"),
                    "VLLM_ENV_FILE": str(tmp / "vllm.env"), "VLLM_PORT": str(self.port), "VLLM_START_TIMEOUT": "20",
                    "FAKE_OUT": str(tmp / "call.json")}  # fmt: skip

    def run(self, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["bash", str(SCRIPT), *args], env={**self.env, **env}, capture_output=True, text=True,
                              encoding="utf-8", timeout=60, stdin=subprocess.DEVNULL)  # fmt: skip

    def call(self) -> dict[str, Any]:
        return json.loads((self.tmp / "call.json").read_text())


@pytest.fixture
def box(tmp_path: Path) -> Iterator[Sandbox]:
    sandbox = Sandbox(tmp_path)
    yield sandbox
    sandbox.run("stop")


def test_start_status_stop(box: Sandbox) -> None:
    r = box.run("start", "--", "--language-model-only")
    assert r.returncode == 0, r.stderr
    argv = box.call()["argv"]
    assert argv[:2] == ["serve", MODEL] and argv[-1] == "--language-model-only"
    assert argv[argv.index("--host") + 1] == "127.0.0.1" and argv[argv.index("--max-model-len") + 1] == "16384"
    assert box.run("status").returncode == 0
    assert "đã chạy" in box.run("start").stdout
    assert box.run("stop").returncode == 0
    assert box.run("status").returncode == 1


def test_public_host_without_key_is_refused(box: Sandbox) -> None:
    for key in ({}, {"VLLM_API_KEY": ""}):
        r = box.run("start", VLLM_HOST="0.0.0.0", **key)
        assert r.returncode == 1 and "VLLM_API_KEY" in r.stderr
    assert not (box.tmp / "call.json").exists()


def test_key_goes_through_environment_never_argv(box: Sandbox) -> None:
    assert box.run("start", VLLM_HOST="0.0.0.0", VLLM_API_KEY="bi-mat").returncode == 0
    assert box.call()["key"] == "bi-mat" and "bi-mat" not in " ".join(box.call()["argv"])


def test_env_file_is_data_and_environment_wins(box: Sandbox) -> None:
    marker = box.tmp / "executed"
    (box.tmp / "vllm.env").write_text(f"# ghi chú\nVLLM_MODEL=a/b\nVLLM_REVISION=$(touch {marker})\nVLLM_PORT=1\n")
    assert box.run("start").returncode == 0
    argv = box.call()["argv"]
    assert argv[1] == "a/b" and argv[argv.index("--port") + 1] == str(box.port)
    assert argv[argv.index("--revision") + 1] == f"$(touch {marker})" and not marker.exists()


def test_unknown_key_in_env_file_is_an_error(box: Sandbox) -> None:
    (box.tmp / "vllm.env").write_text("VLLM_MODLE=a/b\n")
    r = box.run("start")
    assert r.returncode == 1 and "VLLM_MODLE" in r.stderr


def test_crash_at_startup_is_reported(box: Sandbox) -> None:
    r = box.run("start", FAKE_CRASH="1")
    assert r.returncode == 1 and "CUDA out of memory" in r.stderr
    assert not (box.tmp / "run" / "vllm.pid").exists()


def test_busy_port_is_refused(box: Sandbox) -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", box.port))
        s.listen()
        r = box.run("start")
    assert r.returncode == 1 and str(box.port) in r.stderr


def test_stop_never_kills_a_process_that_is_not_vllm(box: Sandbox) -> None:
    other = subprocess.Popen(["sleep", "60"])
    try:
        (box.tmp / "run").mkdir()
        (box.tmp / "run" / "vllm.pid").write_text(str(other.pid))
        assert box.run("stop").returncode == 0
        assert other.poll() is None
    finally:
        other.kill()
        other.wait()


# --- check ---------------------------------------------------------------------------------------------------------


def _guided(body: dict[str, Any]) -> str:
    props = body["response_format"]["json_schema"]["schema"]["properties"]
    return json.dumps({"value": props["value"]["enum"][0], "evidence_ids": ["ev-0001"]})


@pytest.mark.parametrize(
    ("model", "answer", "ok"),
    [
        pytest.param(MODEL, _guided, True, id="guided"),
        pytest.param(MODEL, lambda _: "The sea is blue.", False, id="prose"),
        pytest.param(MODEL, lambda _: '{"value": "sea", "evidence_ids": []}', False, id="json-but-schema-ignored"),
        pytest.param(MODEL, lambda _: "[]", False, id="not-an-object"),
        pytest.param(MODEL, lambda _: None, False, id="empty"),
        pytest.param("khac/model", _guided, False, id="wrong-model"),
    ],
)
def test_check_requires_enforced_schema(box: Sandbox, model: str, answer: Any, ok: bool) -> None:
    seen: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def _send(self, data: Any) -> None:
            seen.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(data).encode())

        def do_GET(self) -> None:
            self._send({"data": [{"id": model}]})

        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self._send({"choices": [{"message": {"content": answer(body)}}]})

        def log_message(self, *_: Any) -> None:
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        r = box.run("check", VLLM_BASE_URL=f"http://127.0.0.1:{server.server_port}/v1", VLLM_API_KEY="bi-mat")
    finally:
        server.shutdown()
        server.server_close()
    assert (r.returncode == 0) is ok, r.stdout + r.stderr
    assert set(seen) == {"Bearer bi-mat"} and "bi-mat" not in r.stdout + r.stderr


def test_check_reports_unreachable_server(box: Sandbox) -> None:
    r = box.run("check", VLLM_BASE_URL=f"http://127.0.0.1:{box.port}/v1")
    assert r.returncode == 1 and "Lỗi" in r.stderr
