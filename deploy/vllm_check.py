"""Kiểm server vLLM (7.4): đúng model, trả lời được, và JSON Schema được ÉP thật (guided decoding).

Chỉ xin JSON trong prompt thì model giỏi vẫn trả JSON đúng dù server bỏ qua schema. Vì vậy prompt yêu cầu văn xuôi và
giá trị hợp lệ duy nhất là một chuỗi ngẫu nhiên chỉ có trong schema: ra đúng chuỗi đó nghĩa là schema được ép.
Chỉ dùng thư viện chuẩn để chạy được trên máy GPU không cài repo.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request
from typing import Any


class CheckError(RuntimeError):
    pass


def call(url: str, key: str | None, body: dict[str, Any] | None = None) -> Any:
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body else None, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise CheckError(f"{url}: HTTP {e.code} {e.read()[:200]!r}") from e
    except (OSError, ValueError) as e:
        raise CheckError(f"{url}: {e}") from e


def check(base_url: str, model: str, key: str | None) -> str:
    base = base_url.rstrip("/")
    try:
        served = [m["id"] for m in call(f"{base}/models", key)["data"]]
    except (KeyError, TypeError) as e:
        raise CheckError("/models trả về sai dạng") from e
    if model not in served:
        raise CheckError(f"server chạy {served}, không có {model}")
    nonce = "v_" + secrets.token_hex(6)
    schema = {
        "type": "object",
        "properties": {"value": {"type": "string", "enum": [nonce]},
                       "evidence_ids": {"type": "array", "items": {"type": "string", "enum": ["ev-0001"]}}},
        "required": ["value", "evidence_ids"],
        "additionalProperties": False,
    }  # fmt: skip
    started = time.monotonic()
    reply = call(f"{base}/chat/completions", key, {
        "model": model,
        "max_completion_tokens": 512,
        "messages": [{"role": "user", "content": "Write one short sentence about the sea."}],
        "response_format": {"type": "json_schema", "json_schema": {"name": "triage_answer", "strict": True, "schema": schema}},
        "chat_template_kwargs": {"enable_thinking": False},
    })  # fmt: skip
    seconds = time.monotonic() - started
    try:
        text = reply["choices"][0]["message"]["content"]
        data = json.loads(text)
    except (KeyError, IndexError, TypeError, ValueError) as e:
        raise CheckError("structured output KHÔNG được ép: câu trả lời không phải JSON") from e
    ids = data.get("evidence_ids") if isinstance(data, dict) else None
    if (not isinstance(data, dict) or set(data) != {"value", "evidence_ids"} or data["value"] != nonce
            or not isinstance(ids, list) or any(i != "ev-0001" for i in ids)):  # fmt: skip
        raise CheckError("structured output KHÔNG được ép: JSON không theo schema")
    return f"OK: {model}, structured output được ép, {seconds:.1f}s"


def main() -> int:
    try:
        print(check(os.environ["VLLM_BASE_URL"], os.environ["VLLM_MODEL"], os.environ.get("VLLM_API_KEY")))
    except CheckError as e:
        print(f"Lỗi: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
