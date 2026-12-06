"""Smoke test API demo MVP: đăng nhập 3 vai trò, triage 6 cụm demo, kiểm routing, quyền và hàng đợi.

    python scripts/demo_api_smoke.py --base http://localhost:8000 --password <DEMO_PASSWORD>

Cần server đang chạy (uvicorn src.main:app) và tài khoản demo (scripts/seed_demo_users.py). Thoát 0 khi mọi dòng
đúng kỳ vọng, 1 nếu có dòng sai; bảng in ra dùng luôn cho buổi demo.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any

# (cụm, nhãn, priority, route, quy tắc) — 6 ca của scripts/demo_run.py trên dev (russellmitchell, shaw)
CASES = [
    # nằm trong chuỗi tấn công 4 tactic (inc-russellmitchell-9, D2.1) nên routing quy tắc 2 đưa Tier-2
    ("cl-russellmitchell-1329", "wpscan + dirb (trong chuỗi)", "TP", "HIGH", "tier2", "high_severity"),
    ("cl-shaw-1910", "31101 không dấu vết quét", "BTP", None, "tier1", "close_suggestion"),
    ("cl-shaw-2375", "su / sudo sau quét", "TP", "CRITICAL", "tier2", "high_severity"),
    ("cl-shaw-1067", "phiên sshd", "BTP", None, "tier1", "close_suggestion"),
    ("cl-shaw-2377", "sudo lên root sau quét", "TP", "CRITICAL", "tier2", "high_severity"),
    ("cl-russellmitchell-185", "cửa sổ 60 phút không có log", "NEEDS_EVIDENCE", None, "tier2", "needs_evidence"),
]


def call(base: str, method: str, path: str, token: str | None = None, body: Any = None) -> tuple[int, Any]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"{base}/api/v1{path}", data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="http://localhost:8000")
    ap.add_argument("--password", default=os.getenv("DEMO_PASSWORD"))
    a = ap.parse_args(argv)
    if not a.password:
        ap.error("cần --password hoặc biến DEMO_PASSWORD")

    tokens = {}
    for role in ("tier1", "tier2", "admin"):
        status, body = call(a.base, "POST", "/auth/login", body={"email": f"{role}@alertsense.local", "password": a.password})
        if status != 200:
            print(f"đăng nhập {role} thất bại: {status} {body}", file=sys.stderr)
            return 1
        tokens[role] = body["access_token"]

    failures = 0
    print(f"{'Cụm':<25} {'Ca':<30} {'Verdict':<15} {'Priority':<9} {'Route':<6} {'Quy tắc':<17} Kết quả")
    for cluster_id, label, exp_label, exp_priority, exp_route, exp_rule in CASES:
        status, body = call(a.base, "POST", f"/triage/{cluster_id}", tokens["tier2"])
        if status != 200:
            print(f"{cluster_id:<25} {label:<30} HTTP {status}: {body}")
            failures += 1
            continue
        v, r = body["verdict"], body["routing"]
        got = (v["label"], v["priority"], r["route"], r["rule_applied"])
        ok = got == (exp_label, exp_priority, exp_route, exp_rule)
        failures += not ok
        print(f"{cluster_id:<25} {label:<30} {got[0]:<15} {str(got[1] or '-'):<9} {got[2]:<6} {got[3]:<17} "
              f"{'ok' if ok else 'SAI, kỳ vọng ' + str((exp_label, exp_priority, exp_route, exp_rule))}")  # fmt: skip

    checks = [
        ("admin không được triage (403)", call(a.base, "POST", "/triage/cl-shaw-1910", tokens["admin"])[0] == 403),
        ("không token thì 401", call(a.base, "GET", "/clusters")[0] == 401),
        ("cụm ngoài family trả 422", call(a.base, "POST", "/triage/cl-shaw-1", tokens["tier2"])[0] == 422),
    ]
    status, page = call(a.base, "GET", "/clusters?route=tier2&limit=500", tokens["tier1"])
    tier2_ids = {c["cluster_id"] for c in page["items"]} if status == 200 else set()
    expected_tier2 = {c[0] for c in CASES if c[4] == "tier2"}
    checks.append(("hàng đợi lọc route=tier2 có đủ 3 cụm Tier-2", expected_tier2 <= tier2_ids))
    print()
    for name, ok in checks:
        failures += not ok
        print(f"{'ok ' if ok else 'SAI'} {name}")
    print(f"\n{'Tất cả đúng' if not failures else f'{failures} mục sai'}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
