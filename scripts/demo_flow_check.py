"""Chạy thử kịch bản demo 3.1 (docs/demo_script_mvp.md) qua đúng các API mà giao diện gọi. Dùng trên DB SẠCH:

    python scripts/demo_flow_check.py --base http://localhost:8000 --password <DEMO_PASSWORD>

Triage sẵn mọi cụm thuộc family (như bước chuẩn bị trước giờ demo), rồi đi 7 bước: hàng đợi Tier-1, đóng một click
cl-shaw-1910, triage lại cl-russellmitchell-1329, trang sự cố, Tier-2 quyết định, audit, phản hồi analyst. Script
GHI quyết định vào DB (đóng 1910, chấp nhận 2375): chạy xong thì reset DB trước buổi demo thật. Thoát 0 khi mọi mục đúng.
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.request

_ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
_ap.add_argument("--base", default="http://localhost:8000")
_ap.add_argument("--password", required=True)
_args = _ap.parse_args()
B = _args.base.rstrip("/") + "/api/v1"
PW = _args.password
fails: list[str] = []


def call(method, path, token=None, body=None):
    req = urllib.request.Request(B + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json",
                                          **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def check(name, ok, info=""):
    print(f"  {'ok ' if ok else 'SAI'} {name}{(': ' + str(info)) if info else ''}")
    if not ok:
        fails.append(name)


def login(role):
    return call("POST", "/auth/login", body={"email": f"{role}@alertsense.local", "password": PW})[1]["access_token"]


t0 = time.perf_counter()
print("Trước giờ demo: triage sẵn mọi cụm thuộc family (tier2)")
t2 = login("tier2")
page = call("GET", "/clusters?in_family=true&limit=500", t2)[1]
todo = [c["cluster_id"] for c in page["items"] if c["latest"] is None]
start = time.perf_counter()
for cid in todo:
    st, _ = call("POST", f"/triage/{cid}", t2)
    if st != 200:
        check(f"triage {cid}", False, st)
check(f"triage sẵn {len(todo)} cụm", True, f"{time.perf_counter() - start:.1f} giây")

print("Bước 2: tier1 mở hàng đợi")
t1 = login("tier1")
items = {c["cluster_id"]: c for c in call("GET", "/clusters?in_family=true&limit=500", t1)[1]["items"]}
cfg = call("GET", "/triage/config", t1)[1]
check("có cụm family", len(items) > 0, len(items))  # v1: 53 cụm; policy v2: 89
check("chip điền slot", cfg["mode"] in ("deterministic", "llm", "llm-checked"), cfg["mode"])
c1910 = items["cl-shaw-1910"]
check("cl-shaw-1910 ở Tier-1 với nút đóng một click", c1910["queue"] == "tier1" and c1910["latest"]["close_suggestion"])

print("Bước 3: mở cl-shaw-1910, alert gốc, chuỗi điều tra, bảng luật, đóng một click")
d = call("GET", "/clusters/cl-shaw-1910", t1)[1]
al = call("GET", "/clusters/cl-shaw-1910/alerts?limit=20", t1)[1]
pol = call("GET", "/policies/web_scan", t1)[1]
led = call("GET", f"/runs/{d['latest']['run_id']}/ledger", t1)[1]
check("alert gốc có trường untrusted", "user_agent" in al["items"][0]["untrusted_fields"], f"{al['total']} alert")
# Số dòng luật đổi theo phiên bản policy (v1: R4, v2: R6): đọc từ bảng thay vì cố định.
row_no = d["verdict"]["matched_row"]
row = pol["entailment"][row_no - 1] if row_no and pol["version"] == d["verdict"]["policy_version"] else {}
check("câu hỏi + bằng chứng", len(pol["questions"]) >= 1 and len(led) >= 1, f"{len(pol['questions'])} câu, {len(led)} evidence")
check(f"dòng luật R{row_no} = BTP, cho phép đóng", d["verdict"]["label"] == "BTP" and row.get("verdict") == "BTP"
      and row.get("close_suggestion") is True, f"policy v{pol['version']}")
st, dec = call("POST", "/clusters/cl-shaw-1910/decision", t1, {"run_id": d["latest"]["run_id"], "action": "accept"})
check(f"Đóng BTP theo R{row_no}", st == 200 and dec["queue_status"] == "closed", st)

print("Bước 4: cl-russellmitchell-1329, triage lại trực tiếp")
c1329 = items["cl-russellmitchell-1329"]
check("1329 ở Tier-2 vì nằm trong chuỗi", c1329["queue"] == "tier2" and c1329["latest"]["rule_applied"] == "high_severity",
      c1329["incident_id"])
start = time.perf_counter()
st, out = call("POST", "/triage/cl-russellmitchell-1329", t1)
check("Triage lại (tier1 được chạy)", st == 200 and out["verdict"]["label"] == "TP", f"{time.perf_counter() - start:.1f} giây")
st, _ = call("POST", "/clusters/cl-russellmitchell-1329/decision", t1, {"run_id": out["run_id"], "action": "accept"})
check("Tier-1 không quyết định được cụm Tier-2", st == 403, st)

print("Bước 5: trang sự cố")
inc = call("GET", f"/incidents/{c1329['incident_id']}", t1)[1]
check("chuỗi 4 tactic", [s["tactic"] for s in inc["steps"]] == ["TA0043", "TA0001", "TA0004", "TA0007"],
      f"{inc['first_ts']} → {inc['last_ts']}")

print("Bước 6: tier2 quyết định 2375, xem 185")
t2 = login("tier2")
d2375 = call("GET", "/clusters/cl-shaw-2375", t2)[1]
check("2375 TP-CRITICAL ở Tier-2", (d2375["verdict"]["label"], d2375["verdict"]["priority"], d2375["queue"]) == ("TP", "CRITICAL", "tier2"))
st, _ = call("POST", "/clusters/cl-shaw-2375/decision", t2, {"run_id": d2375["latest"]["run_id"], "action": "accept"})
check("Tier-2 chấp nhận", st == 200, st)
d185 = call("GET", "/clusters/cl-russellmitchell-185", t2)[1]
v = d185["verdict"]
missing = v["unanswered_required"] or [k for k, f in v["fact_slots"].items() if f["value"] == "UNRESOLVED"]
check("185 NEEDS_EVIDENCE có dữ liệu còn thiếu", v["label"] == "NEEDS_EVIDENCE" and bool(missing), missing)

print("Bước 7: audit log, phản hồi analyst")
au = call("GET", "/audit?limit=200", t2)[1]
kinds = {(i["entity_type"], i["actor"]) for i in au["items"]}
check("audit có triage và quyết định của tier1, tier2",
      {("feedback", "tier1@alertsense.local"), ("feedback", "tier2@alertsense.local")} <= kinds
      and any(k[0] == "routing_decisions" for k in kinds), f"{au['total']} dòng")
stats = call("GET", "/feedback/stats", t2)[1]
check("override rate có dữ liệu", sum(r["accept"] for r in stats) == 2, stats)

print(f"\nTổng thời gian: {time.perf_counter() - t0:.1f} giây. {'TẤT CẢ ĐÚNG' if not fails else 'SAI: ' + ', '.join(fails)}")
sys.exit(1 if fails else 0)
