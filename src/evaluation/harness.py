"""Eval harness v0 (B1.8): chạy một cấu hình trên một tập, so với nhãn người gán, ghi score.md.

    python -m src.evaluation run --config D --split dev        # pipeline family (C hoặc D) + routing
    python -m src.evaluation run --config D --split dev --scope all   # mọi cụm: family + nhánh ngoài family (#124)
    python -m src.evaluation run --config R --split dev        # baseline R: nhãn đa số của rule trên dev
    python -m src.evaluation run --config A --split dev --verdicts result/baseline-A/<run_id>   # chấm verdict A có sẵn

Kết quả: `result/<config>-<split>@<git sha>/score.md` + `predictions.jsonl`. Metric theo đặc tả MVP 10.2 / 10.3:
báo cáo theo cụm (không theo alert), NEEDS_EVIDENCE là "chuyển cho người" (không phải FN) nhưng báo riêng, liệt kê
từng ca FN. Phạm vi mặc định (`--scope family`): cụm thuộc family có policy. `--scope all` cho C, D chạy mọi cụm của
tập (cụm ngoài family đi nhánh template / Classifier của #124; cụm suppression đóng thẳng, không qua pipeline) và báo
hai bảng: cụm thuộc family (so được với lần chạy cũ) và mọi cụm. R báo thêm trên toàn tập.

Chống leakage: v0 chỉ chạy dev. Validation cần nhãn gán mù (D1.6) và chỉ để đo, không chỉnh policy; test chỉ cho eval
cuối với cấu hình đã đóng băng (chưa mở trong harness này).
"""

from __future__ import annotations

import csv
import dataclasses
import hashlib
import json
import math
import os
import re
import subprocess
import time
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from src.evaluation import trace_stats

# val: nhãn gán mù của Dương (task 1.6, 75 cụm mẫu) sau phân xử 28/11 (labels/val/final.csv); sheet_C20.csv chỉ để đo kappa.
# test: nhãn đã phân xử (task 1.8), chỉ có trên máy chạy eval cuối (.gitignore), không lên main.
LABELS_PATH = {"dev": Path("labels/dev/l1.csv"), "val": Path("labels/val/final.csv"), "test": Path("labels/test/final.csv")}
LABEL_NAME = {"dev": "nhãn L1", "val": "nhãn validation đã phân xử", "test": "nhãn test đã phân xử (1.8)"}
# Khóa tập test (PROJECT_CONTEXT, MVP 10.3): không chạy eval trên test trước 09/12; từ ngày đó mỗi cấu hình chạy đúng một
# lần cho eval cuối, nên vẫn phải bật --allow-test có chủ đích.
TEST_OPENS = date(2026, 12, 9)
# Mở sớm có chủ đích (quyết định 28/11, demo mentor): đặt biến này kèm --allow-test để chạy test MỘT lần trên commit đã gắn
# tag; sau đó không chỉnh policy / prompt theo kết quả test.
EARLY_TEST_ENV = "ALERTSENSE_EARLY_TEST"


def _today() -> date:
    return date.today()


def check_split_allowed(split: str, *, allow_test: bool = False) -> None:
    """Gọi trước khi đọc bất cứ dữ liệu nào của tập (nhãn, cụm, alert)."""
    if split != "test":
        return
    if _today() < TEST_OPENS and not (allow_test and os.environ.get(EARLY_TEST_ENV) == "1"):
        raise SystemExit(
            f"tập test bị khóa tới {TEST_OPENS:%d/%m/%Y} (chống leakage, PROJECT_CONTEXT: không chạy eval trên test "
            f"trước 09/12; hôm nay {_today():%d/%m/%Y}). Dùng --split dev hoặc --split val."
        )
    if not allow_test:
        raise SystemExit(
            "--split test cần thêm --allow-test: test chỉ chạy một lần mỗi cấu hình cho eval cuối, với cấu hình đã "
            "đóng băng (MVP 10.3)"
        )


def check_clusters_file(clusters_path: Path, split: str) -> None:
    """Chặn --clusters trỏ sang file của tập khác (nhất là test) cho mọi cấu hình A / R / C / D.

    check_split_allowed chỉ xét tên tập trong lệnh; `--split dev --clusters clusters/test.jsonl` vẫn lọt tới
    sample_note, _family_cluster_ids, predict_from_verdicts. Hàm này gọi trước khi đọc nhãn hay cụm:
    tên file "test" bị từ chối khi chưa mở file; sau đó mỗi cụm phải có trường `split` (contracts/cluster.json) đúng
    tập đang chạy. Dừng ở cụm lệch đầu tiên và chỉ báo số dòng + tên tập, không in nội dung cụm.
    """
    if split != "test" and "test" in {clusters_path.stem, clusters_path.parent.name}:
        raise SystemExit(f"--clusters {clusters_path} là file của tập test, không dùng được với --split {split}")
    if not clusters_path.exists():
        raise SystemExit(f"không thấy file cụm {clusters_path}")
    with clusters_path.open(encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            found = json.loads(line).get("split")
            if found != split:
                raise SystemExit(
                    f"{clusters_path}:{n}: cụm thuộc tập {found!r}, không phải {split!r}. --clusters phải là file cụm "
                    f"của đúng tập đang chạy (chống leakage: không trộn dev / val / test)"
                )


CONFIGS =("A", "C", "D", "R")
SCOPES = ("family", "all")
SUPPRESSION_ROUTE = "suppression"  # chỉ dùng trong harness: cụm AUTO_BENIGN_CANDIDATE (task 3.3) không qua pipeline
PRED_LABELS = ("TP", "FP", "BTP", "NEEDS_EVIDENCE")

# docs/label_definitions.md mục 2: priority suy từ bước tấn công (mức cao nhất của các bước trong cụm).
STEP_PRIORITY = {
    "webshell_cmd": "CRITICAL", "crack_passwords": "CRITICAL", "attacker_change_user": "CRITICAL",
    "escalated_sudo": "CRITICAL", "escalated_sudo_command": "CRITICAL", "service_stop": "CRITICAL",
    "dnsteal": "CRITICAL", "reverse_shell": "CRITICAL",
    "wpscan": "HIGH", "dirb": "HIGH", "online_cracking": "HIGH",
    "service_scan": "LOW", "dns_scan": "LOW",
}  # fmt: skip
PRIORITY_RANK = {"LOW": 1, "HIGH": 2, "CRITICAL": 3}


@dataclass(frozen=True)
class Truth:
    cluster_id: str
    rule_id: str
    label: str  # MALICIOUS | BENIGN | UNCERTAIN
    steps: tuple[str, ...]

    @property
    def priority(self) -> str | None:
        ranks = [STEP_PRIORITY[s] for s in self.steps if s in STEP_PRIORITY]
        return max(ranks, key=PRIORITY_RANK.__getitem__) if ranks else None


@dataclass
class Prediction:
    cluster_id: str
    rule_id: str
    label: str  # TP | FP | BTP | NEEDS_EVIDENCE
    priority: str | None = None
    close_suggestion: bool = False
    route: str | None = None
    rule_applied: str | None = None
    verifier: str | None = None
    downgraded_from: str | None = None  # D: nhãn trước khi Verifier fail hạ xuống NEEDS_EVIDENCE (R11)
    family: str | None = None
    # Chỉ có nghĩa với cụm ngoài family đi pipeline: có template đã duyệt (Classifier chạy được) hay không.
    # None với cụm thuộc family, cụm suppression (đóng thẳng) và mọi dự đoán của A, R.
    has_template: bool | None = None
    slots: dict[str, str] = field(default_factory=dict)
    # Vận hành (MVP 10.2): lấy từ Verdict. None khi cấu hình không chạy pipeline (R) nên không đo được.
    latency_ms: int | None = None
    cost_usd: float | None = None
    alert_count: int | None = None  # số alert gốc của cụm (sau pre-triage), mẫu số của USD / 1.000 alert
    # NEEDS_EVIDENCE (C, D): lý do (`ne_reason.code`, R36), tầng ưu tiên (R40) và mốc kết luận lại (R43). None khi không phải NE.
    ne_code: str | None = None
    attention: str | None = None
    retriage_after: str | None = None


def load_truth(split: str) -> dict[str, Truth]:
    path = LABELS_PATH.get(split)
    if path is None or not path.exists():
        raise SystemExit(
            f"chưa có nhãn cho tập {split!r}: dev đọc {LABELS_PATH['dev']}, val đọc {LABELS_PATH['val']}; test chỉ có nhãn "
            "sau phân xử (task 1.8), cho eval cuối"
        )
    with path.open(encoding="utf-8-sig") as f:
        return {
            r["cluster_id"]: Truth(r["cluster_id"], r["rule_id"], r["primary_label"],
                                   _steps(r["attack_steps"]))
            for r in csv.DictReader(f)
        }  # fmt: skip


def _steps(cell: str) -> tuple[str, ...]:
    """Ô attack_steps: L1 dev ngăn bằng `|`, sheet gán tay (val) ngăn bằng `; `."""
    return tuple(s.strip() for s in re.split(r"[|;]", cell or "") if s.strip())


# --- Dự đoán theo cấu hình --------------------------------------------------------------------


def suppressed_prediction(cluster: Mapping[str, Any]) -> Prediction:
    """Cụm pre-triage ghi AUTO_BENIGN_CANDIDATE (task 3.3): đóng thẳng là FP, không gọi pipeline / LLM.

    Đếm như một lần gợi ý đóng, nên cụm tấn công lọt vào suppression hiện ra ở dòng FN, không bị giấu."""
    return Prediction(
        cluster_id=cluster["cluster_id"],
        rule_id=cluster["key"]["rule_id"],
        label="FP",
        close_suggestion=True,
        route=SUPPRESSION_ROUTE,
        rule_applied=SUPPRESSION_ROUTE,
        latency_ms=0,
        cost_usd=0.0,
        alert_count=cluster.get("alert_count"),
    )


CLASSIFIER_MODES = ("auto", "on", "off")


def classifier_llm_for(mode: str, provider: str, extractor: Any) -> Any:
    """LLM truyền cho `build_environment(classifier_llm=...)` theo cờ `--classifier` / `TRIAGE_CLASSIFIER`; None = để `build_environment`
    tự quyết (dùng LLM của bộ trích nếu có). Chế độ "off" không đi qua đây: `predict_pipeline` gỡ LLM khỏi môi trường.

    "auto": None (hành vi cũ). "on": LLM của bộ trích nếu có sẵn (eval không dựng hai client), không thì LLM của `provider`.
    Chế độ lạ là lỗi, không đoán."""
    if mode not in CLASSIFIER_MODES:
        raise SystemExit(f"--classifier {mode!r} không hợp lệ (có {CLASSIFIER_MODES})")
    if mode != "on":
        return None
    if extractor is not None and getattr(extractor, "llm", None) is not None:
        return extractor.llm
    from src.agents.triage.llm_clients import make_json_llm

    return make_json_llm(provider)


class _CountingClassifierLLM:
    """Bọc LLM của Classifier để eval đếm lời gọi, lỗi, chi phí và thời gian, kể cả khi bộ trích tất định (lúc đó `extractor.json` không có số nào,
    góp ý của Quân ở PR #198). Mọi thuộc tính khác (provider, model, giá...) chuyển cho client thật. Bộ trích LLM giữ tham chiếu riêng tới client
    thật nên lời gọi của nó không bị đếm vào đây."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.calls = self.failed_calls = 0
        self.cost_usd = self.seconds = 0.0

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    def __call__(self, system: str, user: str, schema: Any) -> Any:
        from src.agents.triage.llm_clients import reply_cost

        self.calls += 1
        started = time.monotonic()
        try:
            reply = self.inner(system, user, schema)
        except Exception:
            self.failed_calls += 1
            raise
        finally:
            self.seconds += time.monotonic() - started
        self.cost_usd += reply_cost(reply, self.inner)
        return reply

    def stats(self) -> dict[str, Any]:
        return {"calls": self.calls, "failed_calls": self.failed_calls, "cost_usd": round(self.cost_usd, 6), "seconds": round(self.seconds, 1)}


def cmdb_info(cmdb: Any) -> dict[str, Any]:
    """Đường dẫn, số bản ghi và sha256 của danh sách host CMDB mà lần chạy dùng (None khi không có file)."""
    from src.agents.triage.environment import CMDB_HOSTS_ENV, DEFAULT_CMDB_HOSTS

    path = Path(os.getenv(CMDB_HOSTS_ENV) or DEFAULT_CMDB_HOSTS)
    digest = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
    return {"path": path.as_posix(), "records": len(getattr(cmdb, "records", None) or ()), "sha256": digest}


def predict_pipeline(
    config: str, split: str, clusters_path: Path, norm_dir: Path, out_dir: Path, *,
    allow_test: bool = False, scope: str = "family", only_ids: set[str] | None = None, classifier: str | None = None,
) -> list[Prediction]:
    """C / D: pipeline trên cụm thuộc family (`scope="family"`) hoặc mọi cụm (`"all"`), rồi routing C1.4."""
    from dotenv import load_dotenv

    from src.agents.triage.environment import build_environment, make_cmdb
    from src.agents.triage.pipeline import run_clusters
    from src.agents.triage.policy import select_family
    from src.agents.triage.templates import select_template
    from src.routing.engine import build_context, route
    from src.tools.opensearch_store import open_alert_store

    load_dotenv()
    from src.agents.triage.llm_facts import build_fact_extractor
    from src.config import get_settings

    store = open_alert_store(norm_dir, clusters_path, allow_test=allow_test)  # ALERTSENSE_ALERT_STORE=file | opensearch
    store.preload()
    # Bộ điền slot theo TRIAGE_EXTRACTOR / TRIAGE_PROVIDER như API (mặc định tất định). Với provider `local` (vLLM tự host)
    # eval không gọi API ngoài. Ghi lại cấu hình vào extractor.json để báo cáo biết số đo thuộc model nào.
    settings = get_settings()
    extractor = build_fact_extractor(settings.triage_extractor, settings.triage_provider)
    classifier_mode = classifier or settings.triage_classifier
    classifier_llm = classifier_llm_for(classifier_mode, settings.triage_provider, extractor)
    cmdb = make_cmdb()
    env = build_environment(store, cmdb=cmdb, norm_dir=norm_dir,
                            fact_extractor=extractor, classifier_llm=classifier_llm)
    if classifier_mode == "off":  # tắt hẳn, kể cả khi bộ trích LLM đã bật (build_environment cho Classifier dùng chung LLM đó)
        env = dataclasses.replace(env, classifier_llm=None)
    counter = None
    if env.classifier_llm is not None:
        counter = _CountingClassifierLLM(env.classifier_llm)
        env = dataclasses.replace(env, classifier_llm=counter)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "extractor.json").write_text(json.dumps({
        "mode": settings.triage_extractor,
        "provider": settings.triage_provider if extractor else None,
        "model": getattr(getattr(extractor, "llm", None), "model", None),
        # Classifier ngoài family: chế độ, có LLM hay không, và model nào. Bản extractor.json cũ không có khóa này (chạy trước PR này): Classifier
        # khi đó dùng chung LLM của bộ trích nếu có, tức hành vi `auto`.
        "classifier": {
            "mode": classifier_mode,
            "enabled": env.classifier_llm is not None,
            "provider": getattr(env.classifier_llm, "provider", None),
            "model": getattr(env.classifier_llm, "model", None),
        },
        # Danh sách host CMDB không commit (data/private): ghi để `compare` thấy hai lần chạy khác CMDB (review #194).
        "cmdb": cmdb_info(cmdb),
    }, ensure_ascii=False), encoding="utf-8")
    from src.correlation.engine import correlate

    incidents = correlate([store.cluster(c) for c in store.cluster_ids()], store.alerts_in_cluster).by_cluster()
    # only_ids (--labelled-only): chỉ chạy pipeline cho cụm có nhãn; kho alert, sự cố và suppression vẫn tính trên CẢ tập
    # nên dữ kiện của từng cụm không đổi, chỉ bớt cụm không vào mẫu số (val / test chỉ gán nhãn một mẫu).
    all_ids = [c for c in store.cluster_ids() if only_ids is None or c in only_ids]
    if scope == "family":
        in_scope = [cid for cid in all_ids if select_family(store.cluster(cid), env.policies)]
        suppressed: list[Prediction] = []
    else:
        ids = all_ids
        suppressed = [suppressed_prediction(store.cluster(c)) for c in ids if store.cluster(c).get("suppression")]
        done = {p.cluster_id for p in suppressed}
        in_scope = [c for c in ids if c not in done]
    predictions = list(suppressed)
    # Mọi cụm đều bị suppression đóng thẳng: không gọi pipeline (run_clusters từ chối danh sách rỗng), vẫn chấm được.
    started = time.monotonic()
    try:
        verdicts = run_clusters(in_scope, env, config=config, out_dir=out_dir / "run").verdicts if in_scope else []
    finally:  # LLM lỗi không phục hồi được (ClassifierError) thì lần chạy dừng, nhưng số lời gọi và chi phí ĐÃ tốn vẫn phải được ghi
        if counter is not None:
            info = json.loads((out_dir / "extractor.json").read_text(encoding="utf-8"))
            info["classifier"].update(counter.stats())
            (out_dir / "extractor.json").write_text(json.dumps(info, ensure_ascii=False), encoding="utf-8")
    if extractor is not None:  # thống kê gọi LLM để báo cáo độ tin cậy / độ trễ của model
        info = json.loads((out_dir / "extractor.json").read_text(encoding="utf-8"))
        st = extractor.stats
        info.update(llm_calls=st.calls, failed_calls=st.failed_calls, disagreements=st.disagreement_count,
                    cost_usd=round(st.cost_usd, 6), seconds=round(time.monotonic() - started, 1))
        (out_dir / "extractor.json").write_text(json.dumps(info, ensure_ascii=False), encoding="utf-8")
    for verdict in verdicts:
        cluster = store.cluster(verdict["cluster_id"])
        policy = env.policies.get(verdict["family"]) if verdict.get("family") else None  # ngoài family: không policy
        incident = incidents.get(cluster["cluster_id"])
        context = build_context(
            store.alerts_in_cluster(cluster["cluster_id"]),
            incident_tactics=incident.tactics if incident else (),
            policy=policy,
        )
        decision = route(verdict, context)
        predictions.append(
            Prediction(
                cluster_id=verdict["cluster_id"],
                rule_id=cluster["key"]["rule_id"],
                label=verdict["label"],
                priority=verdict["priority"],
                close_suggestion=decision.close_suggestion,
                route=str(decision.route),
                rule_applied=str(decision.rule_applied),
                verifier=verdict["verifier"],
                downgraded_from=verdict.get("downgraded_from"),
                family=verdict["family"],
                has_template=None if policy else select_template(cluster, env.templates) is not None,
                slots={k: v["value"] for k, v in (verdict.get("fact_slots") or {}).items()},
                latency_ms=verdict.get("latency_ms"),
                cost_usd=verdict.get("cost_usd"),
                alert_count=cluster.get("alert_count"),
                ne_code=(verdict.get("ne_reason") or {}).get("code"),
                attention=(verdict.get("ne_reason") or {}).get("attention"),
                retriage_after=(verdict.get("ne_reason") or {}).get("retriage_after"),
            )
        )
    return predictions


def read_clusters(path: Path) -> dict[str, dict[str, Any]]:
    with path.open(encoding="utf-8") as f:
        return {c["cluster_id"]: c for c in map(json.loads, f) if c}


def predict_from_verdicts(verdicts_path: Path, clusters_path: Path, split: str) -> tuple[list[Prediction], dict]:
    """A: đọc verdict do baseline A ghi (`python -m src.agents.triage.baselines.direct`), không gọi LLM.

    `verdicts_path` là thư mục kết quả của lần chạy A (có `verdicts.jsonl`, `run.json`) hoặc chính file
    `verdicts.jsonl`. A luôn ghi `close_suggestion_allowed = false` (D1, không có Verifier), nên để so với R / C / D
    harness coi nhãn FP / BTP của A là "sẽ đóng nếu tin A": đúng câu hỏi "sao không dùng thẳng LLM?" (MVP 10.1)."""
    path = verdicts_path / "verdicts.jsonl" if verdicts_path.is_dir() else verdicts_path
    if not path.exists():
        raise SystemExit(f"không thấy {path}: chạy baseline A trước (python -m src.agents.triage.baselines.direct)")
    run_path = path.parent / "run.json"
    if not run_path.exists():
        # Không có run.json thì không kiểm được cấu hình và tập: thà dừng còn hơn chấm nhầm verdict của tập khác.
        raise SystemExit(f"không thấy {run_path}: cần run.json của lần chạy A (cùng thư mục với verdicts.jsonl)")
    run_info = json.loads(run_path.read_text(encoding="utf-8"))
    if run_info.get("config") != "A":
        raise SystemExit(f"{run_path}: config {run_info.get('config')!r}, không phải A")
    if run_info.get("split") != split:
        raise SystemExit(f"{run_path}: verdict của tập {run_info.get('split')!r}, đang chấm tập {split!r}")
    clusters = read_clusters(clusters_path)
    predictions = []
    seen: set[str] = set()
    with path.open(encoding="utf-8") as f:
        for verdict in map(json.loads, f):
            if verdict["cluster_id"] in seen:
                raise SystemExit(f"{verdict['cluster_id']} có hơn một verdict trong {path}: cụm bị đếm đôi")
            seen.add(verdict["cluster_id"])
            cluster = clusters.get(verdict["cluster_id"])
            if cluster is None:
                raise SystemExit(f"{verdict['cluster_id']} không có trong {clusters_path}: verdict và cụm lệch tập")
            predictions.append(
                Prediction(
                    cluster_id=verdict["cluster_id"],
                    rule_id=cluster["key"]["rule_id"],
                    label=verdict["label"],
                    priority=verdict["priority"],
                    close_suggestion=verdict["label"] in ("FP", "BTP"),
                    verifier=verdict.get("verifier"),
                    latency_ms=verdict.get("latency_ms"),
                    cost_usd=verdict.get("cost_usd"),
                    alert_count=cluster.get("alert_count"),
                )
            )
    return predictions, run_info


def predict_rule_majority(truth: Mapping[str, Truth], train: Mapping[str, Truth] | None = None) -> list[Prediction]:
    """R: nhãn chiếm đa số của rule trên dev (MVP 10.1). MALICIOUS → TP, BENIGN → BTP (gợi ý đóng).

    `train` là nhãn dùng để đếm đa số (val, test: truyền nhãn dev); bỏ trống thì đếm trên chính `truth` (chấm trong
    mẫu). Rule không có trên `train` đoán BENIGN."""
    votes: dict[str, Counter] = defaultdict(Counter)
    for t in (truth if train is None else train).values():
        if t.label in ("MALICIOUS", "BENIGN"):
            votes[t.rule_id][t.label] += 1
    majority = {rule: c.most_common(1)[0][0] for rule, c in votes.items()}
    predictions = []
    for t in truth.values():
        guess = majority.get(t.rule_id, "BENIGN")
        label = "TP" if guess == "MALICIOUS" else "BTP"
        predictions.append(Prediction(t.cluster_id, t.rule_id, label, close_suggestion=label == "BTP"))
    return predictions


# --- Metric ------------------------------------------------------------------------------------


def _ratio(num: int, den: int) -> str:
    return f"{num}/{den} ({num / den:.1%})" if den else f"{num}/0 (—)"


def _rate(num: int, den: int) -> str:
    """Tỉ lệ 4.7b: mẫu số 0 ghi N/A (không có gì để đo), không ghi 0%."""
    return f"{num}/{den} ({num / den:.1%})" if den else "N/A (mẫu số 0)"


def percentile(values: Sequence[float], q: float) -> float | None:
    """Phân vị theo hạng gần nhất (nearest-rank): giá trị thứ ceil(q·n) sau khi sắp tăng dần. Luôn là một giá trị
    đo được thật (không nội suy), dễ kiểm tay: p95 của 20 cụm là cụm chậm thứ 19. Rỗng thì None."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(round(q * len(ordered), 9)))  # round: tránh 0,95·20 = 19,000…01 thành hạng 20
    return ordered[rank - 1]


def operations(predictions: Sequence[Prediction]) -> dict[str, Any]:
    """Latency p50 / p95 mỗi cụm và chi phí LLM (MVP 10.2, nhóm Vận hành). Tính trên mọi cụm đã chạy, kể cả cụm
    UNCERTAIN / thiếu nhãn: đây là chi phí vận hành, không phụ thuộc nhãn đúng sai."""
    latencies = [p.latency_ms for p in predictions if p.latency_ms is not None]
    costed = [p for p in predictions if p.cost_usd is not None]
    cost = sum(p.cost_usd for p in costed)
    alerts = sum(p.alert_count or 0 for p in costed)
    return {
        "measured": len(latencies),
        "latency_p50_ms": percentile(latencies, 0.50),
        "latency_p95_ms": percentile(latencies, 0.95),
        "cost_usd": cost if costed else None,
        "alerts": alerts,
        "usd_per_1k_alerts": cost / alerts * 1000 if costed and alerts else None,
    }


# Verdict nào được tính là "dự đoán lớp này". NEEDS_EVIDENCE không thuộc lớp nào (chuyển cho người, MVP 10.3).
PREDICTED_AS = {"MALICIOUS": ("TP",), "BENIGN": ("FP", "BTP")}


def class_metrics(known: Sequence[tuple[Prediction, Truth]]) -> dict[str, dict[str, Any]]:
    """Precision / recall / F1 theo lớp (MVP 10.2). Nhãn L1 dev chỉ có MALICIOUS / BENIGN, chưa có nhãn phụ FP / BTP,
    nên tính trên 2 lớp; NEEDS_EVIDENCE làm giảm recall của cả hai lớp nhưng không vào mẫu số precision."""
    out = {}
    for cls, predicted in PREDICTED_AS.items():
        hit = sum(p.label in predicted and t.label == cls for p, t in known)
        n_pred = sum(p.label in predicted for p, _ in known)
        n_true = sum(t.label == cls for _, t in known)
        precision = hit / n_pred if n_pred else None
        recall = hit / n_true if n_true else None
        # Có đủ precision và recall thì F1 xác định, kể cả khi bằng 0 (ví dụ không đoán trúng cụm nào): hiện 0%, không "—".
        if precision is None or recall is None:
            f1 = None
        else:
            f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        out[cls] = {"hit": hit, "predicted": n_pred, "true": n_true, "precision": precision, "recall": recall, "f1": f1}
    return out


@dataclass
class RuleRow:
    rule_id: str
    malicious: int = 0
    benign: int = 0
    tp: int = 0  # cụm tấn công ra TP
    fn: int = 0  # cụm tấn công ra FP / BTP
    needs_evidence: int = 0
    closes: int = 0  # cụm benign được gợi ý đóng
    false_alarm: int = 0  # cụm benign ra TP

    @property
    def clusters(self) -> int:
        return self.malicious + self.benign

    @property
    def mixed(self) -> bool:
        """Rule có cả cụm tấn công lẫn benign: nhóm R đoán kém nhất, nơi agent phải thật sự điều tra (MVP 10.1)."""
        return self.malicious > 0 and self.benign > 0


def by_rule(known: Sequence[tuple[Prediction, Truth]]) -> list[RuleRow]:
    rows: dict[str, RuleRow] = {}
    for p, t in known:
        row = rows.setdefault(p.rule_id, RuleRow(p.rule_id))
        if t.label == "MALICIOUS":
            row.malicious += 1
            row.tp += p.label == "TP"
            row.fn += p.label in ("FP", "BTP")
        else:
            row.benign += 1
            row.closes += p.close_suggestion
            row.false_alarm += p.label == "TP"
        row.needs_evidence += p.label == "NEEDS_EVIDENCE"
    return sorted(rows.values(), key=lambda r: (-r.clusters, r.rule_id))


def _downgraded(counts: Mapping[str, int]) -> str:
    """Ví dụ "3 (TP 1, BTP 2)"; không có thì "0"."""
    total = sum(counts.values())
    return f"{total} ({', '.join(f'{k} {v}' for k, v in sorted(counts.items()))})" if total else "0"


def _pct(value: float | None) -> str:
    return "—" if value is None else f"{value:.1%}"


def _seconds(ms: float | None) -> str:
    """Dưới 1 giây hiện mili-giây (pipeline tất định chạy vài ms / cụm, "0.00 s" sẽ che mất số)."""
    if ms is None:
        return "—"
    return f"{ms:.0f} ms" if ms < 1000 else f"{ms / 1000:.2f} s"


def _usd(value: float | None) -> str:
    return "—" if value is None else f"${value:.4f}"


def needs_evidence_detail(predictions: Sequence[Prediction], truth: Mapping[str, Truth]) -> dict[str, Any] | None:
    """NEEDS_EVIDENCE theo lý do (R36), tầng ưu tiên (R40) và mốc kết luận lại (R43), trên MỌI cụm đã chạy (khối lượng việc của
    analyst không phụ thuộc nhãn) và trên cụm có nhãn. None khi lần chạy không có `ne_reason` (A, R, kết quả cũ)."""
    ne = [p for p in predictions if p.label == "NEEDS_EVIDENCE"]
    if not any(p.ne_code for p in ne):
        return None
    labelled = [p for p in ne if p.cluster_id in truth and truth[p.cluster_id].label in ("MALICIOUS", "BENIGN")]
    return {
        "total": len(ne),
        "labelled": len(labelled),
        "codes": Counter(p.ne_code or "—" for p in ne),
        "codes_labelled": Counter(p.ne_code or "—" for p in labelled),
        "attention": Counter(p.attention or "—" for p in ne),
        "attention_labelled": Counter(p.attention or "—" for p in labelled),
        "retriage": sum(bool(p.retriage_after) for p in ne),
        # An toàn của tầng ROUTINE: cụm tấn công có nhãn mà bị xếp xem sau.
        "malicious_routine": sum(p.attention == "ROUTINE" and truth[p.cluster_id].label == "MALICIOUS" for p in labelled),
    }


def score(predictions: Sequence[Prediction], truth: Mapping[str, Truth]) -> dict[str, Any]:
    pairs = [(p, truth[p.cluster_id]) for p in predictions if p.cluster_id in truth]
    known = [(p, t) for p, t in pairs if t.label in ("MALICIOUS", "BENIGN")]
    mal = [(p, t) for p, t in known if t.label == "MALICIOUS"]
    ben = [(p, t) for p, t in known if t.label == "BENIGN"]
    confusion = {lab: Counter(p.label for p, t in known if t.label == lab) for lab in ("MALICIOUS", "BENIGN")}
    fn = [(p, t) for p, t in mal if p.label in ("FP", "BTP")]
    closed = [(p, t) for p, t in known if p.label in ("FP", "BTP")]
    closes = [(p, t) for p, t in known if p.close_suggestion]
    tp_pairs = [(p, t) for p, t in mal if p.label == "TP" and p.priority and t.priority]
    # Cụm của tập không có verdict ở phạm vi này (C, D chỉ triage cụm thuộc family; A có thể chạy mẫu). Các metric ở
    # trên chỉ tính cụm có verdict, nên phải báo số cụm tấn công chưa xét để "FN 0" không bị đọc thành "đã xét hết".
    predicted_ids = {p.cluster_id for p in predictions}
    all_mal = [cid for cid, t in truth.items() if t.label == "MALICIOUS"]
    return {
        "clusters": len(pairs),
        "uncertain_or_unlabelled": len(pairs) - len(known),
        "malicious": len(mal),
        "benign": len(ben),
        "confusion": {k: dict(v) for k, v in confusion.items()},
        "recall_tp": (sum(p.label == "TP" for p, _ in mal), len(mal)),
        "not_missed": (sum(p.label in ("TP", "NEEDS_EVIDENCE") for p, _ in mal), len(mal)),
        "untriaged_malicious": (sum(cid not in predicted_ids for cid in all_mal), len(all_mal)),
        "fn": [(p, t) for p, t in fn],
        # 4.7b: hai tỉ lệ của cùng một lỗi (cụm tấn công bị kết luận lành tính), nhìn từ hai phía. Mẫu số 0 → N/A.
        "malicious_closed": (len(fn), len(mal)),
        "malicious_in_closed": (sum(t.label == "MALICIOUS" for _, t in closed), len(closed)),
        "fp_reduction": (sum(p.close_suggestion for p, _ in ben), len(ben)),
        "close_precision": (sum(t.label == "BENIGN" for _, t in closes), len(closes)),
        # Gợi ý đóng trên cụm UNCERTAIN không vào độ chính xác lẫn FN; báo riêng thay vì lặng lẽ bỏ.
        "uncertain_closes": sum(p.close_suggestion for p, t in pairs if t.label == "UNCERTAIN"),
        "needs_evidence": (sum(p.label == "NEEDS_EVIDENCE" for p, _ in known), len(known)),
        "false_alarm": (sum(p.label == "TP" for p, _ in ben), len(ben)),
        # Trung thực ở mức verdict: verdict chỉ lưu pass / fail, không lưu từng trích dẫn sai. Mẫu số là verdict có
        # chạy Verifier (C, D); A, R ghi skipped / None nên 0/0. D hạ verdict fail xuống NEEDS_EVIDENCE nên báo thêm.
        "verifier_fail": (sum(p.verifier == "fail" for p, _ in pairs),
                          sum(p.verifier in ("pass", "fail") for p, _ in pairs)),
        "downgraded": dict(Counter(p.downgraded_from for p, _ in pairs if p.downgraded_from)),
        # MVP 10.3: tầng dnsteal báo riêng như ca kiểm thử bắt buộc, liệt kê từng cụm.
        "dnsteal": [(p, t) for p, t in pairs if "dnsteal" in t.steps],
        # Đếm từ nhãn của cả tập, không chỉ từ cụm có verdict: cụm dnsteal mang rule 86601 / 5706, nằm ngoài family nên
        # C, D không chạy tới. Không tách riêng thì validation sẽ in "không có dnsteal" trong khi thật ra là chưa chạy.
        "dnsteal_untriaged": sorted(
            (t for cid, t in truth.items() if "dnsteal" in t.steps and cid not in predicted_ids),
            key=lambda t: t.cluster_id,
        ),
        "priority_match": (sum(p.priority == t.priority for p, t in tp_pairs), len(tp_pairs)),
        "critical_to_low": sum(t.priority == "CRITICAL" and p.priority == "LOW" for p, t in tp_pairs),
        "routing": dict(Counter(p.rule_applied for p, _ in pairs if p.rule_applied)),
        "needs_evidence_detail": needs_evidence_detail(predictions, truth),
        "operations": operations(predictions),
        "classes": class_metrics(known),
        "rules": by_rule(known),
    }


R_DEV_NOTE = (
    "> **R học trên dev:** nhãn đa số của mỗi rule đếm trên nhãn L1 dev rồi áp lên tập này (MVP 10.1); rule không có "
    "trên dev đoán BENIGN. So được với C, D trên cùng tập."
)
R_IN_SAMPLE_NOTE = (
    "> **R chấm trong mẫu:** nhãn đa số của mỗi rule lấy từ chính nhãn L1 của tập này rồi chấm lại trên tập đó, nên đây "
    "là cận trên thuận lợi cho R. Chỉ so R-dev với D-dev (cả hai tune trên dev, cùng lạc quan); không so R-dev với D-val."
)


def a_note(run_info: Mapping[str, Any]) -> str:
    return (
        f"> **A đọc từ verdict đã có** (run `{run_info.get('run_id', '?')}`, model `{run_info.get('model', '?')}`, "
        f"code A @ `{run_info.get('git_sha', '?')}`); harness không gọi LLM. A không bao giờ được gợi ý đóng thật "
        "(không có Verifier); \"gợi ý đóng\" ở đây là nhãn FP / BTP của A, tức là nếu tin thẳng LLM."
    )


def render(
    config: str, split: str, sha: str, scope: str, s: Mapping[str, Any], seconds: float, note: str | None = None
) -> str:
    c = s["confusion"]
    ops = s["operations"]
    lines = [
        f"# Eval {config} trên {split} @ {sha}",
        "",
        f"Phạm vi: {scope}. {s['clusters']} cụm ({s['malicious']} MALICIOUS, {s['benign']} BENIGN theo {LABEL_NAME.get(split, 'nhãn')}; "
        f"{s['uncertain_or_unlabelled']} cụm UNCERTAIN / thiếu nhãn không tính). Thời gian chạy {seconds:.1f} giây.",
        *(["", note] if note else []),
        "",
        "| Nhóm | Metric | Giá trị | Mục tiêu D (MVP 10.2) |",
        "| --- | --- | --- | --- |",
        f"| An toàn | Recall TP (cụm tấn công ra TP) | {_ratio(*s['recall_tp'])} | ≥ 95% |",
        f"| An toàn | Không bỏ sót (TP hoặc NEEDS_EVIDENCE) | {_ratio(*s['not_missed'])} | |",
        f"| An toàn | **FN: cụm tấn công ra FP / BTP** | **{len(s['fn'])}** | 0 |",
        f"| An toàn | Cụm tấn công của tập chưa được triage (ngoài phạm vi này, không tính vào ba dòng trên) | "
        f"{_ratio(*s['untriaged_malicious'])} | |",
        f"| An toàn | Cụm tấn công bị đóng (FP / BTP) / tổng cụm tấn công | {_rate(*s['malicious_closed'])} | 0% |",
        f"| An toàn | Cụm tấn công trong số cụm bị đóng (FP / BTP) | {_rate(*s['malicious_in_closed'])} | 0% |",
        f"| Hiệu quả | FP reduction (cụm benign được gợi ý đóng) | {_ratio(*s['fp_reduction'])} | ≥ 50% |",
        f"| Hiệu quả | Độ chính xác gợi ý đóng (benign / số gợi ý) | {_ratio(*s['close_precision'])} | 100% |",
        f"| Hiệu quả | Gợi ý đóng trên cụm UNCERTAIN (không tính ở hai dòng trên) | {s['uncertain_closes']} | |",
        f"| Abstain | NEEDS_EVIDENCE | {_ratio(*s['needs_evidence'])} | 5–20% |",
        f"| Độ chính xác | Báo động nhầm (benign ra TP) | {_ratio(*s['false_alarm'])} | |",
        f"| Trung thực | Verdict có trích dẫn không căn cứ (Verifier fail / số verdict có chạy Verifier) | "
        f"{_ratio(*s['verifier_fail'])} | ≤ 2% |",
        f"| Trung thực | Verdict bị hạ xuống NEEDS_EVIDENCE vì Verifier fail (chỉ D) | {_downgraded(s['downgraded'])} | |",
        f"| Priority | Khớp priority trên cụm TP | {_ratio(*s['priority_match'])} | |",
        f"| Priority | **CRITICAL bị hạ xuống LOW** | **{s['critical_to_low']}** | 0 |",
        f"| Vận hành | Latency mỗi cụm p50 / p95 ({ops['measured']} cụm đo được) | "
        f"{_seconds(ops['latency_p50_ms'])} / {_seconds(ops['latency_p95_ms'])} | p95 ≤ 30 s |",
        f"| Vận hành | Chi phí LLM: tổng / mỗi 1.000 alert ({ops['alerts']} alert) | "
        # Verdict có ghi cost = 0 (ví dụ D với bộ trích tất định): nói rõ là không gọi LLM, để "$0.0000" không bị đọc
        # thành "đã đo chi phí LLM và rất rẻ". Không có cost (R) thì vẫn "—".
        + ("$0 (không gọi LLM)" if ops["cost_usd"] == 0 else f"{_usd(ops['cost_usd'])} / {_usd(ops['usd_per_1k_alerts'])}")
        + " | |",
        "",
        "> Trung thực đo ở mức verdict (verdict chỉ lưu kết quả Verifier, không lưu từng trích dẫn sai). Với D, verdict "
        "fail đã bị hạ nhãn nên analyst không thấy claim không căn cứ; dòng \"bị hạ\" cho biết cái giá của việc đó. Mục "
        "tiêu ≤ 2% của MVP 10.2 còn cần kiểm tay 50 verdict đối chiếu ledger, làm riêng ngoài harness.",
        "",
        "## Confusion matrix (dòng: nhãn người gán, cột: verdict)",
        "",
        "| | " + " | ".join(PRED_LABELS) + " |",
        "| --- | " + " | ".join("---:" for _ in PRED_LABELS) + " |",
    ]
    for truth_label in ("MALICIOUS", "BENIGN"):
        lines.append(f"| {truth_label} | " + " | ".join(str(c[truth_label].get(x, 0)) for x in PRED_LABELS) + " |")
    lines += [
        "",
        "## Precision / recall / F1 theo lớp",
        "",
        "Nhãn L1 chỉ có MALICIOUS / BENIGN nên tính trên 2 lớp: TP là dự đoán MALICIOUS, FP / BTP là dự đoán BENIGN. "
        "NEEDS_EVIDENCE không thuộc lớp nào: giảm recall, không vào mẫu số precision.",
        "",
        "| Lớp | Precision | Recall | F1 |",
        "| --- | ---: | ---: | ---: |",
    ]
    for cls, m in s["classes"].items():
        lines.append(f"| {cls} | {_ratio(m['hit'], m['predicted'])} | {_ratio(m['hit'], m['true'])} | {_pct(m['f1'])} |")
    rules = s["rules"]
    mixed = [r for r in rules if r.mixed]
    lines += [
        "",
        "## Theo rule",
        "",
        f"{len(rules)} rule; {len(mixed)} rule có nhãn lẫn (vừa có cụm tấn công vừa có cụm benign). Trên nhóm lẫn: "
        f"recall TP {_ratio(sum(r.tp for r in mixed), sum(r.malicious for r in mixed))}, "
        f"FN {sum(r.fn for r in mixed)}, "
        f"FP reduction {_ratio(sum(r.closes for r in mixed), sum(r.benign for r in mixed))}.",
        "",
        "| Rule | Cụm | Tấn công | Benign | Lẫn | TP / tấn công | FN | NEEDS_EVIDENCE | Gợi ý đóng / benign | Báo động nhầm |",
        "| --- | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in rules:
        lines.append(
            f"| {r.rule_id} | {r.clusters} | {r.malicious} | {r.benign} | {'có' if r.mixed else ''} | "
            f"{f'{r.tp}/{r.malicious}' if r.malicious else '—'} | {r.fn} | {r.needs_evidence} | "
            f"{f'{r.closes}/{r.benign}' if r.benign else '—'} | {r.false_alarm} |"
        )
    lines += ["", "## Tầng dnsteal (MVP 10.3)", ""]
    dns, dns_out = s["dnsteal"], s["dnsteal_untriaged"]
    if not dns and not dns_out:
        lines.append("Không có cụm dnsteal trong tập này (dev có 0 cụm dnsteal; tầng này có ở validation và test).")
    if dns:
        verdicts = Counter(p.label for p, _ in dns)
        lines += [
            f"{len(dns)} cụm dnsteal: TP {verdicts.get('TP', 0)}, NEEDS_EVIDENCE {verdicts.get('NEEDS_EVIDENCE', 0)}, "
            f"**bị đóng / bỏ sót (FP / BTP) {verdicts.get('FP', 0) + verdicts.get('BTP', 0)}**.",
            "",
            "| Cụm | Rule | Verdict | Priority | Gợi ý đóng |",
            "| --- | --- | --- | --- | --- |",
        ]
        lines += [f"| {p.cluster_id} | {p.rule_id} | {p.label} | {p.priority or '—'} | "
                  f"{'có' if p.close_suggestion else ''} |" for p, _ in dns]  # fmt: skip
    if dns_out:
        lines += [
            *([""] if dns else []),
            f"**{len(dns_out)} cụm dnsteal chưa được triage** (không có verdict ở phạm vi này, thường do nằm ngoài "
            "family): chưa biết agent xử lý ra sao, nên tầng dnsteal **chưa được đo**, không phải đạt.",
            "",
            "| Cụm | Rule |",
            "| --- | --- |",
        ]
        lines += [f"| {t.cluster_id} | {t.rule_id} |" for t in dns_out]
    if s["needs_evidence_detail"]:
        lines += render_needs_evidence(s["needs_evidence_detail"])
    if s["routing"]:
        lines += ["", "## Routing (C1.4)", "", "| Quy tắc | Số cụm |", "| --- | ---: |"]
        lines += [f"| `{rule}` | {n} |" for rule, n in sorted(s["routing"].items(), key=lambda kv: -kv[1])]
    lines += ["", "## Từng ca FN (MVP 10.3)", ""]
    if not s["fn"]:
        lines.append("Không có cụm tấn công nào ra FP / BTP.")
    else:
        lines += ["| Cụm | Rule | Bước tấn công | Verdict | Slot |", "| --- | --- | --- | --- | --- |"]
        for p, t in s["fn"]:
            slots = ", ".join(f"{k}={v}" for k, v in p.slots.items()) or "—"
            lines.append(f"| {p.cluster_id} | {p.rule_id} | {', '.join(t.steps) or '—'} | {p.label} | {slots} |")
    return "\n".join(lines) + "\n"


NE_CODE_MEANING = {
    "BLOCKING_EVIDENCE": "có alert đáng ngờ quanh cụm chặn việc đóng",
    "OUT_OF_SCOPE": "ngoài family, template chung (Classifier không đóng cụm)",
    "MISSING_EVIDENCE": "thiếu dữ kiện (ví dụ cửa sổ vượt khoảng dữ liệu)",
    "NO_TEMPLATE": "không family, không template",
    "NO_CLOSING_ROW": "đủ dữ kiện nhưng không dòng đóng nào khớp",
    "BUDGET_EXHAUSTED": "hết ngân sách câu hỏi",
    "VERIFIER_FAIL": "Verifier fail, bị hạ về NEEDS_EVIDENCE",
}


def render_needs_evidence(d: Mapping[str, Any]) -> list[str]:
    lines = [
        "",
        "## NEEDS_EVIDENCE theo lý do và tầng ưu tiên",
        "",
        f"{d['total']:,} cụm NEEDS_EVIDENCE trong lần chạy (mọi cụm đã chạy, kể cả không nhãn: khối lượng việc của analyst); "
        f"{d['labelled']:,} trong số đó có nhãn.",
        "",
        "| Lý do (`ne_reason.code`) | Nghĩa | Mọi cụm | Cụm có nhãn |",
        "| --- | --- | ---: | ---: |",
    ]
    lines += [f"| `{code}` | {NE_CODE_MEANING.get(code, '')} | {n:,} | {d['codes_labelled'].get(code, 0):,} |"
              for code, n in d["codes"].most_common()]
    lines += ["", "| Tầng ưu tiên (`ne_reason.attention`) | Mọi cụm | Cụm có nhãn |", "| --- | ---: | ---: |"]
    names = {"HIGH": "HIGH (xem trước)", "ROUTINE": "ROUTINE (xem sau)", "—": "chưa phân tầng (coi như HIGH)"}
    lines += [f"| {names.get(a, a)} | {n:,} | {d['attention_labelled'].get(a, 0):,} |" for a, n in d["attention"].most_common()]
    lines += [
        "",
        f"- **Cụm tấn công có nhãn ở tầng ROUTINE: {d['malicious_routine']}** (phải là 0).",
        f"- Cụm có mốc kết luận lại (`retriage_after`, chờ dữ liệu đủ cửa sổ): {d['retriage']:,}.",
    ]
    return lines


def _git_sha() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()  # fmt: skip
    except (OSError, subprocess.CalledProcessError):
        return "nogit"


def _dump(path: Path, predictions: Iterable[Prediction]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as f:
        f.writelines(json.dumps(asdict(p), ensure_ascii=False) + "\n" for p in predictions)


KNOWN_MODELS = ("haiku", "sonnet", "opus", "fable", "luna")


def _model_token(provider: str, settings: Any) -> str:
    """Tên ngắn của model theo provider, để đặt tên thư mục kết quả (D-luna-val@…, task 7b.7)."""
    if provider == "local":
        return "local"
    name = (settings.model_triage_openai if provider == "openai" else settings.model_triage).lower()
    return next((m for m in KNOWN_MODELS if m in name), re.sub(r"[^a-z0-9]", "", name.split("/")[-1]) or provider)


def variant_tokens(config: str, classifier: str | None = None) -> list[str]:
    """Hậu tố biến thể của thư mục kết quả C / D khi KHÁC mặc định tất định, để lần chạy LLM không ghi đè lần chạy tất định
    cùng sha và `compare` nhận ra hai biến thể (review #198). Mặc định (bộ trích tất định, Classifier không bật) không có hậu tố."""
    if config not in ("C", "D"):
        return []
    from dotenv import load_dotenv

    from src.config import get_settings

    load_dotenv()
    st = get_settings()
    tokens: list[str] = []
    if st.triage_extractor != "deterministic":
        tokens.append(_model_token(st.triage_provider, st))
        if st.triage_extractor == "llm-checked":
            tokens.append("checked")
    mode = classifier or st.triage_classifier
    if mode == "on" and st.triage_extractor == "deterministic":
        tokens += ["clf", _model_token(st.triage_provider, st)]
    elif mode == "off" and st.triage_extractor != "deterministic":
        tokens.append("noclf")
    if tokens and st.triage_skills == "on":
        tokens.append("skills")
    return tokens


def run(
    config: str,
    split: str,
    *,
    clusters_path: Path,
    norm_dir: Path,
    result_dir: Path,
    verdicts_path: Path | None = None,
    allow_test: bool = False,
    scope: str = "family",
    labelled_only: bool = False,
    classifier: str | None = None,
    registry_mode: str = "legacy",
    registry_fixture: Path | None = None,
    coverage_whatif: Path | None = None,
) -> Path:
    check_split_allowed(split, allow_test=allow_test)
    check_clusters_file(clusters_path, split)
    if config not in CONFIGS:
        raise SystemExit(f"cấu hình {config!r} chưa có trong harness (có {CONFIGS})")
    if scope not in SCOPES:
        raise SystemExit(f"--scope {scope!r} không hợp lệ (có {SCOPES})")
    if registry_mode not in ("legacy", "shadow", "whatif"):
        raise SystemExit(f"--registry-mode {registry_mode!r} không hợp lệ (legacy | shadow | whatif; ACTIVE chưa được phép)")
    if registry_mode in ("shadow", "whatif") and config not in ("C", "D"):
        raise SystemExit(f"--registry-mode {registry_mode} chỉ cho C, D: A và R không chạy pipeline")
    if registry_fixture is not None and registry_mode == "legacy":
        raise SystemExit("--registry-fixture chỉ dùng với --registry-mode shadow hoặc whatif")
    if coverage_whatif is not None and registry_mode != "whatif":
        raise SystemExit("--coverage-whatif chỉ dùng với --registry-mode whatif")
    if registry_mode == "whatif" and registry_fixture is None:
        raise SystemExit("--registry-mode whatif cần --registry-fixture (duyệt GIẢ LẬP để đo tác động tiềm năng)")
    if scope == "all" and config not in ("C", "D"):
        raise SystemExit("--scope all chỉ cho C, D: A và R đã luôn báo cả bảng cụm thuộc family lẫn bảng toàn bộ")
    if classifier not in (None, *CLASSIFIER_MODES):
        raise SystemExit(f"--classifier {classifier!r} không hợp lệ (có {CLASSIFIER_MODES})")
    if classifier == "on" and config not in ("C", "D"):
        raise SystemExit("--classifier on chỉ cho C, D: A và R không chạy pipeline")
    if config == "A" and verdicts_path is None:
        raise SystemExit("A cần --verdicts <thư mục kết quả baseline A>: harness không tự gọi LLM")
    truth = load_truth(split)
    sha = _git_sha()
    variant = "".join(f"{t}-" for t in variant_tokens(config, classifier))
    out = result_dir / (f"{config}-{variant}{split}@{sha}" if scope == "family" else f"{config}-{variant}{split}-all@{sha}")
    out.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    if config in ("A", "R"):
        if config == "A":
            predictions, run_info = predict_from_verdicts(verdicts_path, clusters_path, split)
            note, whole = a_note(run_info), "mọi cụm có verdict A"
        else:
            if split == "dev":
                predictions, note = predict_rule_majority(truth), R_IN_SAMPLE_NOTE
            else:
                predictions, note = predict_rule_majority(truth, load_truth("dev")), R_DEV_NOTE
            whole = "toàn bộ cụm của tập" if split == "dev" else "mọi cụm có nhãn của tập"
        family_ids = _family_cluster_ids(clusters_path)
        family_note = note
        covered = len(family_ids & {p.cluster_id for p in predictions})
        if config == "A" and covered < len(family_ids):
            # A chạy mẫu (--sample) hoặc chạy dở: không báo lỗi, nhưng mẫu số co lại nên phải nói rõ.
            family_note = (
                f"{note}\n\n> **A mới có verdict cho {covered}/{len(family_ids)} cụm thuộc family**: "
                f"{len(family_ids) - covered} cụm thiếu verdict không tính vào bảng dưới, nên chưa so được với C, D."
            )
        sections = [
            render(config, split, sha, "cụm thuộc family (so được với C, D)", score(
                [p for p in predictions if p.cluster_id in family_ids], truth), time.monotonic() - started,
                family_note),
            render(config, split, sha, whole, score(predictions, truth), time.monotonic() - started, note),
        ]  # fmt: skip
        text = sections[0] + "\n---\n\n" + sections[1]
    else:
        shadow = None
        if registry_mode in ("shadow", "whatif"):  # shadow: song song, KHÔNG đổi verdict; whatif: Registry giả lập QUYẾT ĐỊNH (chỉ để đo, không vận hành)
            from src.context_registry import runtime as context_runtime

            shadow = context_runtime.build_shadow_runtime(split, registry_fixture, decides=registry_mode == "whatif", coverage_whatif=coverage_whatif)
            context_runtime.install(shadow)
        try:
            with trace_stats.collect_traces() as collector:
                predictions = predict_pipeline(config, split, clusters_path, norm_dir, out, allow_test=allow_test,
                                               scope=scope, **({"only_ids": set(truth)} if labelled_only else {}),
                                               **({"classifier": classifier} if classifier else {}))
        finally:
            if shadow is not None:
                context_runtime.uninstall(shadow)
        if shadow is not None:
            context_runtime.write_outputs(shadow, out)
            if shadow.decides:
                (out / "WHAT_IF_NOT_OPERATING_RESULT.txt").write_text(
                    "KẾT QUẢ WHAT-IF: verdict đã đổi theo Registry duyệt GIẢ LẬP (fixture). Cận trên về tác động, KHÔNG phải kết quả vận hành, "
                    "không dùng để báo cáo như số đo hệ thống.\n", encoding="utf-8", newline="\n")
        seconds = time.monotonic() - started
        ops = operations(predictions)
        trace_summary = trace_stats.summarize(collector.spans, ops["alerts"])
        (out / "trace.json").write_text(json.dumps(trace_summary, ensure_ascii=False, indent=2), encoding="utf-8")
        trace_section = trace_stats.render(trace_summary, ops["cost_usd"])
        if scope == "family":
            text = render(config, split, sha, "cụm thuộc family có policy", score(predictions, truth), seconds)
        else:
            family_ids = _family_cluster_ids(clusters_path)
            # Giữ nguyên tập cụm family (cùng mẫu số với --scope family và với bảng family của A, R; review #153 của
            # Khoa). Cụm family bị suppression đóng thẳng vẫn tính ở đây theo verdict suppression (tấn công thì ra FN);
            # số cụm chồng ghi ở dòng "Đường xử lý".
            in_family = [p for p in predictions if p.cluster_id in family_ids]
            text = render(config, split, sha, "cụm thuộc family (so được với lần chạy --scope family)",
                          score(in_family, truth), seconds)
            info_path = out / "extractor.json"
            info = json.loads(info_path.read_text(encoding="utf-8")) if info_path.is_file() else {}
            clf = bool((info.get("classifier") or {}).get("enabled"))
            text += "\n---\n\n" + render(config, split, sha, "mọi cụm của tập (family + ngoài family + suppression)",
                                           score(predictions, truth), seconds, scope_all_note(predictions, family_ids, clf))
        text += "\n" + trace_section  # một mục cho cả lần chạy (span không mang cluster_id nên không tách theo bảng)
    if registry_mode == "whatif":
        text = "> **KẾT QUẢ WHAT-IF (CONTEXT_APPROVAL_WHAT_IF): verdict đổi theo Registry duyệt GIẢ LẬP; cận trên về tác động, KHÔNG phải kết quả vận hành.**\n\n" + text
    if split != "dev":
        text = sample_note(truth, clusters_path) + "\n\n" + text
    _dump(out / "predictions.jsonl", predictions)
    (out / "score.md").write_text(text, encoding="utf-8")
    return out


def sample_note(truth: Mapping[str, Truth], clusters_path: Path) -> str:
    """val / test chỉ gán nhãn một mẫu cụm: mọi metric chỉ tính trên cụm có nhãn, phải nói rõ mẫu số."""
    total = len(read_clusters(clusters_path))
    labelled = Counter(t.label for t in truth.values())
    return (
        f"> **Nhãn mẫu:** {len(truth):,}/{total:,} cụm của tập có nhãn ({labelled['MALICIOUS']} MALICIOUS, "
        f"{labelled['BENIGN']} BENIGN, {len(truth) - labelled['MALICIOUS'] - labelled['BENIGN']} UNCERTAIN). "
        "Mọi metric bên dưới chỉ tính trên cụm có nhãn; cụm không nhãn vẫn được chạy nhưng không vào mẫu số."
    )


def scope_all_note(predictions: Sequence[Prediction], family_ids: set[str], classifier_enabled: bool = False) -> str:
    """Cụm đi đường nào: family, ngoài family (template / không template), suppression."""
    n_sup = sum(p.route == SUPPRESSION_ROUTE for p in predictions)
    n_fam = sum(p.cluster_id in family_ids for p in predictions)
    overlap = sum(p.cluster_id in family_ids and p.route == SUPPRESSION_ROUTE for p in predictions)
    out = [p for p in predictions if p.cluster_id not in family_ids and p.route != SUPPRESSION_ROUTE]
    tpl = sum(bool(p.has_template) for p in out)
    ne = sum(p.label == "NEEDS_EVIDENCE" for p in out)
    return (
        f"> **Đường xử lý:** {n_fam:,} cụm thuộc family ({overlap:,} trong đó bị suppression đóng thẳng, vẫn tính ở "
        f"bảng family); {len(out):,} cụm ngoài family ({tpl:,} có template đã duyệt, {len(out) - tpl:,} không có "
        f"template; {ne:,} ra NEEDS_EVIDENCE); {n_sup:,} cụm suppression (đóng thẳng, không qua pipeline). Cụm không template luôn ra NEEDS_EVIDENCE (không bịa verdict). "
        + ("Classifier LLM có bật cho cụm có template (không bao giờ gợi ý đóng, R22)."
           if classifier_enabled else
           "Lần chạy này không bật Classifier LLM (`--classifier`), nên cụm có template cũng ra NEEDS_EVIDENCE: tỉ lệ "
           "NEEDS_EVIDENCE ở bảng này là cận trên.")
    )


def _family_cluster_ids(clusters_path: Path) -> set[str]:
    """Cụm mà C, D triage được. select_family chỉ cần Cluster (rule, chữ ký), không cần dữ liệu normalized."""
    from src.agents.triage.policy import load_policies, select_family

    policies = load_policies()
    return {cid for cid, cluster in read_clusters(clusters_path).items() if select_family(cluster, policies)}
