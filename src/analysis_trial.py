#!/usr/bin/env python3
"""AI 분석 생각 설정 시험(13차) — 같은 근거로 생각 단계(minimal · low · medium · high)마다 분석을 만들어 견준다. 저장하지 않는다.

표본: 사이트에 보이는, 분석이 있는 알림 등급 행에서 CISA KEV 10 · T0(KEV 아님) 10 · T1(KEV 아님) 10 — 시드를 정해 무작위로 뽑는다
(다시 돌려도 같은 표본, 행이 늘면 달라질 수 있다). 무리마다 번갈아 부른다 — 시간이 모자라 멈춰도 세 무리가 고르게 남는다.
CVE 마다 근거(report.analysis_inputs — 운영 분석과 같은 함수)를 한 번 만들고, 그 근거로 단계마다 1차 분석 모델(config.ANALYSIS_MODELS
첫째)만 부른다(2차 모델로 넘기지 않는다). 생각 토큰도 출력 한도에 들어 모든 단계에 같은 큰 출력 한도를 준다. 모델 답은 운영과 같은
검증(analysis_check.finalize)에 넣고, 고친 곳 · 토큰 · 걸린 시간 · 끝난 이유를 docs/data/analysis-trials.json 에 적는다
(maintenance.yml 의 analysis-trial 이 사이트에 올린다).

하루 한도: 1차 모델에 이번 호출 수만큼 남아 있고, 두 모델 합에서 이번 호출 수를 빼도 새 알림 몫(analysis_refresh_reserve)이 남을 때만
돈다. 부를 때마다 다시 보고, 새 알림 몫까지 내려오면 멈춘다. 쓴 사용량은 다른 레인과 같은 방식으로 pipeline_state 에 더한다
(state.merge_rpd_state) — 다음 회차가 남은 한도를 바르게 센다. 분석은 DB 에 쓰지 않는다.

사용: python src/analysis_trial.py [--dry-run]   (--dry-run: 표본 · 근거 · 남은 한도만, 모델을 부르지 않는다)
"""
import datetime
import json
import os
import random
import statistics
import sys
import time
from collections import Counter
from typing import Dict, List, Optional, Sequence, Tuple

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import analysis_check  # noqa: E402
import pages  # noqa: E402
import state as pstate  # noqa: E402
from analyzer import Analyzer  # noqa: E402
from config import config  # noqa: E402
from logger import logger  # noqa: E402
from rate_limiter import rate_limit_manager  # noqa: E402
from report import analysis_inputs, compact, report_state  # noqa: E402

LEVELS = ("minimal", "low", "medium", "high")
GROUPS = ("KEV", "T0", "T1")
OUT_FILE = "analysis-trials.json"
SCHEMA = 1
PER_GROUP = int(os.environ.get("ANALYSIS_TRIAL_PER_GROUP", "10"))
MAX_OUTPUT_TOKENS = int(os.environ.get("ANALYSIS_TRIAL_MAX_OUTPUT_TOKENS", "16384"))
# 시간 예산 — 부르기 전에 본다. 한 번 부르는 데 재시도까지 몇 분이 걸릴 수 있어 단계 제한(maintenance.yml 45분)보다 넉넉히 짧게.
BUDGET_S = int(os.environ.get("ANALYSIS_TRIAL_BUDGET_S", "2100"))
SEED = os.environ.get("ANALYSIS_TRIAL_SEED") or "argus-13"


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def pick_samples(candidates: Sequence[Tuple[str, str, bool]], per_group: int, seed: str) -> List[Tuple[str, str]]:
    """(id, tier, is_kev) 후보 → [(id, 무리)] — 무리마다 시드로 per_group 건, 무리를 번갈아 늘어놓는다(KEV · T0 · T1 · KEV …)."""
    groups: Dict[str, List[str]] = {g: [] for g in GROUPS}
    for cid, tier, kev in sorted(set(candidates)):
        name = "KEV" if kev else tier
        if name in groups:
            groups[name].append(cid)
    rng = random.Random(seed)
    picked = {g: rng.sample(ids, min(per_group, len(ids))) for g, ids in groups.items()}
    out: List[Tuple[str, str]] = []
    for i in range(max((len(v) for v in picked.values()), default=0)):
        out += [(picked[g][i], g) for g in GROUPS if i < len(picked[g])]
    return out


def quota() -> Dict[str, int]:
    _model, key = config.ANALYSIS_MODELS[0]
    return {"primary_left": rate_limit_manager.daily_headroom(key),
            "total_left": sum(rate_limit_manager.daily_headroom(k) for _m, k in config.ANALYSIS_MODELS),
            "reserve": int(config.PERFORMANCE["analysis_refresh_reserve"])}


def quota_allows(q: Dict[str, int], calls: int) -> bool:
    """1차 모델에 calls 회가 남고, 두 모델 합에서 calls 회를 빼도 새 알림 몫이 남는가."""
    return q["primary_left"] >= calls and q["total_left"] - calls >= q["reserve"]


def one_call(an: Analyzer, state: Dict, facts: str, table) -> Dict:
    """단계 하나의 분석 — 모델 답을 운영과 같은 검증에 넣고 토큰 · 시간 · 고친 곳을 적는다(저장하지 않는다)."""
    an.last_meta = {}
    raw = an.analyze_cve(state, facts)
    meta = an.last_meta or {}
    out = {k: meta.get(k) for k in ("model", "seconds", "prompt", "output", "thoughts", "total", "finish", "parsed", "error")}
    out["answered"] = bool(raw)
    out["usable"] = False
    if raw:
        checked, stats = analysis_check.finalize(raw, state, facts, table)
        out["stats"] = dict(stats)
        analysis = compact(checked) if checked else None
        if analysis and "scenario" in analysis:
            out["usable"] = True
            out["analysis"] = analysis
            out["counts"] = {"steps": stats["단계"], "techniques": stats["기법"],
                             "mitigation": len(analysis.get("mitigation") or []),
                             "exposure": len(analysis.get("exposure") or []),
                             "detection": len(analysis.get("detection") or []),
                             "exploitation": bool(analysis.get("exploitation"))}
    return out


def _median(values: List[float]) -> Optional[float]:
    return round(statistics.median(values), 2) if values else None


def _p90(values: List[float]) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(round(0.9 * (len(ordered) - 1))))], 2)


def summarize(results: List[Dict]) -> Dict[str, Dict]:
    """단계마다 — 쓸 만한 답 수, 실패 · 출력 한도에서 끊김, 시간 · 토큰(중앙 · p90), 검증이 고친 곳, 칸마다 평균 항목 수."""
    out: Dict[str, Dict] = {}
    for level in LEVELS:
        rows = [r for r in results if r.get("level") == level]
        if not rows:
            continue
        usable = [r for r in rows if r.get("usable")]
        num = lambda key: [float(r[key]) for r in rows if isinstance(r.get(key), (int, float))]  # noqa: E731
        fixes: Counter = Counter()
        for r in rows:
            fixes.update({k: v for k, v in (r.get("stats") or {}).items() if k not in ("단계", "기법")})
        mean = lambda key: (round(sum(r["counts"][key] for r in usable) / len(usable), 2) if usable else None)  # noqa: E731
        out[level] = {
            "calls": len(rows), "usable": len(usable),
            "parse_failed": sum(1 for r in rows if r.get("parsed") is False),
            "errors": sum(1 for r in rows if r.get("error")),
            "max_tokens": sum(1 for r in rows if r.get("finish") == "MAX_TOKENS"),
            "seconds_median": _median(num("seconds")), "seconds_p90": _p90(num("seconds")),
            "thoughts_median": _median(num("thoughts")), "thoughts_p90": _p90(num("thoughts")),
            "output_median": _median(num("output")), "total_median": _median(num("total")),
            "fixes_total": sum(fixes.values()), "fixes": dict(fixes.most_common()),
            "steps_mean": mean("steps"), "techniques_mean": mean("techniques"), "mitigation_mean": mean("mitigation"),
            "exposure_mean": mean("exposure"), "detection_mean": mean("detection"),
            "by_group": {g: sum(1 for r in usable if r.get("group") == g) for g in GROUPS},
        }
    return out


def write(result: Dict) -> str:
    path = os.path.join(pages.DATA_DIR, OUT_FILE)
    os.makedirs(pages.DATA_DIR, exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)
    return path


def run(db, dry_run: bool = False, per_group: int = PER_GROUP, budget_s: int = BUDGET_S,
        clock=time.time) -> Dict:
    started = clock()
    model, key = config.ANALYSIS_MODELS[0]
    result: Dict = {"schema": SCHEMA, "generated_at": _now(), "status": "", "reason": "", "model": model,
                    "levels": list(LEVELS), "max_output_tokens": MAX_OUTPUT_TOKENS, "rule": analysis_check.ANALYSIS_RULE,
                    "seed": SEED, "per_group": per_group, "dry_run": dry_run, "saved": False,
                    "samples": [], "results": [], "summary": {}}
    table = analysis_check.table()
    if table is None:
        result.update(status="skipped", reason="ATT&CK 표(data/attack_techniques.json)가 없어 검증할 수 없다")
        return result
    rate_limit_manager.import_rpd_state(pstate.read_rpd_state())
    samples = pick_samples(db.analysis_trial_ids(), per_group, SEED)
    planned = len(samples) * len(LEVELS)
    result["planned_calls"] = planned
    result["quota_before"] = before = quota()
    if not samples:
        result.update(status="skipped", reason="표본 후보가 없다")
        return result
    if not dry_run and not quota_allows(before, planned):
        result.update(status="skipped", reason=f"하루 한도가 모자란다 — 1차 모델 남은 {before['primary_left']}회 · 두 모델 합 "
                                               f"{before['total_left']}회, 이번 {planned}회를 쓰고도 새 알림 몫 {before['reserve']}회가 남아야 한다")
        return result

    rows, _ = db.get_cves([cid for cid, _g in samples])
    analyzers = {} if dry_run else {
        level: Analyzer(thinking_level=level, max_output_tokens=MAX_OUTPUT_TOKENS, models=[(model, key)]) for level in LEVELS}
    stop = ""
    try:
        for cid, group in samples:
            row = rows.get(cid)
            if not row:
                result["samples"].append({"id": cid, "group": group, "missing": True})
                continue
            st = report_state(row)
            try:
                facts, _rules, _complete = analysis_inputs(st)
            except Exception as e:
                # 한 CVE 의 근거를 못 만들어도 시험은 이어 간다(쓴 한도를 버리지 않게)
                result["samples"].append({"id": cid, "group": group, "error": f"근거를 만들지 못했다: {str(e)[:200]}"})
                continue
            stored = st.get("analysis") if isinstance(st.get("analysis"), dict) else {}
            result["samples"].append({"id": cid, "group": group, "tier": st.get("tier"), "stored_rule": stored.get("rule"),
                                      "lifecycle": "[Product lifecycle (endoflife.date)]\n" in facts,
                                      "facts_chars": len(facts), "facts": facts})
            if dry_run:
                continue
            for level in LEVELS:
                if clock() - started > budget_s:
                    stop = f"시간 예산({budget_s}초)에 닿아 멈췄다"
                    break
                if not quota_allows(quota(), 1):
                    stop = "하루 한도가 새 알림 몫까지 내려와 멈췄다"
                    break
                try:
                    res = one_call(analyzers[level], st, facts, table)
                except Exception as e:
                    res = {"answered": False, "usable": False, "error": f"시험 중 오류: {str(e)[:200]}"}
                res.update(id=cid, group=group, level=level)
                result["results"].append(res)
                logger.info(f"  시험 {cid} [{group}] {level}: 쓸 만함={res['usable']} · 끝난 이유 {res.get('finish') or '-'} · "
                            f"생각 {res.get('thoughts')} · 출력 {res.get('output')} 토큰 · {res.get('seconds')}초")
            if stop:
                break
    finally:
        if not dry_run:
            pstate.merge_rpd_state(rate_limit_manager.take_rpd_delta())
    result["calls"] = len(result["results"])
    result["quota_after"] = quota()
    result["seconds"] = round(clock() - started, 1)
    result["summary"] = summarize(result["results"])
    if dry_run:
        result.update(status="dry-run", reason="모델을 부르지 않았다 — 표본 · 근거 · 남은 한도만")
    else:
        result.update(status="partial" if stop else "done", reason=stop)
    return result


def main(argv: List[str]) -> int:
    from store import create_store
    dry_run = "--dry-run" in argv
    logger.info(f"AI 분석 생각 설정 시험 — 무리마다 {PER_GROUP}건 × 단계 {len(LEVELS)}개"
                + (" (dry-run: 모델을 부르지 않는다)" if dry_run else ""))
    result = run(create_store(), dry_run=dry_run)
    path = write(result)
    logger.info(f"시험 {result['status']}{' — ' + result['reason'] if result['reason'] else ''} · 호출 "
                f"{result.get('calls', 0)}/{result.get('planned_calls', 0)}회 → {path}")
    for level, s in result["summary"].items():
        logger.info(f"  {level}: 쓸 만함 {s['usable']}/{s['calls']} · 끊김 {s['max_tokens']} · 시간 중앙 {s['seconds_median']}초 · "
                    f"생각 중앙 {s['thoughts_median']} · 출력 중앙 {s['output_median']} 토큰 · 검증이 고친 곳 {s['fixes_total']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
