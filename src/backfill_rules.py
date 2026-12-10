"""한 번 채우기 — 공개 탐지 룰이 있는데 사이트에 없는 CVE 를 올린다(2026-12 11차, maintenance.yml 'backfill-rules').

룰 색인(detection-rules.json)에서 탐지 룰(nuclei 점검 템플릿 말고 하나라도)이 있는 CVE 마다:
- 추적하지 않던 CVE — cvelistV5 레코드로 상태를 만들어 알림 없이 저장한다. 공개 탐지 · 차단 룰(T2 detection_rule) 이상이라
  T3 로 버려지지 않는다. 룰 스냅샷을 함께 남겨 공식 룰 재확인이 '룰이 없던 CVE 에 룰이 생김'으로 알리지 않게 한다.
- 추적 중인데 사이트 창(SITE_DAYS) 밖이고 탐지 룰 스냅샷이 없는 행 — 룰 스냅샷만 남긴다. 갱신 시각(updated_at)은 그대로 둔다
  (목록 위로 몰리지 않게). 사이트 창 안의 행은 공식 룰 재확인이 알림 규칙대로 맡는다.

알림 · AI 분석은 만들지 않는다(발화 이력은 남긴다 — 다음에 같은 근거로 다시 알리지 않는다, INVARIANTS §2).
시간 예산(BACKFILL_RULES_BUDGET_S) 안에서 하고, 다시 돌리면 남은 것부터 한다(채운 행은 다시 걸리지 않는다).
--dry-run 은 레코드를 받아 등급만 매겨 센다(저장하지 않는다).
"""
from __future__ import annotations

import argparse
import collections
import datetime
import os
import sys
import time
from typing import Dict, List, Optional, Tuple

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import enrichment_sources
import feed
import pipeline
import risk
import rule_manager
import rule_refresh
from collector import Collector
from logger import logger
from store import Store, create_store
from store.base import SITE_DAYS

_CHUNK = 200


def _nonzero(counts) -> Dict[str, int]:
    return {k: v for k, v in counts.items() if v}


def _cutoff(days: int = SITE_DAYS) -> str:
    return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)).isoformat()


def plan(db: Store, ids: List[str]) -> Tuple[List[str], List[str], int]:
    """(추적하지 않던 CVE, 스냅샷만 남길 추적 행, 조회하지 못한 건수) — 최근 CVE 부터."""
    rows, covered = db.get_cves(ids)
    cutoff = _cutoff()
    untracked: List[str] = []
    hidden: List[str] = []
    for cve_id in ids:
        if cve_id not in covered:
            continue
        row = rows.get(cve_id) or {}
        if not row.get("last_alert_state"):
            untracked.append(cve_id)
        elif (not rule_refresh.has_detection(row.get("rules_snapshot")) and not row.get("is_kev")
              and str(row.get("updated_at") or "") < cutoff):
            hidden.append(cve_id)
    return untracked, hidden, len([c for c in ids if c not in covered])


def _newest_first(ids) -> List[str]:
    def key(cve_id: str):
        parts = cve_id.split("-")
        try:
            return int(parts[1]), int(parts[2])
        except (IndexError, ValueError):
            return 0, 0
    return sorted(ids, key=key, reverse=True)


def snapshot_only(db: Store, ids: List[str], deadline: float, dry_run: bool) -> Dict[str, int]:
    """추적 중인 행 — 룰 스냅샷 · has_official_rules · 상태의 has_detection_rules 만 바꾼다(갱신 시각은 그대로)."""
    counts = collections.Counter()
    if dry_run:
        # 룰 원문(Sigma · Splunk · YARA 는 원 저장소에서 받는다)을 받지 않고 대상 수만 센다.
        return {"would_snapshot": len(ids)}
    manager = rule_manager.RuleManager()
    updates: List[Dict] = []
    for n, cve_id in enumerate(ids):
        if time.time() > deadline:
            counts["deadline"] += len(ids) - n
            break
        rules, complete = manager.search_public_only(cve_id)
        if not complete or not rule_refresh.has_detection(rules):
            counts["incomplete"] += 1
            continue
        counts["snapshot"] += 1
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        updates.append({"id": cve_id, "patch": {"has_detection_rules": True}, "has_official_rules": True,
                        "rules_snapshot": rules, "last_rule_check_at": now})
        if len(updates) >= _CHUNK:
            counts["saved"] += db.patch_states(updates, "탐지 룰 스냅샷")
            updates = []
    if updates:
        counts["saved"] += db.patch_states(updates, "탐지 룰 스냅샷")
    return _nonzero(counts)


def track(db: Store, ids: List[str], deadline: float, dry_run: bool, workers: int) -> Dict[str, int]:
    """추적하지 않던 CVE — 레코드로 상태를 만들어 알림 없이 저장(룰 스냅샷과 함께). dry_run 이면 등급만 센다."""
    counts = collections.Counter()
    collector = Collector()
    collector.fetch_kev()
    collector.fetch_vulncheck_kev()
    epss_index = enrichment_sources.load_epss_above(risk.EPSS_P_HIGH)
    manager = rule_manager.RuleManager()
    for i in range(0, len(ids), _CHUNK):
        if time.time() > deadline:
            counts["deadline"] += len(ids) - i
            break
        chunk = ids[i:i + _CHUNK]
        records, absent = feed.fetch_records(chunk, workers=workers)
        # 없음(404) — 공개 전이거나 룰이 잘못 적은 번호다. 공개되면 벌크 레인의 '공개 탐지 룰' 출처가 아니라 다음 채우기가 본다.
        counts["absent"] += len(absent)
        counts["failed"] += len(chunk) - len(records) - len(absent)
        for cve_id in chunk:
            record = records.get(cve_id)
            if record is None:
                continue
            if time.time() > deadline:
                counts["deadline"] += 1
                continue
            try:
                st = pipeline.build_state(cve_id, record, collector, epss_index)
            except Exception as e:
                logger.warning(f"{cve_id} 상태 구성 실패: {e}")
                counts["failed"] += 1
                continue
            if st is None:
                counts["not_published"] += 1
                continue
            st["has_detection_rules"] = True
            if dry_run:
                counts[f"tier_{risk.evaluate(st).tier}"] += 1
                continue
            rules, complete = manager.search_public_only(cve_id)
            if not complete:
                counts["incomplete"] += 1
                continue
            out = pipeline.process(st, db, None, silent=True,
                                   rules_info={"has_official": True, "rules": rules})
            counts[f"tier_{out.tier}"] += 1
            counts["saved" if out.status == "tracked" else out.status] += 1
    return _nonzero(counts)


def run(dry_run: bool, budget_s: int, workers: int = 16) -> int:
    started = time.time()
    deadline = started + budget_s
    if not rule_manager.index_ok():
        logger.error("룰 색인을 받지 못했다 — 중단")
        return 1
    ids = _newest_first(rule_manager.detection_ids())
    db = create_store()
    untracked, hidden, unknown = plan(db, ids)
    logger.info(f"탐지 룰이 있는 CVE {len(ids):,}건 — 추적하지 않던 것 {len(untracked):,}건 · "
                f"사이트 창 밖인데 스냅샷이 없는 추적 행 {len(hidden):,}건"
                + (f" · 조회 실패 {unknown:,}건(다음 실행)" if unknown else ""))
    shown = snapshot_only(db, hidden, deadline, dry_run)
    logger.info(f"추적 행 스냅샷: {shown}")
    made = track(db, untracked, deadline, dry_run, workers)
    logger.info(f"추적하지 않던 CVE: {made}")
    if not dry_run and (made.get("saved") or shown.get("saved")):
        # 스냅샷만 바꾼 행은 갱신 시각이 그대로라 증분 내보내기에 들지 않는다 — 다음 벌크 레인이 전체를 다시 내보낸다.
        db.request_full_export()
    left = made.get("deadline", 0) + shown.get("deadline", 0)
    logger.info(("[dry-run] 저장하지 않았다 · " if dry_run else "")
                + ("Slack 알림 없음 · AI 분석 없음(리포트 보강이 새 알림 몫을 남기고 만든다) · "
                   f"{time.time() - started:.0f}초")
                + (f" · 시간 예산으로 남은 {left:,}건은 다시 돌리면 이어서 한다" if left else ""))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="공개 탐지 룰이 있는 CVE 를 한 번 채운다(알림 없음)")
    ap.add_argument("--dry-run", action="store_true", help="건수 · 등급만 세고 저장하지 않는다")
    args = ap.parse_args()
    budget = int(os.environ.get("BACKFILL_RULES_BUDGET_S", "2700"))
    try:
        return run(args.dry_run, budget)
    except Exception as e:
        logger.error(f"탐지 룰 채우기 실패: {e}", exc_info=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
