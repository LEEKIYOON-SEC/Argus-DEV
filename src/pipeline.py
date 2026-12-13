from __future__ import annotations

import datetime
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import pytz

import analysis_check
import risk
from fields import meaningful
from logger import logger

KST = pytz.timezone('Asia/Seoul')

STATE_FIELDS = frozenset({
    "title", "title_ko", "description", "desc_ko", "cwe", "affected", "published",
    # CVE 레코드 갱신 시각(cveMetadata.dateUpdated, UTC) — 화면의 '갱신' · 24시간 알림·갱신. 2026-11 부터 받는다.
    "record_updated",
    "cvss_vector",
    "references", "_nuclei_url", "_exploit_db_url",
    "is_kev", "is_kev_ransomware", "kev_due_date", "is_vulncheck_kev",
    "ssvc", "ssvc_exploitation", "ssvc_automatable", "ssvc_technical_impact",
    "has_poc", "poc_urls", "has_public_exploit",
    "has_metasploit_module", "metasploit_modules",
    "has_nuclei_template", "nuclei_severity",
    # 공개 탐지 · 차단 룰이 있다(룰 색인 · 스냅샷의 Snort · Suricata · Sigma · YARA · Splunk · CrowdSec · Sentinel · SecOps · Elastic)
    # — T2 detection_rule.
    "has_detection_rules",
    "ai_discovered", "ai_program", "ai_detail", "ai_url", "analysis",
    "cvss", "cvss_version", "cvss_scores", "epss", "epss_percentile", "assigner",
    "tier", "fired_triggers",
    # 번역 표시(translation.py) — ko_tried: 모델이 답했지만 쓸 수 없었던 출처 제목 · ko_rule: 그 답을 받은 제목 규칙 판.
    # 같은 제목 · 같은 판이면 다시 보내지 않는다. 판이 오르면 한 번씩 다시 본다.
    "ko_tried", "ko_rule",
})


@dataclass
class Outcome:
    cve_id: str
    status: str
    tier: str = risk.T3
    # 이번에 처음 추적 목록에 들어왔는가 — 회차 기록의 '새로 추적' 건수(다시 저장한 행은 세지 않는다).
    fresh: bool = False


    @property
    def needs_retry(self) -> bool:
        return self.status == "failed"


    @property
    def alerted(self) -> bool:
        return self.status == "alerted"


def build_state(cve_id: str, record: Dict, collector,
                epss_index: Optional[Dict[str, Tuple[float, float]]] = None
                ) -> Optional[Dict]:
    raw = collector.parse_record(cve_id, record)
    if raw.get('state') == 'ERROR':
        raise RuntimeError(f"{cve_id} 레코드 파싱 실패")
    if raw.get('state') != 'PUBLISHED':
        return None

    collector.enrich_cheap_signals(raw)

    if collector.kev_loaded:
        raw["is_kev"] = cve_id in collector.kev_set
        raw["kev_due_date"] = collector.kev_due_date.get(cve_id, "")
    if epss_index is not None and cve_id in epss_index:
        raw["epss"], raw["epss_percentile"] = epss_index[cve_id]
    return raw


def retire_rejected(cve_id: str, record: Dict, db, rows: Optional["RowCache"] = None) -> bool:
    """CVE 가 철회(REJECTED)됐으면 추적 목록에서 내린다 — 내렸으면 True.

    철회된 레코드는 build_state 가 건너뛰므로, 그대로 두면 철회 전의 내용이 보존 기간(90일) 동안 화면에 남는다.
    행은 지우지 않고 상태만 비운다(알림 이력은 남는다).
    """
    if ((record or {}).get("cveMetadata") or {}).get("state") != "REJECTED":
        return False
    row = rows.get(cve_id) if rows is not None else db.get_cve(cve_id)
    if not (row or {}).get("last_alert_state"):
        return False
    if not db.blank_states([cve_id]):
        return False
    if rows is not None:
        rows.forget(cve_id)
    logger.info(f"{cve_id}: 철회(REJECTED)된 CVE — 추적 목록에서 내린다")
    return True


class RowCache:
    __slots__ = ("_db", "_rows", "_covered")


    def __init__(self, db, cve_ids=()):
        self._db = db
        self._rows: Dict[str, Dict] = {}
        self._covered: set = set()
        ids = list(dict.fromkeys(cve_ids))
        if ids:
            self._rows, self._covered = db.get_cves(ids)
            logger.info(f"기존 행 일괄 조회 {len(self._rows)}/{len(ids)}건 "
                        f"(개별 왕복 {len(self._covered)}회 절약)")


    def get(self, cve_id: str) -> Optional[Dict]:
        row = self._rows.get(cve_id)
        if row is not None:
            return row
        if cve_id in self._covered:
            return None
        return self._db.get_cve(cve_id)


    def forget(self, cve_id: str) -> None:
        self._rows.pop(cve_id, None)
        self._covered.discard(cve_id)


_CVSS_KEYS = ("cvss", "cvss_vector", "cvss_version", "cvss_scores")


def _knows_affected(rows: List[Dict]) -> bool:
    return any(meaningful(a.get("product")) or meaningful(a.get("vendor"))
               for a in rows)


def _carry_affected(state: Dict, last: Dict) -> None:
    prev = [a for a in (last.get("affected") or []) if isinstance(a, dict)]
    if not _knows_affected(prev):
        return
    rows = [a for a in (state.get("affected") or []) if isinstance(a, dict)]
    if not _knows_affected(rows):
        state["affected"] = prev
        return

    by_product: Dict[str, str] = {}
    vendors = set()
    for a in prev:
        vendor = meaningful(a.get("vendor"))
        if not vendor:
            continue
        vendors.add(vendor)
        product = meaningful(a.get("product")).lower()
        if product:
            by_product.setdefault(product, vendor)
    if not vendors:
        return

    sole = next(iter(vendors)) if len(vendors) == 1 else ""
    for a in rows:
        if meaningful(a.get("vendor")):
            continue
        vendor = by_product.get(meaningful(a.get("product")).lower()) or sole
        if vendor:
            a["vendor"] = vendor
    state["affected"] = rows


def carry_forward(state: Dict, last: Optional[Dict]) -> Dict:
    if not isinstance(last, dict):
        return state
    for key in STATE_FIELDS:
        if key not in state and key in last:
            state[key] = last[key]
    if (float(state.get("cvss") or 0.0) <= 0.0 and not state.get("cvss_scores")
            and float(last.get("cvss") or 0.0) > 0.0):
        for key in _CVSS_KEYS:
            if key in last:
                state[key] = last[key]
    _carry_affected(state, last)
    return state


def process(state: Dict, db, notifier, *, reason_prefix: str = "",
            make_report=None, rows: Optional["RowCache"] = None,
            silent: bool = False, hold: bool = False, source: str = "",
            rules_info: Optional[Dict] = None) -> Outcome:
    """hold — 이 알림을 하나씩 보내지 않고 회차 끝 묶음에 넣으라는 뜻(출처 하나에서 새로 생긴 것이 묶음 기준을 넘었다).
    KEV 새 등재는 hold 여도 하나씩 보낸다. 하나씩 보낸 알림이 회차의 묶음 기준에 닿으면 그다음부터는 hold 가 없어도 묶는다.
    rules_info — 부르는 쪽이 이미 찾은 룰 스냅샷({has_official, rules}). 분석을 만들며 룰을 찾으면 그것을 쓴다."""
    cve_id = state['id']
    try:
        last_row = rows.get(cve_id) if rows is not None else db.get_cve(cve_id)
        last = (last_row or {}).get('last_alert_state')
        carry_forward(state, last)
        decision = risk.decide(state, last)

        if decision.tier == risk.T3:
            if last is not None:
                _save(db, state, decision, last, alerted=False)
                if rows is not None:
                    rows.forget(cve_id)
                return Outcome(cve_id, "tracked", decision.tier)
            return Outcome(cve_id, "skipped", decision.tier)

        announce = decision.alert and not silent
        kev_new = bool(decision.new_triggers & risk.KEV_TRIGGERS)
        held = announce and not kev_new and (hold or notifier.should_hold())
        reason = f"{reason_prefix}{decision.reason}" if reason_prefix else decision.reason

        # 묶는 알림은 AI 분석을 지금 만들지 않는다 — 리포트 보강(backfill_reports, T0 먼저)이 뒤에 만든다.
        if announce and not held and make_report is not None and not state.get('analysis'):
            analysis, found = make_report(state, decision.reason)
            if analysis:
                state['analysis'] = analysis
            rules_info = found or rules_info

        sent = True
        if announce and not held:
            sent = notifier.send_alert(state, reason, tier=decision.tier, kev_new=kev_new) is not False
            if not sent:
                logger.error(f"{cve_id} Slack 전송 실패 — 발화 이력을 남기지 않는다 "
                             f"(다음 회차가 다시 알린다)")

        # 묶은 알림은 묶음이 나간 뒤에 발화 이력 · 알림 시각을 남긴다(record_held) — 전송 실패와 같은 규칙.
        new_triggers = decision.new_triggers if (sent and not held) else frozenset()
        if not _save(db, state, decision, last, alerted=announce and sent and not held,
                     new_triggers=new_triggers, rules_info=rules_info):
            return Outcome(cve_id, "failed", decision.tier)
        if held:
            notifier.hold_alert(state, reason, decision.tier, source=source,
                                new_triggers=decision.new_triggers)

        if rows is not None:
            rows.forget(cve_id)
        status = "held" if held else ("alerted" if (announce and sent) else "tracked")
        return Outcome(cve_id, status, decision.tier, fresh=last is None)

    except Exception as e:
        logger.error(f"{cve_id} 처리 실패: {e}", exc_info=True)
        return Outcome(cve_id, "failed")


def flush_digest(db, notifier, dashboard_url: Optional[str] = None) -> int:
    """회차 끝 — 묶은 알림을 한 통으로 보내고, 보낸 뒤에만 그 CVE 들의 발화 이력 · 알림 시각을 남긴다.
    보내지 못하면 아무것도 남기지 않는다 — 다음에 처리될 때 다시 알린다(하나씩 보내는 알림의 실패와 같은 규칙)."""
    held = notifier.held_alerts()
    if not held:
        return 0
    if not notifier.send_digest(dashboard_url=dashboard_url):
        logger.error(f"묶음 알림 전송 실패 — 묶인 {len(held)}건의 발화 이력을 남기지 않는다 "
                     f"(다음에 처리될 때 다시 알린다)")
        return 0
    return record_held(db, held)


def record_held(db, held: List[Dict]) -> int:
    """묶음으로 보낸 CVE 에 발화 이력(지금 저장된 것 ∪ 이번에 새로 켜진 트리거)과 알림 시각을 남긴다."""
    now = datetime.datetime.now(KST).isoformat()
    try:
        stored, _covered = db.get_cves([h["id"] for h in held])
    except Exception as e:
        logger.error(f"묶음 알림 기록 실패(조회): {e} — {len(held)}건은 다음에 처리될 때 다시 알린다")
        return 0
    updates = []
    for h in held:
        state = (stored.get(h["id"]) or {}).get("last_alert_state")
        if not isinstance(state, dict):
            continue
        updates.append({"id": h["id"], "last_alert_at": now,
                        "patch": {"fired_triggers": risk.merge_fired(state, h.get("new_triggers") or ())}})
    done = db.patch_states(updates, "묶음 알림 기록") if updates else 0
    if done < len(held):
        logger.warning(f"묶음 알림 기록 {done}/{len(held)}건 — 나머지는 다음에 처리될 때 다시 알린다")
    return done


def _mark_outdated_analysis(cve_id: str, clean: Dict, decision: risk.Decision) -> None:
    """근거 트리거(KEV 새 등재 · 무기화)가 분석을 만든 뒤 새로 켜졌으면 분석에 stale 을 단다 — 묶음 알림이든 하나씩
    보낸 알림이든 같다. 다시 만드는 것은 리포트 보강(main.refresh_reports)이다. 다시 만들 때까지 stale 은 남는다."""
    analysis = clean.get("analysis")
    if not isinstance(analysis, dict):
        return
    # 다시 만들기 실패 횟수는 근거 트리거가 새로 켜질 때 지운다 — 새 근거가 생겼으니 다시 줄에 선다.
    kept = {k: v for k, v in analysis.items() if k != "refresh_failed"}
    if analysis.get("stale"):
        if analysis.get("refresh_failed") and set(decision.new_triggers) & analysis_check.EVIDENCE_TRIGGERS:
            clean["analysis"] = kept
        return
    if analysis_check.is_outdated(analysis, decision.triggers, decision.new_triggers):
        clean["analysis"] = {**kept, "stale": True}
        logger.info(f"{cve_id} AI 분석을 만든 뒤 근거가 새로 생겼다 — 리포트 보강이 다시 만든다")


def _save(db, state: Dict, decision: risk.Decision, last: Optional[Dict],
          alerted: bool, rules_info: Optional[Dict] = None,
          new_triggers=None) -> bool:
    now = datetime.datetime.now(KST).isoformat()
    clean = {k: state[k] for k in STATE_FIELDS if k in state}
    clean["tier"] = decision.tier
    clean["fired_triggers"] = risk.merge_fired(
        last, decision.new_triggers if new_triggers is None else new_triggers)
    _mark_outdated_analysis(state['id'], clean, decision)

    payload = {
        "id": state['id'],
        "cvss_score": state.get('cvss', 0.0),
        "epss_score": state.get('epss', 0.0),
        "is_kev": bool(state.get('is_kev')),
        "last_alert_state": clean,
        "updated_at": now,
    }
    if alerted:
        payload["last_alert_at"] = now
    if rules_info:
        payload["has_official_rules"] = rules_info.get('has_official', False)
        payload["rules_snapshot"] = rules_info.get('rules')
        payload["last_rule_check_at"] = now
    return db.upsert_cve(payload)


def summarize(outcomes: List[Outcome]) -> str:
    by_tier: Dict[str, int] = {}
    for o in outcomes:
        if o.status in ("alerted", "held", "tracked"):
            by_tier[o.tier] = by_tier.get(o.tier, 0) + 1
    alerted = sum(1 for o in outcomes if o.alerted)
    held = sum(1 for o in outcomes if o.status == "held")
    failed = sum(1 for o in outcomes if o.needs_retry)
    skipped = sum(1 for o in outcomes if o.status == "skipped")
    fresh = sum(1 for o in outcomes if o.status == "tracked" and o.fresh)
    tiers = " · ".join(f"{t} {by_tier[t]}" for t in (risk.T0, risk.T1, risk.T2)
                       if by_tier.get(t))
    return (f"판정 {len(outcomes)}건 → 알림 {alerted} · 묶음 {held} · 추적 {sum(by_tier.values())}"
            f"{f' ({tiers})' if tiers else ''} · 새로 추적 {fresh} · 미저장 {skipped} · 실패 {failed}")
