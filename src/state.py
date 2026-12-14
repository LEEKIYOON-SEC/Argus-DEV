import datetime
import json
import os
from typing import Dict, Optional, Set, Tuple

import pytz

from logger import logger

_STATE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "docs", "data", "pipeline_state.json"
)
_DB_HANDLE = None


def _db():
    global _DB_HANDLE
    if _DB_HANDLE is not None:
        return _DB_HANDLE or None
    try:
        from store import create_store
        _DB_HANDLE = create_store()
    except Exception as e:
        logger.warning(f"상태 DB 연결 실패 → 파일 경로로 진행: {e}")
        _DB_HANDLE = False
    return _DB_HANDLE or None


def _read_state() -> Dict:
    db = _db()
    if db is not None:
        state = db.get_pipeline_state()
        if state:
            return state
        logger.info("DB에 파이프라인 상태 없음 → 파일에서 이어받기 시도")

    return _read_file()


def _read_file() -> Dict:
    try:
        with open(_STATE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_state(changes: Dict) -> None:
    """바꾼 키만 저장한다 — 값이 None 이면 그 키를 지운다. 다른 키는 건드리지 않는다.

    빠른 레인(5분마다)과 벌크 레인(매시)은 동시에 돈다. 예전에는 저장할 때마다 직전에 읽은 키를 모두 다시 써서, 그 사이 다른
    레인이 쓴 값을 옛 값으로 되돌릴 수 있었다(워터마크 · 번역 위치 · 룰 기준 시각 · 한도 사용량). DB 는 키마다 한 행이다."""
    db = _db()
    if db is not None and db.set_pipeline_state(changes):
        return
    data = _read_file()
    for key, value in changes.items():
        if value is None:
            data.pop(key, None)
        else:
            data[key] = value
    try:
        os.makedirs(os.path.dirname(_STATE_PATH), exist_ok=True)
        with open(_STATE_PATH, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1, sort_keys=True)
    except OSError as e:
        logger.warning(f"상태 파일 저장 실패: {e}")


def read_watermark() -> Optional[datetime.datetime]:
    wm = _read_state().get("last_processed_until")
    if wm:
        try:
            return datetime.datetime.fromisoformat(str(wm).replace("Z", "+00:00"))
        except ValueError:
            logger.warning(f"워터마크 파싱 실패({wm!r}) → 부트스트랩")
    return None


def read_failure_state() -> Tuple[Dict[str, int], Dict[str, str]]:
    data = _read_state()
    fails = data.get("failures") or {}
    quarantined = data.get("quarantined") or {}
    return (
        {k: int(v) for k, v in fails.items() if isinstance(v, (int, float))},
        {k: str(v) for k, v in quarantined.items()},
    )


def read_rpd_state() -> Dict[str, Dict[str, int]]:
    rpd = _read_state().get("rpd")
    return rpd if isinstance(rpd, dict) else {}


def iso_after(ts: str, cutoff: datetime.datetime) -> bool:
    try:
        return datetime.datetime.fromisoformat(str(ts).replace("Z", "+00:00")) >= cutoff
    except ValueError:
        return True


def active_quarantine(quarantined: Dict[str, str], retry_after_hours: int) -> Set[str]:
    now = datetime.datetime.now(pytz.UTC)
    active = set()
    for cid, ts in quarantined.items():
        try:
            when = datetime.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        except ValueError:
            continue
        if (now - when) < datetime.timedelta(hours=retry_after_hours):
            active.add(cid)
    return active


def write_watermark(dt_utc: datetime.datetime,
                    failures: Optional[Dict[str, int]] = None,
                    quarantined: Optional[Dict[str, str]] = None) -> None:
    mark = dt_utc.astimezone(pytz.UTC).isoformat()
    _write_state({"last_processed_until": mark, "failures": failures or None, "quarantined": quarantined or None})
    logger.info(f"워터마크 저장: {mark}")


def read_backfill_cursor() -> str:
    """번역 ②(CVE 번호 순서)가 마지막으로 본 CVE 번호 — 다음 회차는 그 뒤부터. '' 이면 처음부터."""
    v = _read_state().get("translation_scan_after")
    return v if isinstance(v, str) else ""


def write_backfill_cursor(after: str) -> None:
    # translation_scan_offset 은 2026-12 까지 쓰던 행 번호 위치 — 지운다.
    _write_state({"translation_scan_after": str(after or ""), "translation_scan_offset": None})


# 한도 사용량(RPD)은 시간 칸('YYYY-MM-DDTHH', UTC)마다 센다. 하루 한도는 태평양 자정부터의 칸만 센다(rate_limiter._today_sum) —
# 태평양 하루는 서머타임이 끝나는 날 25시간이라 25시간을 두고, 지난 칸은 저장할 때 버린다.
_RPD_KEEP_HOURS = 25


def merge_rpd_state(delta: Dict[str, Dict[str, int]],
                    now: Optional[datetime.datetime] = None) -> None:
    """이번 실행에서 늘어난 한도 사용량(delta, RateLimitManager.take_rpd_delta)만 저장된 값에 더한다.

    예전에는 레인마다 시작할 때 읽은 사용량에 제 사용량을 더해 통째로 덮어썼다. Gemini 를 쓰지 않는 빠른 레인(5분마다)이
    벌크 레인보다 먼저 읽고 나중에 쓰면, 그 사이 벌크 레인이 저장한 한 회차 사용량이 지워져 하루 한도를 실제보다 적게 셌다.
    지금은 저장 직전에 다시 읽고 늘어난 만큼만 더한다 — 두 레인이 같은 순간에 저장할 때만 한쪽이 빠질 수 있다."""
    grown = {api: {k: int(v) for k, v in (b or {}).items() if isinstance(v, (int, float)) and int(v) > 0}
             for api, b in (delta or {}).items() if isinstance(b, dict)}
    grown = {api: b for api, b in grown.items() if b}
    if not grown:
        return
    cutoff = ((now or datetime.datetime.now(pytz.UTC)).astimezone(pytz.UTC)
              - datetime.timedelta(hours=_RPD_KEEP_HOURS)).strftime("%Y-%m-%dT%H")
    stored = read_rpd_state()
    merged: Dict[str, Dict[str, int]] = {}
    for api in set(stored) | set(grown):
        buckets = {str(k): int(v) for k, v in (stored.get(api) or {}).items()
                   if isinstance(v, (int, float)) and int(v) > 0} if isinstance(stored.get(api), dict) else {}
        for key, count in grown.get(api, {}).items():
            buckets[key] = buckets.get(key, 0) + count
        buckets = {k: v for k, v in buckets.items() if k >= cutoff}
        if buckets:
            merged[api] = buckets
    _write_state({"rpd": merged or None})


def read_rule_update_baseline() -> str:
    """탐지 룰 갱신 알림을 처음 켰을 때의 룰 색인 시각 — 이 색인까지의 차이는 알림 없이 맞췄다(main._rule_updates_on)."""
    v = _read_state().get("rule_update_baseline")
    return v if isinstance(v, str) else ""


def write_rule_update_baseline(built_at: str) -> None:
    _write_state({"rule_update_baseline": built_at})


def read_rule_window_baseline() -> str:
    """11차 뒤 처음 룰을 비교한 시각 — 그때 이미 사이트 창 밖이던 행은 첫 비교를 알림 없이 맞춘다(rule_refresh.outside_before)."""
    v = _read_state().get("rule_window_baseline")
    return v if isinstance(v, str) else ""


def write_rule_window_baseline(at: str) -> None:
    _write_state({"rule_window_baseline": at})


def read_rule_units_seen() -> Dict[str, str]:
    """새로 넣은 룰 출처(묶음)를 처음 본 색인 시각 — 그때부터 36시간은 그 출처의 룰로 알리지 않는다(rule_refresh.quiet_units)."""
    v = _read_state().get("rule_units_seen")
    return {str(k): str(t) for k, t in v.items()} if isinstance(v, dict) else {}


def write_rule_units_seen(seen: Dict[str, str]) -> None:
    _write_state({"rule_units_seen": dict(seen)})
