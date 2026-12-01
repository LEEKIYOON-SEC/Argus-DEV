"""색인에는 있는데 화면(룰 스냅샷)에 없는 룰 채우기 (INVARIANTS §6-2).

룰 스냅샷은 CVE 를 분석하거나 다시 확인할 때만 만든다. 그래서 주간 색인(build_rule_index)에 새 룰이 들어와도 룰이
하나라도 있던 CVE 는 그대로였다. 색인이 '룰이 늘어난 CVE' 목록을 적어 넘기던 방식은 매시 실행이 그 목록을 다 보기 전에
색인을 다시 만들면 남은 CVE 를 잃었다(2026-10-22 운영 색인은 목록이 비어 CVE-2026-109618 의 Snort 룰이 화면에 나오지
않았다). 그래서 매시 실행이 대시보드에 나오는 CVE 의 스냅샷을 지금 색인과 직접 견준다 — 지금 색인으로 다시 찾으면
들어올 룰(rule_manager.missing)이 스냅샷에 없으면 다시 본다.

같은 색인으로는 CVE 마다 한 번만 본다: 마지막으로 본 시각이 색인을 만든 시각(generated_at)보다 SETTLE 이상 뒤면
넘어간다. 만든 직후에 본 것은 배포 · 캐시 때문에 옛 색인으로 봤을 수 있어 한 번 더 본다.

- 탐지 룰이 없던 CVE(nuclei 점검 템플릿만 있던 것 포함): 지금처럼 알림 예산(max_rule_recheck) 안에서 먼저 보고, 탐지 룰을
  찾으면 Slack 을 보낸다. nuclei 만 찾으면 알림 없이 스냅샷만 남긴다.
- 이미 탐지 룰이 있던 CVE: 스냅샷을 바꾸고, 룰이 새 판이 됐거나(rev · modified · version · 본문) 새 룰이 붙었으면
  '탐지 룰 갱신'을 알린다(2026-12 8차). 갱신 알림을 처음 켠 색인까지의 차이는 알림 없이 맞춘다(after · main).
"""
import datetime
import os
import re
import time
from collections import OrderedDict
from typing import Callable, Dict, List, Optional, Tuple

import rule_license
from logger import logger
from rule_manager import rule_key, version

RULE_KEYS = ("network", "sigma", "yara", "nuclei", "splunk")
# 탐지 룰 — 로그 · 트래픽 · 파일에서 공격을 찾는 룰. nuclei 는 대상에 요청을 보내 취약한지 확인하는 점검 템플릿이라 넣지 않는다
# (화면의 PUBLIC_DETECTION 과 같은 기준, DECISIONS 2026-11-23 '필터 정리'). 알림 · 주간 보고가 쓴다. DB 의 has_official_rules 는
# 예전처럼 룰 색인에서 무엇이든(nuclei 포함) 찾았다는 뜻이고, 이 구분은 저장된 스냅샷으로 한다(DB 를 고치지 않는다).
DETECTION_KEYS = ("network", "sigma", "yara", "splunk")
CHECK_KEYS = ("nuclei",)
SETTLE = datetime.timedelta(hours=1)


def has_detection(rules) -> bool:
    """룰 묶음(rules_snapshot 꼴)에 탐지 룰이 하나라도 있는가."""
    return isinstance(rules, dict) and any(rules.get(k) for k in DETECTION_KEYS)


def found_kind(rules) -> Optional[str]:
    """찾은 룰의 종류 — 'detection'(탐지 룰이 하나라도) · 'check'(nuclei 점검 템플릿만) · None(아무것도 없음)."""
    if has_detection(rules):
        return "detection"
    if isinstance(rules, dict) and any(rules.get(k) for k in CHECK_KEYS):
        return "check"
    return None


def _when(ts) -> Optional[datetime.datetime]:
    try:
        d = datetime.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return d if d.tzinfo else d.replace(tzinfo=datetime.timezone.utc)


def _order(row: Dict):
    # 중요한 것부터 — 기존 재확인(get_rule_recheck_candidates)과 같은 순서.
    return (not row.get("is_kev"), -(row.get("cvss_score") or 0), -(row.get("epss_score") or 0), row["id"])


def due(rows: Dict[str, Dict], built_at: str,
        missing: Callable[[str, object], bool]) -> Tuple[List[Dict], List[Dict]]:
    """스냅샷에 지금 색인의 룰이 빠졌고 이 색인으로 아직 다시 보지 않은 CVE — (탐지 룰이 없던 것, 이미 탐지 룰이 있던 것).

    나누는 기준은 저장된 스냅샷의 탐지 룰이다. has_official_rules 로 나누면 nuclei 만 있던 CVE 가 '이미 룰이 있던 것'이 되어,
    나중에 Snort 룰이 생겨도 알림 없이 바뀌었다.
    """
    built = _when(built_at)
    if built is None:
        return [], []
    fresh: List[Dict] = []
    known: List[Dict] = []
    for row in rows.values():
        last = _when(row.get("last_rule_check_at"))
        if last is not None and last >= built + SETTLE:
            continue
        if not missing(row["id"], row.get("rules_snapshot")):
            continue
        (known if has_detection(row.get("rules_snapshot")) else fresh).append(row)
    return sorted(fresh, key=_order), sorted(known, key=_order)


def plan(db, ids: List[str], built_at: str, max_recheck: int,
         missing: Callable[[str, object], bool]) -> Tuple[List[Dict], List[Dict]]:
    """알림을 보낼 수 있는 재확인 대상(룰이 빠진 CVE 먼저, 남는 자리는 기존 대상)과 조용히 바꿀 대상."""
    fresh: List[Dict] = []
    known: List[Dict] = []
    if ids and built_at:
        try:
            fresh, known = due(db.get_rule_rows(ids), built_at, missing)
            logger.info(f"색인에는 있는데 화면에 없는 룰 — 룰이 없던 CVE {len(fresh):,}건 · "
                        f"이미 룰이 있던 CVE {len(known):,}건")
        except Exception as e:
            logger.warning(f"룰이 빠진 CVE 조회 실패({e}) — 기존 재확인만 한다")
    fresh = fresh[:max(0, max_recheck)]
    picked = {r["id"] for r in fresh}
    rest = max_recheck - len(fresh)
    regular = [r for r in db.get_rule_recheck_candidates(limit=rest) if r["id"] not in picked] if rest > 0 else []
    return fresh + regular, known


def after(built_at: str, baseline: str) -> bool:
    """built_at 색인이 baseline 색인보다 뒤에 만들어졌는가 — 시각을 읽지 못하면 아니라고 본다."""
    a, b = _when(built_at), _when(baseline)
    return a is not None and b is not None and a > b


# ── 탐지 룰 갱신 — 스냅샷(old)과 다시 찾은 룰(new)을 견준다 ──────────────────────────────────────

# 오래된 룰이 색인의 엔진별 3건 상한 · 파일 순서 때문에 새로 화면에 들어온 것을 '새 룰'로 부르지 않는다 —
# 만든 날 · 고친 날 가운데 늦은 것이 색인보다 이만큼 앞이면 알리지 않는다(스냅샷은 그대로 바꾼다).
RECENT_DAYS = 30

_NET_META = re.compile(r"\b(metadata|rev|reference|classtype|msg|target)\s*:\s*(\"(?:[^\"\\]|\\.)*\"|[^;]*);", re.I)
_YARA_META = re.compile(r"\bmeta\s*:.*?(?=\bstrings\s*:|\bcondition\s*:)", re.S)
_DATES = re.compile(r"(?:created_at|updated_at)\s+(\d{4})_(\d{2})_(\d{2})"
                    r"|^(?:date|modified|creation_date|modification_date)\s*:\s*['\"]?(\d{4})[-/](\d{2})[-/](\d{2})"
                    r"|\b(?:date|modified)\s*=\s*\"(\d{4})[-/](\d{2})[-/](\d{2})", re.M)
_YARA_NAME = re.compile(r"^\s*(?:private\s+|global\s+)*rule\s+(\w+)", re.M)
_SID = re.compile(r"\bsid\s*:\s*(\d+)")


def detection_rules(snapshot) -> List[Dict]:
    """스냅샷의 탐지 룰(네트워크 · Sigma · YARA · Splunk) — nuclei 점검 템플릿은 뺀다."""
    snap = snapshot if isinstance(snapshot, dict) else {}
    out = [r for r in (snap.get("network") or []) if isinstance(r, dict)]
    out += [snap[k] for k in ("sigma", "yara", "splunk") if isinstance(snap.get(k), dict)]
    return out


def ident(rule: Dict) -> Tuple[str, str]:
    """판이 바뀌어도 같은 룰이면 같은 값 — 네트워크는 출처 · SID, Sigma · Splunk 는 링크(브랜치 경로라 그대로다),
    YARA 는 커밋 · 줄 범위를 뺀 파일 경로(YARA Forge 는 원 저장소에 새 커밋이 생기면 내용이 같아도 링크를 옮긴다)."""
    if (rule.get("engine") or "") == "yara":
        url = (rule.get("url") or "").split("#", 1)[0]
        return "yara", re.sub(r"/blob/[^/]+/", "/", url)
    return rule_key(rule)


def _norm(text) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip()


def _block(text: str, key: str) -> str:
    m = re.search(rf"^{key}\s*:.*?(?=^\S|\Z)", text or "", re.M | re.S)
    return _norm(m.group(0)) if m else ""


def _core(rule: Dict) -> str:
    """탐지 조건만 — 메타데이터(설명 · 참고 · 판 · 날짜)를 뺀 본문. 이것까지 같으면 '메타데이터만 바뀜'이다."""
    engine, code = rule.get("engine") or "", rule.get("code") or ""
    if engine in rule_license.NETWORK_ENGINES:
        return _norm(_NET_META.sub("", code))
    if engine == "sigma":
        return _block(code, "logsource") + " | " + _block(code, "detection")
    if engine == "splunk":
        return _block(code, "search")
    if engine == "yara":
        return _norm(_YARA_META.sub("", code))
    return _norm(code)


def _latest_date(rule: Dict) -> Optional[datetime.date]:
    found = []
    for m in _DATES.finditer(rule.get("code") or ""):
        parts = [g for g in m.groups() if g]
        try:
            found.append(datetime.date(*map(int, parts[:3])))
        except (TypeError, ValueError):
            continue
    return max(found) if found else None


def _new_enough(rule: Dict, built_at: str) -> bool:
    latest = _latest_date(rule)
    built = _when(built_at)
    if latest is None or built is None:
        return True
    return latest >= built.date() - datetime.timedelta(days=RECENT_DAYS)


def _family(rule: Dict) -> Tuple[str, str]:
    """네트워크 룰의 (묶음 이름, 판 이름) — ET Open 은 Snort 2.9 · Suricata 5 · Suricata 7 세 판이 같은 SID 다."""
    source = rule.get("source") or ""
    if source.endswith(" ET Open"):
        return "ET Open", source[:-len(" ET Open")]
    return source, ""


def _group_key(rule: Dict) -> Tuple[str, ...]:
    if (rule.get("engine") or "") in rule_license.NETWORK_ENGINES:
        m = _SID.search(rule.get("code") or "")
        return ("network", _family(rule)[0], m.group(1) if m else _norm(rule.get("code"))[:80])
    return ident(rule)


def _name(rule: Dict) -> str:
    engine = rule.get("engine") or ""
    if engine == "yara":
        m = _YARA_NAME.search(rule.get("code") or "")
        if m:
            return m.group(1)
    base = os.path.basename((rule.get("url") or "").split("#", 1)[0])
    return os.path.splitext(base)[0] or engine


_TITLES = {"sigma": "Sigma", "splunk": "Splunk ESCU", "yara": "YARA"}
_VER_WORD = {"sigma": "modified", "splunk": "version"}


def _describe(kind: str, pairs: List[Tuple[Optional[Dict], Dict]]) -> Dict:
    """한 줄 — 무엇이(출처 · SID 또는 룰 이름) 어떻게(판 old → new, 탐지 조건이 바뀌었는지) 바뀌었나."""
    first_new = pairs[0][1]
    engine = first_new.get("engine") or ""
    if engine in rule_license.NETWORK_ENGINES:
        family, _ = _family(first_new)
        m = _SID.search(first_new.get("code") or "")
        label = f"{family} SID {m.group(1)}" if m else family
        by_rev: "OrderedDict[Tuple[str, str], List[str]]" = OrderedDict()
        for old, new in pairs:
            variant = _family(new)[1]
            by_rev.setdefault((version(old) if old else "", version(new)), []).append(variant)
        parts = []
        for (old_v, new_v), variants in by_rev.items():
            rev = f"rev {old_v} → {new_v}" if (kind == "updated" and old_v) else (f"rev {new_v}" if new_v else "")
            names = " · ".join(v for v in variants if v)
            parts.append((rev, names))
        if len(parts) == 1:
            rev, names = parts[0]
            text = " ".join(x for x in (label, rev) if x) + (f" ({names})" if names else "")
        else:
            text = label + " (" + " / ".join(" ".join(x for x in (names, rev) if x) for rev, names in parts) + ")"
        shown = next((new for _old, new in pairs if "Suricata 7" in (new.get("source") or "")), first_new)
    else:
        label = f"{_TITLES.get(engine, engine)} {_name(first_new)}"
        old = pairs[0][0]
        word = _VER_WORD.get(engine, "")
        old_v, new_v = (version(old) if old else ""), version(first_new)
        if kind == "updated" and word and old_v and new_v and old_v != new_v:
            text = f"{label} {word} {old_v} → {new_v}"
        elif kind == "added" and word and new_v:
            text = f"{label} {word} {new_v}"
        else:
            text = label
        shown = first_new
    if kind == "updated":
        # 판(엔진)마다 견준다 — 한 판이라도 탐지 조건이 바뀌었으면 '탐지 조건 바뀜'.
        compared = [(old, new) for old, new in pairs if old and old.get("code") and new.get("code")]
        if compared:
            moved = any(_core(old) != _core(new) for old, new in compared)
            text += " — " + ("탐지 조건 바뀜" if moved else "메타데이터만 바뀜")
    head = f"{label} {('rev ' + version(shown)) if version(shown) and engine in rule_license.NETWORK_ENGINES else ''}".strip()
    return {"kind": kind, "label": head, "text": text, "rule": shown}


def changes(old_snapshot, new_rules, built_at: str = "") -> List[Dict]:
    """이미 탐지 룰이 있던 CVE 에서 알릴 것 — 같은 룰의 본문이 바뀐 것(갱신)과 스냅샷에 없던 룰(새 룰).

    본문이 없는 룰(라이선스를 확인하지 못해 링크만 싣는 YARA 등)은 견줄 수 없어 알리지 않는다. 사라진 룰도 알리지 않는다.
    """
    old = {ident(r): r for r in detection_rules(old_snapshot)}
    groups: "OrderedDict[Tuple, Tuple[str, List]]" = OrderedDict()
    for rule in detection_rules(new_rules):
        prev = old.get(ident(rule))
        if prev is None:
            if not _new_enough(rule, built_at):
                continue
            kind = "added"
        else:
            if not rule.get("code") or not prev.get("code") or _norm(rule["code"]) == _norm(prev["code"]):
                continue
            kind = "updated"
        groups.setdefault((kind,) + _group_key(rule), (kind, []))[1].append((prev, rule))
    found = [_describe(kind, pairs) for kind, pairs in groups.values()]
    return sorted(found, key=lambda c: 0 if c["kind"] == "updated" else 1)


def refresh_known(db, search: Callable[[str], Tuple[Dict, bool]], rows: List[Dict],
                  now: Callable[[], str], soon: Callable[[], str],
                  deadline_ts: Optional[float] = None,
                  clock: Optional[Callable[[], float]] = None,
                  announce=None, bundle_over: int = 10, built_at: str = "") -> int:
    """이미 탐지 룰이 있던 CVE 의 스냅샷을 지금 색인으로 다시 만든다. 바꾼 건수를 돌려준다.

    announce(one · many)를 주면 룰이 바뀐 CVE 를 알린다 — 한 회차에 bundle_over 건을 넘으면 한 통(many)으로.
    알림이 나간 CVE 만 새 스냅샷을 저장한다. 실패하면 '곧 다시 확인'으로 남겨 다음 확인 때 다시 알린다(공식 룰 발견과 같은 규칙).
    announce 가 없으면(갱신 알림을 처음 켠 색인) 알림 없이 스냅샷만 바꾼다.
    """
    clock = clock or time.time
    done = 0
    pending: List[Tuple[str, Dict, List[Dict]]] = []
    for row in rows:
        if deadline_ts is not None and clock() > deadline_ts:
            logger.warning("⏰ 시간 예산 도달 — 룰 스냅샷 갱신 중단 (남은 CVE 는 다음 실행이 이어받는다)")
            break
        cve_id = row["id"]
        try:
            rules, complete = search(cve_id)
        except Exception as e:
            logger.error(f"{cve_id} 룰 스냅샷 갱신 실패: {e}")
            continue
        stamp = now()
        if not complete:
            # 원문을 다 못 받았다 — 이전 스냅샷을 지키고 곧 다시 본다.
            db.upsert_cve({"id": cve_id, "last_rule_check_at": soon(), "updated_at": stamp})
            continue
        if not any(rules.get(k) for k in RULE_KEYS):
            # 색인에서 룰이 사라졌어도 이전 스냅샷은 지우지 않는다 — 못 찾은 것을 '룰 없음'으로 만들지 않는다.
            db.upsert_cve({"id": cve_id, "last_rule_check_at": stamp, "updated_at": stamp})
            continue
        found = changes(row.get("rules_snapshot"), rules, built_at) if announce is not None else []
        if found:
            pending.append((cve_id, rules, found))
            continue
        db.upsert_cve({"id": cve_id, "has_official_rules": True, "rules_snapshot": rules,
                       "last_rule_check_at": stamp, "updated_at": stamp})
        done += 1
    if pending:
        done += _announce(db, pending, announce, bundle_over, now, soon)
    return done


def _announce(db, pending, announce, bundle_over: int, now, soon) -> int:
    if len(pending) > bundle_over:
        ok = announce.many([(cve_id, found) for cve_id, _rules, found in pending]) is not False
        if not ok:
            logger.error(f"탐지 룰 갱신 묶음 전송 실패 — CVE {len(pending)}건의 새 스냅샷을 저장하지 않는다 "
                         f"(다음 확인 때 다시 알린다)")
        results = [(cve_id, rules, ok) for cve_id, rules, _found in pending]
    else:
        results = []
        for cve_id, rules, found in pending:
            ok = announce.one(cve_id, found) is not False
            if not ok:
                logger.error(f"{cve_id} 탐지 룰 갱신 알림 전송 실패 — 새 스냅샷을 저장하지 않는다 (다음 확인 때 다시 알린다)")
            results.append((cve_id, rules, ok))
    saved = 0
    for cve_id, rules, ok in results:
        stamp = now()
        if ok:
            db.upsert_cve({"id": cve_id, "has_official_rules": True, "rules_snapshot": rules,
                           "last_rule_check_at": stamp, "updated_at": stamp})
            saved += 1
        else:
            db.upsert_cve({"id": cve_id, "last_rule_check_at": soon(), "updated_at": stamp})
    return saved
