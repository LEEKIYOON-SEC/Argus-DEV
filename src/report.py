import re
from typing import Dict, List, Optional, Tuple

import analysis_check
import lifecycle_facts
import package_index
import risk
import rule_license
from analyzer import Analyzer, facts_of
from logger import logger
from rule_manager import RuleManager
from rule_manager import index_ok as rule_manager_index_ok

_MAX_FIELD = 1200
# 공격 시나리오는 단계(최대 4)를 코드가 엮은 글이라 다른 칸보다 길다 — 줄 중간에서 자르지 않게(13차 앞 분석은 악용 현황 줄도 들었다).
_MAX_SCENARIO = 2000
_MAX_MITIGATION = 6
_MAX_RULE_LINES = 6


def _clip(value, cap: int = _MAX_FIELD) -> str:
    text = str(value or "").strip()
    return text[:cap] if len(text) > cap else text


def compact(analysis: Optional[Dict]) -> Optional[Dict]:
    if not isinstance(analysis, dict):
        return None
    out = {}
    for key in ("root_cause", "scenario", "impact"):
        value = _clip(analysis.get(key), _MAX_SCENARIO if key == "scenario" else _MAX_FIELD)
        if value and value not in ("-", "정보 없음"):
            out[key] = value
    steps = [_clip(m, analysis_check.MAX_MITIGATION_TEXT) for m in (analysis.get("mitigation") or [])]
    steps = [m for m in steps if m][:_MAX_MITIGATION]
    if steps:
        out["mitigation"] = steps
    # 13차 칸 — 악용 현황(글 하나) · 노출 확인 · 탐지 방법(항목 목록). 빈 칸은 두지 않는다.
    exploitation = _clip(analysis.get("exploitation"))
    if exploitation:
        out["exploitation"] = exploitation
    for key, cap in (("exposure", analysis_check.MAX_EXPOSURE), ("detection", analysis_check.MAX_DETECTION)):
        value = analysis.get(key)
        items = [_clip(m, analysis_check.MAX_MITIGATION_TEXT) for m in (value if isinstance(value, list) else [])]
        items = [m for m in items if m][:cap]
        if items:
            out[key] = items
    return out or None


def _first(pattern: str, text, flags=re.MULTILINE) -> str:
    m = re.search(pattern, str(text or ""), flags)
    return m.group(1).strip().strip("'\"") if m else ""


def _tail(url) -> str:
    return str(url or "").rstrip("/").rsplit("/", 1)[-1].split("#")[0]


_NET_SOURCE = rule_license.SOURCE_NAMES
_CROWDSEC_BRIEF = (("crowdsec_appsec", "CrowdSec AppSec (WAF virtual patch)"), ("crowdsec_scenario", "CrowdSec scenario"))


# SIEM 분석 룰(14차) — Elastic 은 본문을 싣지 않아(라이선스) 색인이 적어 준 룰 이름(title)을 쓴다.
_SIEM_BRIEF = (("sentinel", "Microsoft Sentinel (KQL)"), ("secops", "Google SecOps (YARA-L)"), ("elastic", "Elastic (link only)"))


_SINGLE_NAME = {"sigma": (r"^title:\s*(.+)$",), "yara": (r"^\s*(?:private\s+|global\s+)*rule\s+(\w+)",),
                "splunk": (r"^name:\s*(.+)$",), "sentinel": (r"^name:\s*(.+)$",),
                "secops": (r"^\s*rule_name\s*=\s*\"([^\"]+)\"", r"^\s*rule\s+(\w+)")}
_SINGLE_LABEL = {"sigma": "Sigma", "yara": "YARA", "splunk": "Splunk ESCU", **dict(_CROWDSEC_BRIEF), **dict(_SIEM_BRIEF)}


def _single_line(key: str, rule: Dict) -> str:
    code = rule.get("code")
    patterns = _SINGLE_NAME.get(key, (r"^description:\s*(.+)$", r"^name:\s*(.+)$"))
    name = (next((found for found in (_first(p, code) for p in patterns) if found), "") or str(rule.get("title") or "")
            or _tail(rule.get("url")))
    removed = " (removed from Splunk ESCU)" if rule_license.removed(rule) else ""
    return f"{_SINGLE_LABEL.get(key, key)}: {name}{removed}"


def rules_brief(rules: Optional[Dict]) -> List[str]:
    """찾은 공개 탐지 룰 → 지시문 한 줄씩(엔진 · 이름 · SID). 룰 본문은 넘기지 않는다.
    엔진 칸(Sigma · YARA · Splunk · CrowdSec · SIEM 분석 룰)마다 첫 룰을 네트워크 룰보다 먼저 적고, 엔진 칸의 나머지 룰은 그 뒤에 적는다 —
    VulnCheck 처럼 한 CVE 에 네트워크 룰이 많으면(최대 13개) 상한(_MAX_RULE_LINES) 안에 Sigma · YARA · CrowdSec 줄이 들어가지
    못했고, 엔진 칸도 목록이 되자(12차 — Sigma 최대 14개) 한 엔진이 상한을 다 채울 수 있다."""
    if not isinstance(rules, dict):
        return []
    out: List[str] = []
    rest: List[str] = []
    for key in ("sigma", "yara", "splunk") + tuple(k for k, _ in _CROWDSEC_BRIEF + _SIEM_BRIEF):
        lines = [_single_line(key, r) for r in rule_license.as_list(rules.get(key))]
        out += lines[:1]
        rest += lines[1:]
    seen = {}
    for net in rules.get("network") or []:
        if not isinstance(net, dict):
            continue
        code = net.get("code") or ""
        sid = _first(r"\bsid\s*:\s*(\d+)", code)
        source = _NET_SOURCE.get(rule_license.source_of(net) or "", "ET Open")
        family = "Snort" if str(net.get("engine") or "").startswith("snort") else "Suricata"
        key = (source, sid or code[:80])
        if key in seen:
            if family not in seen[key]["families"]:
                seen[key]["families"].append(family)
            continue
        seen[key] = {"families": [family], "sid": sid, "msg": _first(r'\bmsg\s*:\s*"([^"]+)"', code), "source": source}
    for v in seen.values():
        name = f"sid {v['sid']}" if v["sid"] else "rule"
        out.append(f"{' · '.join(v['families'])} ({v['source']}) {name}" + (f": {v['msg']}" if v["msg"] else ""))
    out += rest
    nuclei = rules.get("nuclei")
    if isinstance(nuclei, dict):
        out.append(f"nuclei template: {_tail(nuclei.get('url')) or 'available'}")
    return out[:_MAX_RULE_LINES]


def report_state(row: Dict) -> Dict:
    """DB 행 → 분석에 넘길 상태(last_alert_state 에 빠진 기본값을 채운다) — 리포트 보강 · 다시 만들기 · 생각 설정 시험이 같이 쓴다."""
    state = row.get('last_alert_state') or {}
    state.setdefault('id', row['id'])
    state.setdefault('cvss', row.get('cvss_score') or 0.0)
    state.setdefault('epss', row.get('epss_score') or 0.0)
    state.setdefault('is_kev', bool(row.get('is_kev')))
    state.setdefault('references', [])
    state.setdefault('description', 'N/A')
    state.setdefault('title', row['id'])
    state.setdefault('title_ko', state.get('title') or row['id'])
    return state


def analysis_inputs(cve_data: Dict) -> Tuple[str, Dict, bool]:
    """분석 지시문의 근거 — 공개 탐지 룰을 먼저 찾고(10차) 수정 버전 · 제품 수명주기(13차)를 붙인다.
    (근거 글, 찾은 룰, 룰 검색이 온전했는가). 생각 설정 시험(analysis_trial)도 이 함수로 운영과 같은 근거를 만든다."""
    rules, complete = RuleManager().search_public_only(cve_data['id'])
    fixes = package_index.fixes_for(cve_data['id'])
    facts = facts_of(cve_data, fixes, rules_brief(rules), lifecycle_facts.lines_for(cve_data, fixes))
    return facts, rules, complete


def make_analysis(cve_data: Dict, reason: str) -> Tuple[Optional[Dict], Optional[Dict]]:
    """공개 탐지 룰을 먼저 찾아 근거에 넣고(10차) 분석한 뒤 검증한다. 분석을 못 만들면 (None, None)."""
    try:
        logger.info(f"AI 분석 시작: {cve_data['id']}")
        table = analysis_check.table()
        if table is None:
            logger.error(f"{cve_data['id']} ATT&CK 표가 없어 분석을 검증할 수 없다 — 만들지 않는다")
            return None, None

        facts, rules, complete = analysis_inputs(cve_data)
        rules_info = None
        if rule_manager_index_ok() and complete:
            has_official = bool(
                rules.get('network')
                or any(rules.get(k) for k in rule_license.SINGLE_ENGINES)
            )
            rules_info = {"has_official": has_official, "rules": rules}

        raw = Analyzer().analyze_cve(cve_data, facts)
        if not raw:
            logger.warning(f"{cve_data['id']} 분석 결과가 비었다 — 저장하지 않는다")
            return None, None
        checked, stats = analysis_check.finalize(raw, cve_data, facts, table)
        analysis = compact(checked)
        if not analysis or "scenario" not in analysis:
            logger.warning(f"{cve_data['id']} 분석에 쓸 만한 공격 단계가 없다 — 저장하지 않는다 "
                           f"({analysis_check.summary(stats)})")
            return None, None
        analysis["rule"] = analysis_check.ANALYSIS_RULE
        analysis["basis"] = analysis_check.basis_of(risk.evaluate(cve_data).triggers)
        logger.info(f"  분석 검증 {cve_data['id']}: {analysis_check.summary(stats)}")
        return analysis, rules_info

    except Exception as e:
        logger.error(f"{cve_data.get('id')} AI 분석 실패: {e}")
        return None, None
