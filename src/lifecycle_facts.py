"""AI 분석 지시문의 제품 수명주기 근거(13차) — 화면 · build_context.js 와 같은 판정(docs/js/lifecycle.js)을 Node 로 부른다.

파이썬으로 다시 만들지 않는다 — 판정이 화면과 갈라지지 않게(build_context.js 의 원칙과 같다). Node 가 없거나 실패하면 그 실행
동안은 None 을 돌려주고(근거에서 수명주기 칸을 뺀다), 경고는 한 번만 남긴다. 수명주기 데이터는 저장소의 data/lifecycle.json ·
lifecycle_aliases.json(제품 수명주기 워크플로가 갱신)이다.
"""
import datetime
import json
import os
import shutil
import subprocess
from typing import Dict, List, Optional

from fields import meaningful
from logger import logger

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HELPER = os.path.join(_ROOT, "src", "eol_facts.js")
LIFECYCLE = os.path.join(_ROOT, "data", "lifecycle.json")
ALIASES = os.path.join(_ROOT, "data", "lifecycle_aliases.json")
_TIMEOUT = 20
_MAX_LINES = 6
# 지원이 끝난 판부터 — 지시문 · 대응 방안 채움(analysis_check.lifecycle_eol)이 이 줄 꼴을 읽는다.
_ORDER = {"EOL": 0, "EXTENDED_SUPPORT": 1, "SECURITY_SUPPORT": 2, "ACTIVE": 3}

_disabled = False


def _today() -> str:
    return datetime.datetime.now(datetime.timezone.utc).date().isoformat()


def format_lines(entries: List[Dict]) -> List[str]:
    """판정 → 근거 줄. 지원 종료(EOL) · 연장 지원 · 보안 지원만 · 지원 중 순서, 같은 줄은 한 번, 최대 _MAX_LINES 줄."""
    out: List[str] = []
    known = [e for e in entries if isinstance(e, dict) and e.get("status") in _ORDER]
    for e in sorted(known, key=lambda e: _ORDER[e["status"]]):
        name = " ".join(x for x in (str(e.get("product") or "").strip(), str(e.get("cycle") or "").strip()) if x)
        if not name:
            continue
        eol = str(e.get("eol_date") or "").strip()
        status = e["status"]
        if status == "EOL":
            text = f"지원 종료(EOL{' ' + eol if eol else ''}) — 보안 업데이트 없음"
        elif status == "EXTENDED_SUPPORT":
            ext = str(e.get("extended_support_end") or "").strip()
            text = f"일반 지원 종료(EOL{' ' + eol if eol else ''}) · 유료 연장 지원 중" + (f"({ext}까지)" if ext else "")
        elif status == "SECURITY_SUPPORT":
            text = "보안 업데이트만 지원" + (f"({eol}까지)" if eol else "")
        else:
            text = "지원 중" + (f"(예정 종료일 {eol})" if eol else "")
        supported = [str(c) for c in e.get("supported") or [] if str(c).strip()]
        if supported and status in ("EOL", "EXTENDED_SUPPORT"):
            text += f" · 아직 지원되는 판: {', '.join(supported)}"
        line = f"- {name}: {text}"
        if line not in out:
            out.append(line)
    more = len(out) - _MAX_LINES
    return out[:_MAX_LINES] + ([f"- (+{more} more)"] if more > 0 else [])


def lines_for(cve: Dict, fixes: Optional[Dict] = None) -> Optional[List[str]]:
    """CVE 하나의 수명주기 근거 줄 — 이어진 판이 없으면 [](근거에 '없음'으로 적는다), 판정을 못 하면 None."""
    global _disabled
    if _disabled:
        return None
    node = shutil.which("node")
    if not node or not os.path.exists(LIFECYCLE) or not os.path.exists(HELPER):
        _disabled = True
        logger.warning(f"제품 수명주기 판정을 쓸 수 없다(node {'있음' if node else '없음'} · "
                       f"{os.path.basename(LIFECYCLE)} {'있음' if os.path.exists(LIFECYCLE) else '없음'}) — "
                       f"이번 실행의 AI 분석은 수명주기 근거 없이 만든다")
        return None
    affected = [{"vendor": meaningful(a.get("vendor")) or "", "product": meaningful(a.get("product")) or "",
                 "versions": meaningful(a.get("versions")) or ""}
                for a in cve.get("affected") or [] if isinstance(a, dict)]
    payload = {"today": _today(), "affected": affected, "packages": fixes if isinstance(fixes, dict) else {}}
    try:
        done = subprocess.run([node, HELPER, LIFECYCLE, ALIASES], input=json.dumps(payload, ensure_ascii=False),
                              capture_output=True, text=True, timeout=_TIMEOUT, encoding="utf-8")
        if done.returncode != 0:
            raise RuntimeError((done.stderr or "").strip()[-300:] or f"종료 코드 {done.returncode}")
        result = json.loads(done.stdout or "{}")
    except Exception as e:
        _disabled = True
        logger.warning(f"제품 수명주기 판정(Node)이 실패했다 — 이번 실행의 AI 분석은 수명주기 근거 없이 만든다: {e}")
        return None
    return format_lines(result.get("entries") or [])
