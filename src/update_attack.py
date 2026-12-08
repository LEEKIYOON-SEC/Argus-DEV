#!/usr/bin/env python3
"""MITRE ATT&CK Enterprise (STIX 2.1) → data/attack_techniques.json

AI 분석의 공격 시나리오가 적는 기법 번호를 확인하는 참조 표를 만든다(analysis_check.py). 기법(하위 기법 포함)마다
공식 영문 이름과 전술만 옮긴다 — 설명 · 탐지 · 완화 · 그룹 · 소프트웨어는 싣지 않는다. 대체된 번호(revoked)는 대체 번호를,
대체 번호 없이 폐기된 번호(deprecated)는 번호만 따로 둔다.

ATT&CK 은 한 해에 두 번쯤 새 판이 나온다. 새 판이 나오면 손으로 돌린다:
    python src/update_attack.py                    # MITRE 에서 받아 data/attack_techniques.json 을 다시 쓴다
    python src/update_attack.py --source x.json    # 받아 둔 enterprise-attack.json 으로

ATT&CK 이용 약관은 사본마다 MITRE 저작권 표기와 약관 문구를 함께 싣도록 한다 — 만든 파일에 그대로 넣는다.
"""
import argparse
import datetime as dt
import json
import os
import re
import sys
from typing import Dict, List, Optional

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_PATH = os.path.join(_ROOT, "data", "attack_techniques.json")
ATTACK_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
              "enterprise-attack/enterprise-attack.json")
SOURCE_URL = "https://github.com/mitre-attack/attack-stix-data"
TERMS_URL = "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/"
# 이용 약관 원문(TERMS_URL) — 사본에 MITRE 저작권 표기와 함께 그대로 싣는다.
LICENSE_TEXT = (
    "The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for "
    "research, development, and commercial purposes. Any copy you make for such purposes is authorized provided "
    "that you reproduce MITRE's copyright designation and this license in any such copy."
)
TRADEMARK_TEXT = "MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation."
# 새 판에서 살아 있는 기법이 이보다 적으면 잘린 파일로 보고 쓰지 않는다(20.1 은 하위 기법 포함 706개).
MIN_TECHNIQUES = 500
# 전술이 이보다 적으면 잘린 파일로 본다(20.1 은 15개).
MIN_TACTICS = 12
# 대체 번호를 따라가는 횟수 — 대체된 번호가 다시 대체된 경우.
_MAX_HOPS = 5
_TECH_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_TIMEOUT = 120


class AttackError(Exception):
    pass


def copyright_line(year: int) -> str:
    return (f"© {year} The MITRE Corporation. This work is reproduced and distributed with the permission of "
            "The MITRE Corporation.")


def _attack_id(obj: Dict) -> str:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack":
            return str(ref.get("external_id") or "")
    return ""


def parse_bundle(raw: bytes) -> Dict:
    """STIX 묶음 → {version, modified, tactics, techniques, replaced, retired}"""
    try:
        bundle = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise AttackError(f"JSON 을 읽지 못함: {e}") from e
    objects = bundle.get("objects") if isinstance(bundle, dict) else None
    if not isinstance(objects, list):
        raise AttackError("STIX 묶음이 아님(objects 없음)")

    version = modified = ""
    matrix_order: List[str] = []
    tactic_by_ref: Dict[str, Dict] = {}
    patterns: Dict[str, Dict] = {}
    revoked_by: Dict[str, str] = {}
    for obj in objects:
        kind = obj.get("type")
        if kind == "x-mitre-collection":
            version = str(obj.get("x_mitre_version") or "")
            modified = str(obj.get("modified") or "")[:10]
        elif kind == "x-mitre-matrix":
            matrix_order = list(obj.get("tactic_refs") or [])
        elif kind == "x-mitre-tactic":
            tactic_by_ref[obj.get("id")] = obj
        elif kind == "attack-pattern":
            patterns[obj.get("id")] = obj
        elif kind == "relationship" and obj.get("relationship_type") == "revoked-by":
            revoked_by[obj.get("source_ref")] = obj.get("target_ref")
    if not re.match(r"^\d+\.\d+", version):
        raise AttackError(f"ATT&CK 판 번호를 읽지 못함: {version!r}")

    tactics: Dict[str, str] = {}
    for ref in matrix_order + sorted(set(tactic_by_ref) - set(matrix_order)):
        obj = tactic_by_ref.get(ref)
        if obj and not obj.get("revoked") and not obj.get("x_mitre_deprecated"):
            short, name = obj.get("x_mitre_shortname") or "", (obj.get("name") or "").strip()
            if short and name:
                tactics[short] = name

    alive: Dict[str, Dict] = {}
    dead: Dict[str, str] = {}   # STIX id → ATT&CK 번호
    for sid, obj in patterns.items():
        tid = _attack_id(obj)
        if not _TECH_ID.match(tid):
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            dead[sid] = tid
            continue
        phases = [p.get("phase_name") for p in obj.get("kill_chain_phases") or []
                  if p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name")]
        unknown = [p for p in phases if p not in tactics]
        if not phases or unknown:
            raise AttackError(f"{tid}: 전술이 없거나 모르는 전술 {unknown}")
        name = (obj.get("name") or "").strip()
        if not name:
            raise AttackError(f"{tid}: 이름 없음")
        if tid in alive:
            raise AttackError(f"{tid}: 살아 있는 기법이 둘")
        alive[tid] = {"name": name, "tactics": [t for t in tactics if t in phases], "_sid": sid}

    alive_by_sid = {v["_sid"]: tid for tid, v in alive.items()}
    replaced: Dict[str, str] = {}
    retired: List[str] = []
    for sid, tid in dead.items():
        if tid in alive:
            continue   # 같은 번호가 살아 있으면 살아 있는 쪽이 맞다
        target, hops = revoked_by.get(sid), 0
        while target and target not in alive_by_sid and hops < _MAX_HOPS:
            target, hops = revoked_by.get(target), hops + 1
        if target in alive_by_sid:
            replaced[tid] = alive_by_sid[target]
        else:
            retired.append(tid)
    for v in alive.values():
        v.pop("_sid")
    return {"version": version, "modified": modified, "tactics": tactics, "techniques": alive,
            "replaced": replaced, "retired": sorted(set(retired), key=_id_key)}


def _id_key(tid: str):
    main, _, sub = tid[1:].partition(".")
    return int(main), int(sub or 0)


def validate(table: Dict) -> None:
    n = len(table["techniques"])
    if n < MIN_TECHNIQUES:
        raise AttackError(f"기법이 {n}개뿐 — 잘린 파일로 보고 쓰지 않는다 (최소 {MIN_TECHNIQUES})")
    if len(table["tactics"]) < MIN_TACTICS:
        raise AttackError(f"전술이 {len(table['tactics'])}개뿐 — 잘린 파일로 보고 쓰지 않는다 (최소 {MIN_TACTICS})")


def render(table: Dict, year: int) -> str:
    """번호순으로 늘 같은 모양 — 기법 하나가 한 줄이라 새 판에서 바뀐 것만 diff 에 남는다."""
    dump = lambda v: json.dumps(v, ensure_ascii=False)
    head = {
        "_copyright": copyright_line(year),
        "_license": LICENSE_TEXT,
        "_trademark": TRADEMARK_TEXT,
        "_terms": TERMS_URL,
        "_source": f"MITRE ATT&CK Enterprise {table['version']} (STIX 2.1) · {SOURCE_URL}",
        "_note": "기법 번호 · 공식 영문 이름 · 전술만 옮겼다. 손으로 고치지 않는다 — src/update_attack.py 가 만든다.",
        "version": table["version"],
        "modified": table["modified"],
    }
    lines = ["{"]
    lines += [f" {dump(k)}: {dump(v)}," for k, v in head.items()]
    lines.append(f' "tactics": {dump(table["tactics"])},')
    techs = sorted(table["techniques"].items(), key=lambda kv: _id_key(kv[0]))
    lines.append(' "techniques": {')
    lines += [f"  {dump(tid)}: {dump(v)}{',' if i < len(techs) - 1 else ''}" for i, (tid, v) in enumerate(techs)]
    lines.append(" },")
    reps = sorted(table["replaced"].items(), key=lambda kv: _id_key(kv[0]))
    lines.append(' "replaced": {')
    lines += [f"  {dump(old)}: {dump(new)}{',' if i < len(reps) - 1 else ''}" for i, (old, new) in enumerate(reps)]
    lines.append(" },")
    lines.append(f' "retired": {dump(table["retired"])}')
    lines.append("}")
    return "\n".join(lines) + "\n"


def _download(url: str) -> bytes:
    import requests  # 받을 때만 — 테스트 · --source 는 네트워크를 쓰지 않는다
    r = requests.get(url, timeout=_TIMEOUT, headers={"User-Agent": "argus-attack"})
    r.raise_for_status()
    return r.content


def _current(path: str) -> Optional[str]:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="MITRE ATT&CK Enterprise → data/attack_techniques.json")
    parser.add_argument("--source", help="받아 둔 enterprise-attack.json (없으면 MITRE 에서 받는다)")
    parser.add_argument("--out", default=OUT_PATH)
    parser.add_argument("--dry-run", action="store_true", help="읽고 검증만 하고 쓰지 않는다")
    args = parser.parse_args(argv)
    try:
        if args.source:
            with open(args.source, "rb") as f:
                raw = f.read()
        else:
            raw = _download(ATTACK_URL)
        table = parse_bundle(raw)
        validate(table)
    except (OSError, AttackError) as e:
        print(f"ATT&CK 표를 만들지 못함: {e}", file=sys.stderr)
        return 1
    except Exception as e:  # 받기 실패(requests) — 기존 파일은 그대로 둔다
        print(f"ATT&CK 묶음을 받지 못함: {e}", file=sys.stderr)
        return 1
    text = render(table, dt.datetime.now(dt.timezone.utc).year)
    subs = sum(1 for tid in table["techniques"] if "." in tid)
    print(f"ATT&CK Enterprise {table['version']} ({table['modified']}) · 전술 {len(table['tactics'])}개 · "
          f"기법 {len(table['techniques'])}개(하위 기법 {subs}) · 대체 {len(table['replaced'])} · 폐기 {len(table['retired'])}")
    if args.dry_run:
        return 0
    if _current(args.out) == text:
        print("바뀐 것 없음")
        return 0
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"→ {os.path.relpath(args.out, _ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
