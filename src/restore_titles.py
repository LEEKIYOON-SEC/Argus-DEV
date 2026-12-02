#!/usr/bin/env python3
"""한 번 돌리는 정리 — 예전 ③(제목 다시 만들기)이 제품 이름까지 바꾼 제목을 되돌린다 (DECISIONS 2026-12-02 9차).

예전 ③은 '<제품 이름> 취약점' 제목을 모델에게 통째로 다시 쓰게 해서, 모델이 영향 제품 칸의 이름(CNA 가 적은 소문자 이름 ·
첫 제품)을 옮기는 일이 있었다 — 'Ivanti Sentry 취약점' → 'ivanti Sentry OS 커맨드 인젝션 취약점',
'NGINX ngx_http_v2_module 취약점' → 'F5 NGINX Plus 힙 버퍼 오버플로우 취약점'. 지금 ③은 제품 이름을 그대로 두고 유형만 붙인다.

data/title_restore.json 은 2026-12-01 운영 export 두 개(02:43 · 16:33 UTC)에 있던 '유형 없는 제목' {CVE: 제목}이다.
③은 12-01 02:43 UTC 뒤에 처음 돌았으므로, 그 뒤 바뀐 제목의 예전 모습이 모두 들어 있다.

되돌리는 행: 지금 제목이 예전 제목과 다르고, 예전 제목의 제품 이름(translation.product_part)으로 시작하지 않는 행.
  되돌리면 제목을 예전 것으로 · '지금 규칙으로 봄'(ko_rule)을 0 으로 · '시도함'(ko_tried)을 비운다 —
  다음 ③이 지금 방식으로 다시 만든다. 제품 이름이 그대로인 행(유형만 붙은 행)은 건드리지 않는다.
--dry-run: 세기만 하고 쓰지 않는다.
"""
import argparse
import json
import os
import sys
from collections import Counter
from typing import Dict, List, Tuple

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import translation
from logger import logger
from store import create_store

FILE = os.path.join(os.path.dirname(_THIS_DIR), "data", "title_restore.json")
LABELS = {
    "restore": "되돌림(제품 이름이 바뀜)",
    "kept": "그대로(제품 이름 그대로 · 유형이 붙음)",
    "same": "그대로(아직 예전 제목)",
    "other": "그대로(제목이 비었거나 글이 아님)",
    "missing": "없음(행이 지워졌거나 추적이 끝남)",
}


def load(path: str = FILE) -> Dict[str, str]:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    titles = data.get("titles") if isinstance(data, dict) else None
    if not isinstance(titles, dict):
        raise ValueError(f"{path}: 'titles' 가 없다")
    return {str(k): v for k, v in titles.items() if isinstance(v, str) and v.strip()}


def decide(old: str, state) -> str:
    """'restore' · 'kept' · 'same' · 'other' · 'missing'."""
    if not isinstance(state, dict):
        return "missing"
    now = state.get("title_ko")
    if not isinstance(now, str) or not now.strip():
        return "other"
    now, old = now.strip(), old.strip()
    if now == old:
        return "same"
    base = translation.product_part(old)
    if base and now.startswith(base):
        return "kept"
    return "restore"


def plan(titles: Dict[str, str], rows: Dict[str, Dict]) -> Tuple[List[Dict], Counter, List[Tuple[str, str, str]]]:
    patches: List[Dict] = []
    counts: Counter = Counter()
    examples: List[Tuple[str, str, str]] = []
    for cve_id, old in sorted(titles.items()):
        row = rows.get(cve_id) or {}
        state = row.get("last_alert_state")
        verdict = decide(old, state)
        counts[verdict] += 1
        if verdict != "restore":
            continue
        patches.append({"id": cve_id, "patch": {"title_ko": old, "ko_rule": 0, "ko_tried": ""}})
        examples.append((cve_id, str(state.get("title_ko")).strip(), old))
    return patches, counts, examples


def run(db, titles: Dict[str, str], dry_run: bool) -> int:
    rows, _covered = db.get_cves(list(titles))
    patches, counts, examples = plan(titles, rows)
    logger.info(f"예전 제목 목록 {len(titles):,}건 — " + " · ".join(
        f"{LABELS[k]} {counts[k]:,}" for k in LABELS if counts[k]))
    for cve_id, now, old in examples[:30]:
        logger.info(f"  {cve_id}: {now} → {old}")
    if len(examples) > 30:
        logger.info(f"  … 외 {len(examples) - 30:,}건")
    if dry_run:
        logger.info("dry-run — 쓰지 않았다")
        return 0
    if not patches:
        logger.info("되돌릴 제목 없음")
        return 0
    done = db.patch_states(patches, "제목 되돌리기")
    logger.info(f"되돌림 {done:,}/{len(patches):,}건 — 다음 ③(제목 다시 만들기)이 제품 이름은 그대로 두고 유형만 붙인다")
    if done:
        db.request_full_export()
    return done


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="예전 ③이 제품 이름까지 바꾼 제목을 되돌린다 (한 번만)")
    parser.add_argument("--dry-run", action="store_true", help="세기만 하고 쓰지 않는다")
    args = parser.parse_args(argv)
    logger.info("=" * 60)
    logger.info(f"제목 되돌리기{' (dry-run)' if args.dry_run else ''}")
    logger.info("=" * 60)
    run(create_store(), load(), args.dry_run)
    return 0


if __name__ == "__main__":
    sys.exit(main())
