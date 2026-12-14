import datetime
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Tuple

import pytz
from google import genai
from google.genai import types

import ai_provenance
import analysis_check
import enrichment_sources
import feed
import package_index
import pipeline
import risk
import rule_refresh
import signal_snapshot
import state as pstate
import translation
from pages import cve_url as _cve_url
from pages import dashboard_url as _dashboard_url
from collector import Collector
from config import config
from store import Store, create_store
from store.base import SITE_DAYS
from logger import logger
from notifier import SlackNotifier
from rate_limiter import (gemini_backoff, gemini_error_kind, rate_limit_manager)
from report import make_analysis, report_state as _report_state
from rule_manager import RuleManager
from rule_manager import built_at as rule_manager_built_at
from rule_manager import index_ok as rule_manager_index_ok
from rule_manager import indexed_ids as rule_manager_ids
from rule_manager import index_units as rule_manager_units
from rule_manager import missing as rule_manager_missing

KST = pytz.timezone('Asia/Seoul')

# Gemini 클라이언트는 처음 쓸 때 만든다(_gemini) — main 을 들여오기만 해서는 만들지 않는다. 검사는 여기에 가짜를 넣는다.
gemini_client = None
_GEMINI_LOCK = threading.Lock()


def _new_gemini_client():
    try:
        return genai.Client(
            api_key=os.environ.get("GEMINI_API_KEY"),
            http_options=types.HttpOptions(timeout=120_000),
        )
    except Exception:
        return genai.Client(api_key=os.environ.get("GEMINI_API_KEY"))


def _gemini():
    """Gemini 클라이언트 — 처음 부를 때 한 번만 만든다. 번역 묶음이 여러 스레드에서 동시에 부르므로 잠가서 만든다."""
    global gemini_client
    if gemini_client is None:
        with _GEMINI_LOCK:
            if gemini_client is None:
                gemini_client = _new_gemini_client()
    return gemini_client


_TOKENS_PER_ITEM = 250


def _translation_budget() -> int:
    batch = max(1, config.PERFORMANCE["translation_batch_size"])
    reserve = config.PERFORMANCE["translation_daily_reserve"]
    minutes = config.PERFORMANCE["translation_minutes"]

    best = 0
    for _model, key in _TRANSLATION_STAGES:
        allowed = int(rate_limit_manager.daily_headroom(key) * (1 - reserve)) * batch
        tpm = rate_limit_manager.minute_token_headroom(key)
        if tpm:
            allowed = min(allowed, (tpm // _TOKENS_PER_ITEM) * minutes)
        best = max(best, allowed)
    return max(0, best)


def translate_tracked(db: Store, deadline_ts: float) -> int:
    stop_ts = min(deadline_ts,
                  time.time() + config.PERFORMANCE["translation_minutes"] * 60)
    if time.time() > stop_ts:
        logger.info("번역 생략 (시간 예산 도달)")
        return 0
    budget = _translation_budget()
    if budget <= 0:
        logger.warning("번역 생략 — 번역 모델의 일일 한도(RPD)가 남아 있지 않다")
        return 0

    pool = max(1, config.PERFORMANCE["translation_backfill_pool"])
    total = db.count_tracked()
    logger.info(f"🈯 번역 예산: 최대 {budget:,}건 · {(stop_ts - time.time()) / 60:.0f}분 "
                f"(추적 {total:,}행)")

    run = {"sent": 0, "failed": 0, "unusable": 0, "seen": set(),
           "done": {"우선": 0, "차례": 0, "제목": 0}}
    scanned_total = 0
    windows = (total // pool + 2) if total else 25
    try:
        # 1) 먼저 — 알림 등급(T0 · T1)이거나 최근 공개된 CVE 중 한국어 제목이 없는 것.
        #    CVE 번호 순서로만 돌면 새 알림(번호가 큰 행)이 한 바퀴를 기다린다.
        days = config.PERFORMANCE["translation_priority_days"]
        since = (datetime.datetime.now(datetime.timezone.utc).date()
                 - datetime.timedelta(days=days)).isoformat()
        rows = db.get_translation_priority_candidates(limit=budget, since=since,
                                                      rule=translation.TITLE_RULE)
        items = [translation.make_item(r['id'], r['last_alert_state'] or {})
                 for r in rows if _wanted(r, run)]
        if items:
            logger.info(f"🈯 우선 번역 {len(items)}건 (알림 등급 · 최근 {days}일 공개 · 한국어 제목 없음)")
            _translate_items(db, items, stop_ts, run, "우선")

        # 2) 그다음 — CVE 번호 순서로 돈다(제목 · 설명 중 하나라도 한국어가 아닌 행). 저장소가 그런 행만 꺼낸다 —
        #    예전에는 표 전체(2026-12 약 2만 2천 행)를 200행씩 읽어 여기서 골랐다. 이어 볼 곳은 마지막으로 본 CVE 번호다.
        while (run["sent"] < budget and time.time() < stop_ts and windows > 0
               and not _translation_exhausted()):
            windows -= 1
            after = pstate.read_backfill_cursor()
            candidates = db.get_translation_backfill_candidates(limit=pool, after=after,
                                                                rule=translation.TITLE_RULE)
            if not candidates:
                if after:
                    pstate.write_backfill_cursor("")
                    logger.info(f"번역: {after} 뒤로 번역할 행 없음 — 다음 회차는 처음부터")
                else:
                    logger.info("번역: 번역할 행 없음 (제목 · 설명 모두 한국어이거나 답을 쓸 수 없었던 행뿐)")
                break

            items = []
            last = after
            looked = 0
            for row in candidates:
                looked += 1
                last = row['id']
                if not _wanted(row, run):
                    continue
                items.append(translation.make_item(row['id'], row.get('last_alert_state') or {}))
                if len(items) >= budget - run["sent"]:
                    break

            wrapped = looked == len(candidates) and len(candidates) < pool
            pstate.write_backfill_cursor("" if wrapped else last)
            scanned_total += looked

            if items:
                logger.info(f"🈯 영문 {len(items)}건 처리 "
                            f"(CVE 번호 순서 — {after or '처음'} 다음부터 후보 {looked}행)")
                _translate_items(db, items, stop_ts, run, "차례")

            if wrapped:
                logger.info("번역: 번역할 행을 끝까지 봤다 — 다음 회차는 처음부터")
                break

        # 3) 마지막 — '제품 이름 + 취약점' 제목을 다시 만든다. 남은 한도 안에서 회차마다 조금씩.
        #    제품 이름은 지금 제목 그대로 두고 모델에게는 유형만 받는다(translation.asks_type).
        _regenerate_generic_titles(db, budget, stop_ts, run)
    except Exception as e:
        logger.warning(f"번역 중단(오류): {e}")

    if _translation_exhausted():
        logger.warning("번역 중단 — 일일 한도(RPD/TPD) 소진. 남은 대상은 한도가 "
                       "풀린 뒤 다음 회차가 이어받는다 (이어 볼 CVE 번호는 저장돼 있다)")
    done = sum(run["done"].values())
    if done:
        db.request_full_export()
    by = run["done"]
    logger.info(f"🈯 번역 완료: {done:,}건 한글화 (우선 {by['우선']:,} · 차례 {by['차례']:,} · "
                f"제목 다시 만들기 {by['제목']:,}) · 답 없음 {run['failed']:,}건(다음 회차가 다시 보낸다) · "
                f"쓸 수 없는 답 {run['unusable']:,}건 · 번호 순서 후보 {scanned_total:,}행 · "
                f"{'다음 export는 전량' if done else '변경 없음'}")
    return done


def _wanted(row: Dict, run: Dict) -> bool:
    state = row.get('last_alert_state') or {}
    return (row['id'] not in run["seen"] and translation.wants(state)
            and not translation.tried(state))


def _translate_items(db: Store, items: List[Dict], stop_ts: float, run: Dict, label: str) -> None:
    run["seen"].update(it['id'] for it in items)
    run["sent"] += len(items)
    answers = generate_korean_summaries_batch(items, deadline_ts=stop_ts)
    patches = []
    for it in items:
        answer = answers.get(it['id'])
        if answer is None:
            run["failed"] += 1  # 답이 없었다(오류 · 한도 · 시간 초과) — 표시하지 않는다. 다음 회차가 다시 보낸다
            continue
        patch = translation.review(it, answer)
        patches.append({"id": it['id'], "patch": patch})
        if "title_ko" in patch or "desc_ko" in patch:
            run["done"][label] += 1
        if "ko_tried" in patch:
            run["unusable"] += 1
    if patches:
        db.patch_states(patches, "번역")


def _regenerate_generic_titles(db: Store, budget: int, stop_ts: float, run: Dict) -> None:
    cap = min(config.PERFORMANCE["translation_regen_per_run"], budget - run["sent"])
    if cap <= 0 or time.time() >= stop_ts or _translation_exhausted():
        return
    # 끝이 '취약점'인 제목을 cap 의 5배까지 본다 — 유형이 있는 제목은 '지금 규칙으로 봄'(ko_rule)으로 적어
    # 다음 회차부터 꺼내지 않는다. 그래서 한 번 다 보고 나면 이 조회는 새로 쌓인 것만 돌려준다.
    rows = db.get_title_regen_candidates(limit=cap * 5, rule=translation.TITLE_RULE)
    items, checked = [], []
    for row in rows:
        state = row.get('last_alert_state') or {}
        if row['id'] in run["seen"]:
            continue
        if not translation.is_generic_title(state.get('title_ko')):
            checked.append({"id": row['id'], "patch": {"ko_rule": translation.TITLE_RULE}})
        elif len(items) < cap:
            items.append(translation.make_item(row['id'], state))
    if checked:
        db.patch_states(checked, "제목 확인")
    if items:
        logger.info(f"🈯 제목 다시 만들기 {len(items)}건 ('제품 이름 + 취약점' → 제품 이름은 그대로 두고 유형만 · "
                    f"회차당 최대 {config.PERFORMANCE['translation_regen_per_run']}건)")
        _translate_items(db, items, stop_ts, run, "제목")


def _translation_exhausted() -> bool:
    return all(rate_limit_manager.is_rpd_exhausted(key)
               for _model, key in _TRANSLATION_STAGES)


_NO_AFC = types.AutomaticFunctionCallingConfig(disable=True)

_TRANSLATION_STAGES = config.TRANSLATION_MODELS

_TR_STAGE_ADVANCE = ("skip", "rate", "transient")


_gemini_backoff = gemini_backoff


_gemini_error_kind = gemini_error_kind


_TR_LOCK = threading.Lock()
_TR_STATS: Dict[str, int] = {}
_TR_LABELS = [("en_rpd", "일일한도"), ("en_rate", "분당한도"), ("en_transient", "서버오류"),
              ("en_deadline", "시간초과"), ("en_parse", "답 형식 깨짐"), ("en_empty", "빈 답"),
              ("en_missing", "답에서 빠짐"), ("en_other", "기타")]
_TR_REASON_KEY = {"skip": "en_rpd", "rate": "en_rate", "transient": "en_transient",
                  "empty": "en_empty", "other": "en_other"}


def _tr_bump(key: str, n: int = 1) -> None:
    if n <= 0:
        return
    with _TR_LOCK:
        _TR_STATS[key] = _TR_STATS.get(key, 0) + n


def _log_translation_summary() -> None:
    with _TR_LOCK:
        snap = dict(_TR_STATS)
    ok = snap.get("ok", 0)
    missed = sum(snap.get(k, 0) for k, _ in _TR_LABELS)
    if not (ok or missed):
        return
    breakdown = " · ".join(f"{label} {snap.get(key, 0)}" for key, label in _TR_LABELS)
    rpd = " · ".join(
        f"{model} {u:,}/{l:,}"
        for model, u, l in ((m,) + rate_limit_manager.rpd_status(k) for m, k in _TRANSLATION_STAGES)
    )
    logger.info(f"🈯 번역 요약(누적): 답 받음 {ok}건 · 답 없음 {missed}건 "
                f"({breakdown}) — 답 없는 항목은 다음 회차가 다시 보낸다 · RPD {rpd}")


def generate_korean_summaries_batch(items: List[Dict],
                                    deadline_ts: Optional[float] = None) -> Dict[str, Tuple[str, str]]:
    """모델이 답한 항목만 {id: (제목, 설명)} 으로 돌려준다 — 오류 · 한도 · 시간 초과 · 답에서 빠진 항목은 없다.

    실패를 원문으로 채워 돌려주면 부르는 쪽은 '모델이 영어로 답했다'와 구별하지 못한다. 2026-11 까지 그래서
    실패한 행에 '시도함'이 붙어 다시는 번역되지 않았다.
    """
    results: Dict[str, Tuple[str, str]] = {}
    if not items:
        return results

    batch_size = config.PERFORMANCE["translation_batch_size"]
    # 유형만 묻는 항목(유형 없는 제목 다시 만들기)과 번역할 항목은 지시문이 달라 한 묶음에 섞지 않는다.
    groups = ([it for it in items if not translation.asks_type(it)],
              [it for it in items if translation.asks_type(it)])
    chunks = [g[i:i + batch_size] for g in groups for i in range(0, len(g), batch_size)]
    total_chunks = len(chunks)
    concurrency = max(1, config.PERFORMANCE["translation_concurrency"])
    logger.info(f"번역: {len(items)}건 → 배치 {total_chunks}청크 "
                f"(배치 {batch_size}건, 동시 {concurrency}콜)")
    started = time.time()
    lock = threading.Lock()
    state = {"done": 0, "deadline_warned": False, "broken": 0, "partial": 0, "empty": 0}


    def _do_chunk(chunk: List[Dict]) -> Dict[str, Tuple[str, str]]:
        out: Dict[str, Tuple[str, str]] = {}
        if deadline_ts is not None and time.time() > deadline_ts:
            with lock:
                if not state["deadline_warned"]:
                    logger.warning(f"⏰ 번역 시간 예산 도달 — 남은 ~{total_chunks - state['done']}청크는 "
                                   f"다음 회차가 보낸다")
                    state["deadline_warned"] = True
            _tr_bump("en_deadline", len(chunk))
            return out
        try:
            parsed, reason = _translate_chunk(chunk, retry_on_transient=True)
            if parsed is not None:
                out.update(parsed)
                _tr_bump("ok", len(parsed))
                _tr_bump("en_missing", len(chunk) - len(parsed))
                if len(parsed) < len(chunk):
                    with lock:
                        state["partial"] += 1
            elif reason == "parse":
                # 한 건씩 다시 보내지 않는다 — 묶음 하나가 7번(503 이 겹치면 25번) 호출이 되어 회차 시간을 다 썼다.
                with lock:
                    state["broken"] += 1
                _tr_bump("en_parse", len(chunk))
            else:
                if reason == "empty":
                    with lock:
                        state["empty"] += 1
                _tr_bump(_TR_REASON_KEY.get(reason, "en_other"), len(chunk))
        except Exception as e:
            logger.warning(f"번역 청크 실패 — 다음 회차가 다시 보낸다: {e}")
            _tr_bump("en_other", len(chunk) - len(out))
        with lock:
            state["done"] += 1
            done = state["done"]
        if done % 5 == 0 or done == total_chunks:
            logger.info(f"번역 진행: {done}/{total_chunks} 청크 ({time.time() - started:.0f}초)")
        return out

    with ThreadPoolExecutor(max_workers=concurrency) as ex:
        for out in ex.map(_do_chunk, chunks):
            results.update(out)

    if state["broken"] or state["partial"] or state["empty"]:
        logger.info(f"번역: 답을 읽지 못한 묶음 {state['broken']}개 · 빈 답 묶음 {state['empty']}개 · "
                    f"일부만 읽은 묶음 {state['partial']}개 — 못 읽은 항목은 다음 회차가 다시 보낸다")
    _log_translation_summary()
    return results


def _thinking_off():
    """번역 · 요약 요청의 생각(thinking)을 끄는 설정 — Gemma 4 는 thinking_level 'minimal' 이 끔, 'high' 가 켬이다.

    2026-12 운영: 설정 없이 보내면 생각이 출력 한도(3,072)를 거의 다 써서(생각 3,069) 답 글자가 없었다(끝난 이유 MAX_TOKENS).
    번역 · 두 줄 요약은 생각이 필요 없는 일이다. SDK 가 이 설정을 만들지 못하면 설정 없이 보낸다.
    """
    try:
        return types.ThinkingConfig(thinking_level="minimal")
    except Exception as e:
        logger.warning(f"번역: 생각 끄기 설정을 만들지 못했다 — 설정 없이 보낸다: {e}")
        return None


_TR_THINKING = _thinking_off()


def _translation_config():
    extra = {"thinking_config": _TR_THINKING} if _TR_THINKING is not None else {}
    return types.GenerateContentConfig(
        max_output_tokens=3072,
        temperature=0.3,
        safety_settings=[types.SafetySetting(
            category="HARM_CATEGORY_DANGEROUS_CONTENT",
            threshold="BLOCK_NONE"
        )],
        automatic_function_calling=_NO_AFC,
        **extra,
    )


def _thinking_refused(msg: str) -> bool:
    return ("400" in msg or "INVALID_ARGUMENT" in msg) and "thinking" in msg.lower()


def _generate_translation(client, model: str, prompt: str, limiter_key: str):
    """번역 요청 하나. 모델이 생각 끄기 설정을 받지 않으면(400 · thinking) 이 실행 동안은 설정 없이 다시 보낸다."""
    global _TR_THINKING
    try:
        return client.models.generate_content(model=model, contents=prompt, config=_translation_config())
    except Exception as e:
        if _TR_THINKING is None or not _thinking_refused(str(e)):
            raise
        logger.warning(f"번역: {model} 이 생각 끄기(thinking_level=minimal)를 받지 않는다 — 이번 실행은 설정 없이 보낸다: {e}")
        _TR_THINKING = None
        if not rate_limit_manager.check_and_wait(limiter_key):
            raise
        return client.models.generate_content(model=model, contents=prompt, config=_translation_config())


def _enum_name(value) -> str:
    if value is None or value == "":
        return "-"
    return str(getattr(value, "name", None) or value)


def _empty_reply_detail(response) -> str:
    """글자가 없는 답의 까닭을 가릴 거리 — 끝난 이유 · 입력 차단 이유 · 안전 차단 · 답 조각 종류 · 토큰 수(입력 · 출력 · 생각).

    2026-12-04 운영 bulk-lane 한 회차에서 답을 못 받은 93건 중 66건이 '답 형식 깨짐'이었고 gemma-4-26b 의 0자 답이 보였다.
    출력 한도를 생각 토큰이나 반복이 다 쓴 것(MAX_TOKENS)인지, 차단인지, 정상 종료인데 비었는지는 응답을 봐야 안다.
    """
    out = []
    feedback = getattr(response, "prompt_feedback", None)
    block = getattr(feedback, "block_reason", None) if feedback is not None else None
    if block is not None:
        msg = getattr(feedback, "block_reason_message", None)
        out.append(f"입력 차단 {_enum_name(block)}" + (f"({msg})" if msg else ""))
    candidates = list(getattr(response, "candidates", None) or [])
    out.append(f"후보 {len(candidates)}개")
    if candidates:
        cand = candidates[0]
        finish = f"끝난 이유 {_enum_name(getattr(cand, 'finish_reason', None))}"
        finish_msg = getattr(cand, "finish_message", None)
        out.append(finish + (f"({finish_msg})" if finish_msg else ""))
        blocked = [_enum_name(getattr(r, "category", None))
                   for r in (getattr(cand, "safety_ratings", None) or []) if getattr(r, "blocked", False)]
        if blocked:
            out.append("안전 차단 " + ",".join(blocked))
        kinds: Dict[str, int] = {}
        for part in (getattr(getattr(cand, "content", None), "parts", None) or []):
            if getattr(part, "thought", False):
                kind = "생각"
            elif getattr(part, "text", None):
                kind = "글"
            elif getattr(part, "function_call", None) is not None:
                kind = "함수 호출"
            else:
                kind = "그 밖"
            kinds[kind] = kinds.get(kind, 0) + 1
        out.append("조각 " + (" · ".join(f"{k} {n}" for k, n in kinds.items()) or "없음"))
    usage = getattr(response, "usage_metadata", None)
    if usage is not None:
        counts = []
        for label, key in (("입력", "prompt_token_count"), ("출력", "candidates_token_count"),
                           ("생각", "thoughts_token_count")):
            value = getattr(usage, key, None)
            counts.append(f"{label} {value if value is not None else '-'}")
        out.append("토큰 " + " · ".join(counts))
    return " · ".join(out)


def _translate_chunk(chunk: List[Dict],
                     retry_on_transient: bool) -> Tuple[Optional[Dict[str, Tuple[str, str]]], str]:
    prompt, answer_key = translation.prompt_for(chunk)
    max_attempts = 3 if retry_on_transient else 1
    reason = "skip"
    for model, limiter_key in _TRANSLATION_STAGES:
        out, reason = _translate_chunk_with(chunk, prompt, model, limiter_key, max_attempts, answer_key)
        if out is not None:
            return out, "ok"
        if reason not in _TR_STAGE_ADVANCE:
            return None, reason
    return None, reason


def _translate_chunk_with(chunk: List[Dict], prompt: str, model: str, limiter_key: str,
                          max_attempts: int, answer_key: str = "title_ko"
                          ) -> Tuple[Optional[Dict[str, Tuple[str, str]]], str]:
    for attempt in range(1, max_attempts + 1):
        try:
            # 한도 자리를 잡기 전에 만든다 — 만들다 실패하면(기타 오류) 자리를 쓰지 않고 다음 회차가 다시 보낸다.
            client = _gemini()
            if not rate_limit_manager.check_and_wait(limiter_key):
                return None, "skip"
            response = _generate_translation(client, model, prompt, limiter_key)
            tokens = 0
            usage = getattr(response, "usage_metadata", None)
            if usage is not None:
                tokens = getattr(usage, "total_token_count", 0) or 0
            rate_limit_manager.record_call(limiter_key, tokens_used=tokens)

            text = response.text or ""
            if not text.strip():
                # 빈 답 — 왜 비었는지(끝난 이유 · 차단 · 토큰 수)를 남긴다. 동작은 '답 형식 깨짐'과 같다: 다음 모델로
                # 넘기지 않고, 표시 없이 다음 회차가 다시 보낸다.
                logger.warning(f"일괄 번역 빈 답({model}): {_empty_reply_detail(response)}")
                return None, "empty"
            # 깨진 답에서도 온전한 항목은 쓴다. 못 읽은 항목은 넣지 않는다 — 다음 회차가 다시 보낸다.
            answers = translation.parse_batch_answer(text, len(chunk), answer_key)
            out = {chunk[n - 1]['id']: answer for n, answer in answers.items()}
            if not out:
                sample = re.sub(r"\s+", " ", text).strip()
                logger.warning(f"일괄 번역 답을 읽지 못했다({model} · {len(text)}자): {sample[:160]!r}")
                return None, "parse"
            return out, "ok"

        except Exception as e:
            msg = str(e)
            kind = _gemini_error_kind(msg)
            if kind == "rpd":
                rate_limit_manager.mark_rpd_exhausted(limiter_key)
                logger.warning(f"일괄 번역 일일 한도(RPD) 소진: {model}")
                return None, "skip"
            if kind in ("rate", "transient") and attempt < max_attempts:
                wait = _gemini_backoff(kind, attempt, msg)
                logger.warning(f"일괄 번역 {kind} 오류({model} {attempt}/{max_attempts}): {e} → {wait:.0f}s 후 재시도")
                time.sleep(wait)
                continue
            logger.warning(f"일괄 번역 청크 실패({model} {kind}): {e}")
            return None, kind
    return None, "api"


def _recheck_soon() -> str:
    return (datetime.datetime.now(KST) - datetime.timedelta(days=6)).isoformat()


def _rule_updates_on(built: str) -> bool:
    """탐지 룰 갱신 알림을 켤 색인인가. 이 기능을 처음 켠 회차의 색인까지 쌓인 차이(운영 2026-12-01 기준 옛 판이 실린 CVE
    57건)는 알림 없이 화면만 맞추고, 그 뒤에 새로 만든 색인부터 알린다 — 새 알림을 켤 때 이력부터 채우는 규칙(INVARIANTS §2)."""
    if not built:
        return False
    baseline = pstate.read_rule_update_baseline()
    if not baseline:
        pstate.write_rule_update_baseline(built)
        logger.info(f"탐지 룰 갱신 알림 기준 색인 기록({built}) — 이 색인까지의 차이는 알림 없이 맞춘다")
        return False
    return rule_refresh.after(built, baseline)


def _quiet_units(built: str) -> frozenset:
    """새로 넣은 룰 출처 중 아직 알리지 않을 것 — 처음 본 시각을 남기고(pipeline_state) 36시간은 알림 없이 맞춘다."""
    units = rule_manager_units()
    try:
        seen = pstate.read_rule_units_seen()
    except Exception as e:
        # 기록을 못 읽었으면 새 출처 전부를 조용히 둔다 — 알림 폭풍보다 늦은 알림이 낫다.
        logger.warning(f"새 룰 출처 기록 조회 실패({e}) — 이번 회차는 새 출처의 룰로 알리지 않는다")
        return frozenset(set(units) - rule_refresh.LEGACY_UNITS)
    quiet, table = rule_refresh.quiet_units(units, built, seen)
    if table != seen:
        try:
            pstate.write_rule_units_seen(table)
            logger.info(f"새 룰 출처 {sorted(set(table) - set(seen))} 를 처음 본 색인 기록({built}) — "
                        f"{int(rule_refresh.QUIET.total_seconds() // 3600)}시간 동안 그 출처의 룰로는 알리지 않는다")
        except Exception as e:
            logger.warning(f"새 룰 출처 기록 저장 실패({e}) — 다음 회차가 다시 기록한다")
    return quiet


def _window_cutoff() -> Optional[datetime.datetime]:
    """11차 뒤 처음 룰을 비교한 시각에서 사이트 창(SITE_DAYS)을 뺀 시각 — 갱신 시각이 이보다 앞인 행은 그때 이미 창 밖이라
    룰 비교를 받지 않았다(rule_refresh.outside_before). 처음이면 지금을 남긴다. 기록을 못 읽으면 지금을 기준으로 한다 —
    알림 폭풍보다 늦은 알림이 낫다."""
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    try:
        baseline = pstate.read_rule_window_baseline()
    except Exception as e:
        logger.warning(f"사이트 창 기준 시각 조회 실패({e}) — 이번 회차는 지금 창 밖인 행의 룰 차이를 알리지 않는다")
        return rule_refresh.window_cutoff(now, SITE_DAYS)
    if not baseline:
        baseline = now
        try:
            pstate.write_rule_window_baseline(baseline)
            logger.info(f"사이트 창 기준 시각 기록({baseline}) — 그때 이미 창 밖이던 공개 룰 · KEV 행은 첫 룰 비교를 "
                        f"알림 없이 맞춘다")
        except Exception as e:
            logger.warning(f"사이트 창 기준 시각 저장 실패({e}) — 다음 회차가 다시 기록한다")
    return rule_refresh.window_cutoff(baseline, SITE_DAYS)


class _CveTitles:
    def __init__(self, db: Store):
        self.db = db

    def _title(self, cve_id: str) -> str:
        try:
            state = (self.db.get_cve(cve_id) or {}).get('last_alert_state') or {}
        except Exception as e:
            logger.warning(f"{cve_id} 제목 조회 실패: {e}")
            state = {}
        return state.get('title_ko') or state.get('title') or cve_id


class _FoundRuleAlerts(_CveTitles):
    """공식 룰 발견(탐지 룰이 없던 CVE 에 탐지 룰이 생김) — 한 회차에 묶음 기준을 넘으면 한 통으로."""

    def __init__(self, db: Store, notifier: SlackNotifier):
        super().__init__(db)
        self.notifier = notifier

    def one(self, cve_id: str, rules: Dict) -> bool:
        return self.notifier.send_official_rule_update(cve_id=cve_id, title=self._title(cve_id),
                                                       rules_info=rules, dashboard_url=_cve_url(cve_id))

    def many(self, items: List[Tuple[str, Dict]]) -> bool:
        rows = [{"id": cve_id, "title": self._title(cve_id), "engines": rule_refresh.found_labels(rules),
                 "url": _cve_url(cve_id)} for cve_id, rules in items]
        return self.notifier.send_official_rule_digest(rows, dashboard_url=_dashboard_url())


class _RuleUpdateAlerts(_CveTitles):
    """탐지 룰 갱신 알림 — 제목은 DB 의 한국어 제목, 링크는 CVE 상세."""

    def __init__(self, db: Store, notifier: SlackNotifier):
        super().__init__(db)
        self.notifier = notifier

    def one(self, cve_id: str, changes: List[Dict]) -> bool:
        return self.notifier.send_rule_update(cve_id, self._title(cve_id), changes,
                                              dashboard_url=_cve_url(cve_id))

    def many(self, items: List[Tuple[str, List[Dict]]]) -> bool:
        rows = [{"id": cve_id, "title": self._title(cve_id), "changes": found, "url": _cve_url(cve_id)}
                for cve_id, found in items]
        return self.notifier.send_rule_update_digest(rows, dashboard_url=_dashboard_url())


def check_for_official_rules(db: Store, notifier: SlackNotifier,
                             deadline_ts: Optional[float] = None) -> None:
    try:
        logger.info("=== 공식 룰 재발견 체크 시작 ===")

        rule_manager = RuleManager()
        if not rule_manager_index_ok():
            logger.warning("탐지 룰 인덱스 미적재 — 재확인을 건너뛴다 "
                           "(쿨다운을 소모하면 7일간 다시 못 본다)")
            return

        max_recheck = config.PERFORMANCE["max_rule_recheck"]
        built = rule_manager_built_at()
        # 화면의 룰 스냅샷에 지금 색인의 룰이 빠졌거나 판이 바뀐 CVE 를 먼저 본다 — 이미 탐지 룰이 있던 CVE 는 아래에서
        # 스냅샷을 바꾸고, 룰이 새 판이 됐거나 새 룰이 붙었으면 '탐지 룰 갱신'을 알린다.
        candidates, known = rule_refresh.plan(db, rule_manager_ids(), built,
                                              max_recheck, rule_manager_missing)
        known = known[:config.PERFORMANCE["max_rule_refresh"]]

        if not candidates and not known:
            logger.info("재확인 대상 없음")
            return
        logger.info(f"재확인 대상: {len(candidates)}건 · 이미 탐지 룰이 있던 CVE {len(known)}건")

        found: List[Tuple[str, Dict]] = []
        template_only = 0
        quiet_found = 0
        settled_found = 0
        quiet = _quiet_units(built)
        window = _window_cutoff()

        for record in candidates:
            if deadline_ts is not None and time.time() > deadline_ts:
                logger.warning("⏰ 시간 예산 도달 — 공식 룰 재확인 중단 "
                               "(쿨다운을 안 쓴 대상은 다음 실행이 그대로 이어받는다)")
                break
            cve_id = record['id']
            # 기준 시각에 이미 사이트 창 밖이던 행(11차 전에는 비교하지 않았다) — 그동안 생긴 탐지 룰은 알림 없이 맞추고,
            # 맞추기 전에는 갱신 시각을 건드리지 않는다(rule_refresh.outside_before).
            settle = rule_refresh.outside_before(record, window)

            try:
                rules, complete = rule_manager.search_public_only(cve_id)
                now_iso = datetime.datetime.now(KST).isoformat()
                touch = {} if settle else {"updated_at": now_iso}

                if not complete:
                    db.upsert_cve({
                        "id": cve_id,
                        "last_rule_check_at": _recheck_soon(),
                        **touch
                    })
                    continue

                # 알림은 탐지 룰(Sigma · Snort · Suricata · Splunk · YARA · CrowdSec · SIEM 분석 룰)이 처음 생겼을 때만. nuclei 점검
                # 템플릿만 찾으면 화면에 싣도록 스냅샷만 남긴다 — 템플릿은 등급 판정의 T1 근거라 새로 생기면 즉시 알림이 따로 나간다.
                # 새로 넣은 출처의 룰만 찾은 것(quiet)도 알림 없이 스냅샷만 — 출처를 넣은 날 수백 건이 한꺼번에 생긴다.
                kind = rule_refresh.found_kind(rules)
                loud = kind == "detection" and not settle and (
                    not quiet or rule_refresh.found_kind(rule_refresh.without(rules, quiet)) == "detection")

                if loud:
                    logger.info(f"✅ {cve_id}: 공식 룰 발견!")
                    # 알림은 회차 끝에 — 묶음 기준을 넘으면 한 통으로(rule_refresh.announce_found). 알림이 나간 뒤에 저장한다.
                    found.append((cve_id, rules))
                elif kind:
                    if kind == "check":
                        template_only += 1
                        logger.info(f"{cve_id}: nuclei 점검 템플릿만 — 탐지 룰이 아니라 알림 없이 스냅샷만 남긴다")
                    elif settle:
                        settled_found += 1
                        logger.info(f"{cve_id}: 사이트 창 밖에 있던 행 — 그동안 생긴 탐지 룰은 알림 없이 스냅샷만 남긴다")
                    else:
                        quiet_found += 1
                        logger.info(f"{cve_id}: 새로 넣은 출처 {sorted(quiet)} 의 룰만 — 알림 없이 스냅샷만 남긴다")
                    db.upsert_cve({
                        "id": cve_id,
                        "has_official_rules": True,
                        "rules_snapshot": rules,
                        "last_rule_check_at": now_iso,
                        "updated_at": now_iso
                    })
                else:
                    db.upsert_cve({
                        "id": cve_id,
                        "last_rule_check_at": now_iso,
                        **touch
                    })

            except Exception as e:
                logger.error(f"{cve_id} 공식 룰 체크 실패: {e}")
                try:
                    db.upsert_cve({
                        "id": cve_id,
                        "last_rule_check_at": _recheck_soon(),
                        **({} if settle else {"updated_at": datetime.datetime.now(KST).isoformat()})
                    })
                except Exception as e:
                    logger.warning(f"{cve_id} 룰 재확인 쿨다운 기록 실패: {e}")
                continue

        stamp = lambda: datetime.datetime.now(KST).isoformat()  # noqa: E731
        _saved, unsent = rule_refresh.announce_found(db, found, _FoundRuleAlerts(db, notifier),
                                                     config.ALERTS["bundle_over"], stamp, _recheck_soon)
        announce = _RuleUpdateAlerts(db, notifier) if _rule_updates_on(built) else None
        live = [r for r in known if not rule_refresh.outside_before(r, window)]
        settled = [r for r in known if rule_refresh.outside_before(r, window)]
        refreshed = rule_refresh.refresh_known(
            db, rule_manager.search_public_only, live,
            now=stamp, soon=_recheck_soon,
            deadline_ts=deadline_ts, announce=announce,
            bundle_over=config.ALERTS["bundle_over"], built_at=built, quiet=quiet)
        settled_n = rule_refresh.refresh_known(
            db, rule_manager.search_public_only, settled,
            now=stamp, soon=_recheck_soon, deadline_ts=deadline_ts, touch=False) if settled else 0
        logger.info(f"=== 공식 룰 재발견 체크 완료 (탐지 룰 발견: {len(found)}건"
                    + (f"(알림 실패 — 다시 확인 {unsent}건)" if unsent else "")
                    + (f" · 새 출처 룰만(알림 없음): {quiet_found}건" if quiet_found else "")
                    + f" · nuclei 템플릿만: {template_only}건 · 스냅샷 갱신: {refreshed + settled_n}건"
                    + (f" · 사이트 창 밖이던 행(알림 없음): 발견 {settled_found}건 · 스냅샷 {settled_n}건"
                       if settled_found or settled_n else "") + ") ===")

    except Exception as e:
        logger.error(f"공식 룰 체크 프로세스 실패: {e}")


def _report_reason(state: Dict) -> str:
    return " · ".join(
        risk.TRIGGERS[k].label for k in (state.get('fired_triggers') or [])
        if k in risk.TRIGGERS) or "고위험 판정"


def _store_report(db: Store, cve_id: str, analysis: Dict, rules_info: Optional[Dict], label: str) -> bool:
    """분석은 수십 초가 걸린다 — 그 사이 fast-lane 이 바꾼 상태를 덮지 않게 analysis 키만 쓴다.
    그 사이 근거 트리거가 새로 켜졌으면(fast-lane 이 먼저 저장) 이 분석은 그 근거를 모른다 — stale 을 달아 다음에 다시 만든다."""
    try:
        now_state = (db.get_cve(cve_id) or {}).get('last_alert_state')
    except Exception as e:
        logger.warning(f"{cve_id} 분석 저장 전 상태를 다시 읽지 못했다({e}) — 읽은 상태 그대로 저장한다")
        now_state = None
    if isinstance(now_state, dict) and analysis_check.is_outdated(analysis, risk.evaluate(now_state).triggers, ()):
        analysis = {**analysis, "stale": True}
        logger.info(f"{cve_id} 분석하는 사이 근거가 새로 생겼다 — 다음 회차에 다시 만든다")
    payload = {"id": cve_id, "patch": {"analysis": analysis}}
    if rules_info:
        payload["has_official_rules"] = rules_info.get('has_official', False)
        payload["rules_snapshot"] = rules_info.get('rules')
        payload["last_rule_check_at"] = datetime.datetime.now(KST).isoformat()
    return bool(db.patch_states([payload], label))


def _attack_table_missing(what: str) -> bool:
    """ATT&CK 표가 없으면 분석을 하나도 만들 수 없다(report.make_analysis) — 행마다 시도하지 않고 그 일을 통째로 건너뛴다.
    CVE 탓이 아니므로 다시 만들기 실패 횟수도 적지 않는다(2026-12-08 운영: 표를 docs/data/ 에 둬 분석이 0건이었다)."""
    if analysis_check.table() is not None:
        return False
    logger.error(f"ATT&CK 표({analysis_check.ATTACK_PATH})가 없어 AI 분석을 만들 수 없다 — {what}을 건너뛴다. "
                 f"저장소 루트의 data/attack_techniques.json 이 있는지 확인한다")
    return True


def _analysis_headroom() -> int:
    return sum(rate_limit_manager.daily_headroom(key) for _model, key in config.ANALYSIS_MODELS)


def _quiet_report(row: Dict) -> bool:
    """알림이 한 번도 나가지 않은 T1 — get_missing_report_candidates 가 줄 뒤쪽에 둔다. T0 은 알림이 없었어도 먼저 만든다."""
    state = row.get('last_alert_state') or {}
    return not row.get('last_alert_at') and state.get('tier') != risk.T0


def backfill_reports(db: Store, deadline_ts: float, limit: int = 0) -> int:
    if all(rate_limit_manager.is_rpd_exhausted(key)
           for _model, key in config.ANALYSIS_MODELS):
        logger.warning("분석 2단 모두 소진 → 리포트 보강 생략 (다음 실행 재시도)")
        return 0
    if _attack_table_missing("리포트 보강"):
        return 0

    limit = limit or config.PERFORMANCE["analysis_per_run"]
    rows = db.get_missing_report_candidates(limit=limit)
    if not rows:
        logger.info("리포트 보강: 대상 없음")
        return 0

    left = db.count_missing_reports()
    backlog = " · ".join(f"{t} {n:,}" for t, n in sorted(left.items())) or "0"
    logger.info(f"📝 리포트 보강 대상 {len(rows)}건 (분석 없는 고위험 {backlog}건 남음)")
    made = 0
    for row in rows:
        if time.time() > deadline_ts:
            logger.warning("⏰ 시간 예산 도달 — 리포트 보강 중단 (다음 실행 이어받음)")
            break
        if _quiet_report(row) and _analysis_headroom() <= config.PERFORMANCE["analysis_refresh_reserve"]:
            # 알림 없이 조용히 들어온 T1(seed · 탐지 룰 채우기)은 새 알림 몫을 남긴 만큼만 — 줄 뒤쪽이라 여기서 멈춘다.
            logger.info(f"📝 리포트 보강: 하루 한도가 새 알림 몫({config.PERFORMANCE['analysis_refresh_reserve']}회)만 "
                        f"남아 알림 없이 들어온 행은 다음에 만든다")
            break
        state = _report_state(row)
        try:
            analysis, rules_info = make_analysis(state, _report_reason(state))
        except Exception as e:
            logger.error(f"{row['id']} 분석 실패: {e}")
            continue
        if not analysis:
            continue
        if _store_report(db, row['id'], analysis, rules_info, "리포트"):
            made += 1
    logger.info(f"📝 리포트 보강 완료: {made}/{len(rows)}건")
    if made:
        db.request_full_export()
    return made


# 다시 만들 분석이 몇 건 남았는지 셀 때 읽는 상한 — 넘으면 'N건 이상'으로 적는다(Turso 는 읽은 행 수로 센다).
_REFRESH_COUNT_CAP = 1000


def refresh_reports(db: Store, deadline_ts: float) -> int:
    """AI 분석 다시 만들기(10차) — 근거가 바뀐 분석 → 예전 판 분석, 그 안에서 KEV → T0 → T1. 예전 판은 analysis_refresh_old 가
    켜져 있을 때만 — 끄면 근거가 바뀐 분석(analysis_rule 0)만 본다(13차 반영 때는 꺼 둔다, 생각 설정 시험 뒤 켠다).

    bulk-lane 맨 끝(번역 뒤)에 돌아 남은 시간만 쓴다(17차). 새 알림이 쓸 하루 한도(analysis_refresh_reserve)를 남긴 만큼만,
    회차당 analysis_refresh_per_run 건까지만. 다시 만들지 못한 분석은 실패 횟수를 적고
    (turso_schema.REFRESH_TRIES 번이면 줄에서 빠진다), 한 회차에 잇달아 실패하면 그 회차는 멈춘다(모델 · 한도 문제로 본다).
    """
    if _attack_table_missing("분석 다시 만들기"):
        return 0
    perf = config.PERFORMANCE
    headroom = _analysis_headroom()
    room = min(perf["analysis_refresh_per_run"], headroom - perf["analysis_refresh_reserve"])
    if room <= 0:
        logger.info(f"📝 분석 다시 만들기: 하루 한도 남은 {headroom}회 — 새 알림 몫"
                    f"({perf['analysis_refresh_reserve']}회)만 남아 이번 회차는 쉰다")
        return 0
    cap = _REFRESH_COUNT_CAP
    # 판이 이 값보다 낮은 분석을 고른다 — 예전 판을 끄면 1(근거가 바뀐 분석 0 만)
    old_on = bool(perf.get("analysis_refresh_old", True))
    upto = analysis_check.ANALYSIS_RULE if old_on else 1
    paused = "" if old_on else " · 예전 판 다시 만들기는 꺼 둠(analysis_refresh_old)"
    try:
        rows = db.get_analysis_refresh_candidates(limit=room, rule=upto)
        left = db.count_analysis_refresh(upto, cap=cap) if rows else {}
    except Exception as e:
        logger.warning(f"분석 다시 만들기 대상을 읽지 못했다 — 이번 회차는 쉰다: {e}")
        return 0
    if not rows:
        logger.info(f"📝 분석 다시 만들기: 대상 없음{paused}")
        return 0

    stale, old = left.get('stale', 0), left.get('old', 0)
    more = "건 이상" if stale + old >= cap else "건"
    rest = f"근거 바뀜 {stale:,}건 · 예전 판 {old:,}{more} 남음" if old_on else f"근거 바뀜 {stale:,}{more} 남음{paused}"
    logger.info(f"📝 분석 다시 만들기 대상 {len(rows)}건 (사이트에 보이는 행 — {rest})")
    made = failed_in_row = 0
    for row in rows:
        if time.time() > deadline_ts:
            logger.warning("⏰ 시간 예산 도달 — 분석 다시 만들기 중단 (다음 실행 이어받음)")
            break
        if all(rate_limit_manager.is_rpd_exhausted(key) for _model, key in config.ANALYSIS_MODELS):
            logger.warning("분석 2단 모두 소진 — 분석 다시 만들기 중단 (다음 실행 이어받음)")
            break
        state = _report_state(row)
        old_analysis = state.get('analysis') if isinstance(state.get('analysis'), dict) else {}
        try:
            analysis, rules_info = make_analysis(state, _report_reason(state))
        except Exception as e:
            logger.error(f"{row['id']} 분석 다시 만들기 실패: {e}")
            analysis, rules_info = None, None
        if analysis and _store_report(db, row['id'], analysis, rules_info, "분석 다시 만들기"):
            made += 1
            failed_in_row = 0
            continue
        failed_in_row += 1
        tries = int(old_analysis.get('refresh_failed') or 0) + 1
        db.patch_states([{"id": row['id'], "patch": {"analysis": {**old_analysis, "refresh_failed": tries}}}],
                        "분석 다시 만들기 실패 기록")
        if failed_in_row >= 3:
            logger.warning("분석 다시 만들기가 잇달아 3건 실패 — 이번 회차는 멈춘다 (모델 · 한도 문제로 본다)")
            break
    logger.info(f"📝 분석 다시 만들기 완료: {made}/{len(rows)}건")
    if made:
        db.request_full_export()
    return made


def sweep_heavy_signals(collector: Collector, db: Store, notifier: SlackNotifier,
                        deadline_ts: float) -> List[pipeline.Outcome]:
    outcomes: List[pipeline.Outcome] = []
    cap = config.PERFORMANCE["snapshot_cap"]
    epss_index = enrichment_sources.load_epss_above(risk.EPSS_P_HIGH)

    for diff in signal_snapshot.sweep(db, cap=cap,
                                      only=[k for k, s in signal_snapshot.SOURCES.items()
                                            if not s.fast]):
        if not diff.added:
            continue
        if time.time() > deadline_ts:
            logger.warning(f"⏰ [{diff.source.label}] 시간 예산 도달 — 나머지는 다음 실행")
            break
        source = diff.source
        targets = {t: signal_snapshot.cve_of(t) for t in diff.added}
        processed: List[str] = []
        if source.untracked_only:
            # 추적 중인 CVE 는 이 출처가 맡지 않는다 — '본 것'으로만 남긴다(공식 룰 재확인이 알림 규칙대로 맡는다).
            try:
                rows, _covered = db.get_cves(list(targets.values()))
            except Exception as e:
                logger.warning(f"[{source.label}] 추적 여부 조회 실패({e}) — 이번 회차 생략")
                continue
            tracked = {c for c, row in rows.items() if (row or {}).get("last_alert_state")}
            processed += [t for t, c in targets.items() if c in tracked]
            targets = {t: c for t, c in targets.items() if c not in tracked}
        hold = diff.bulk(config.ALERTS["bundle_over"]) and not source.silent
        if hold:
            logger.info(f"[{source.label}] 새로 생긴 것 {diff.pending:,}건 — 이번 회차 알림은 묶음으로 "
                        f"(KEV 새 등재는 하나씩 · AI 분석은 리포트 보강이 뒤에 만든다)")
        records, absent = feed.fetch_records(
            list(targets.values()), workers=config.PERFORMANCE["max_workers"] * 2) if targets else ({}, set())
        if not source.retry_absent:
            processed += [t for t, c in targets.items() if c in absent]
        for token, cve_id in targets.items():
            if time.time() > deadline_ts:
                logger.warning(f"⏰ [{source.label}] 시간 예산 도달 — 나머지는 다음 실행")
                break
            record = records.get(cve_id)
            if record is None:
                continue
            try:
                st = pipeline.build_state(cve_id, record, collector, epss_index)
            except Exception as e:
                logger.warning(f"{cve_id} 상태 구성 실패: {e}")
                continue
            if st is None:
                processed.append(token)
                continue
            if source.state_flag:
                st[source.state_flag] = True
            rules_info = None
            if source.rules:
                # 룰 스냅샷을 함께 남긴다 — 없으면 공식 룰 재확인이 '룰이 없던 CVE 에 룰이 생김'으로 알린다.
                rules, complete = RuleManager().search_public_only(cve_id)
                if not complete:
                    continue
                rules_info = {"has_official": True, "rules": rules}
            out = pipeline.process(st, db, notifier,
                                   reason_prefix=f"[{source.label}] ",
                                   make_report=make_analysis,
                                   hold=hold, source=source.label,
                                   silent=source.silent, rules_info=rules_info)
            outcomes.append(out)
            if not out.needs_retry:
                processed.append(token)
        signal_snapshot.commit(db, diff, processed)
    return outcomes


def _stage_clock(started: float):
    """단계 시간 재기 — lap(이름)을 부를 때마다 앞 단계 끝에서 지금까지를 [(이름, 초)] 에 더한다."""
    laps: List[Tuple[str, float]] = []
    marks = [started]

    def lap(name: str) -> None:
        now = time.time()
        laps.append((name, now - marks[-1]))
        marks.append(now)
    return laps, lap


def _main() -> None:
    started = time.time()
    logger.info("=" * 60)
    logger.info("Argus bulk-lane 시작")
    logger.info("=" * 60)

    deadline = started + config.PERFORMANCE["bulk_deadline_minutes"] * 60
    laps, lap = _stage_clock(started)
    collector = Collector()
    db = create_store()
    notifier = SlackNotifier()
    rate_limit_manager.import_rpd_state(pstate.read_rpd_state())

    collector.fetch_kev()
    collector.fetch_vulncheck_kev()
    collector.ai_ledger = ai_provenance.load_anthropic_ledger()
    package_index.get()
    lap("준비")

    # 대조는 공식 룰 재확인 몫을 남기고 멈춘다(못 한 것은 다음 회차가 이어받는다).
    reserve = config.PERFORMANCE["rule_recheck_reserve_minutes"] * 60
    outcomes = sweep_heavy_signals(collector, db, notifier, deadline - reserve)
    if outcomes:
        logger.info(pipeline.summarize(outcomes))
    # 묶음은 대조가 끝나자마자 보낸다 — 리포트 보강 · 번역(수십 분) 뒤로 미루면 알림이 그만큼 늦는다.
    pipeline.flush_digest(db, notifier, _dashboard_url())
    lap("대조 · 묶음 알림")

    # 공식 룰 재확인 · 탐지 룰 갱신은 AI 분석 · 번역보다 먼저 — 분석 · 번역이 시간 예산을 다 써도 건너뛰지 않는다
    # (16차, 결정 기록 2026-12-13). 분석 · 번역은 남은 시간만 쓰고, 못 한 것은 다음 회차가 이어받는다.
    check_for_official_rules(db, notifier, deadline)
    lap("공식 룰 재확인")

    backfill_reports(db, deadline)
    lap("리포트 보강")

    translate_tracked(db, deadline)
    lap("번역")

    # 분석 다시 만들기(근거 바뀜 · 예전 판)는 맨 끝 — 재확인 · 새 분석 · 번역을 다 하고 남은 시간만 쓴다(17차, 결정 기록 2026-12-14).
    refresh_reports(db, deadline)
    lap("분석 다시 만들기")

    pstate.merge_rpd_state(rate_limit_manager.take_rpd_delta())

    # 단계마다 걸린 시간 — 분석 다시 만들기 회차당 상한(analysis_refresh_per_run)을 이 숫자를 보고 정한다(16차).
    logger.info("⏱ 단계 시간: " + " · ".join(f"{name} {secs:.0f}초" for name, secs in laps)
                + f" (예산 {config.PERFORMANCE['bulk_deadline_minutes']}분)")
    logger.info("=" * 60)
    logger.info(f"bulk-lane 완료 · {time.time() - started:.1f}초")
    logger.info("=" * 60)
    rate_limit_manager.print_summary()


def _notify_pipeline_failure(error: Exception) -> None:
    try:
        SlackNotifier().send_pipeline_warning(
            "🔴 Argus bulk-lane 실패", f"```{type(error).__name__}: {error}```")
    except Exception:
        pass


def main() -> None:
    try:
        _main()
    except Exception as e:
        logger.error(f"bulk-lane 최상위 실패: {e}", exc_info=True)
        _notify_pipeline_failure(e)
        # 예외를 삼키면 실행이 초록으로 끝나 실패가 Actions 목록에 보이지 않는다.
        # export · 배포 단계는 if: always() 라 이 단계가 실패해도 이어서 돈다.
        raise


if __name__ == "__main__":
    main()
