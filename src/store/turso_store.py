import re
import datetime
import json
import os
import threading
from typing import Dict, List, Optional, Set, Tuple

import libsql

import translation
import turso_schema
from fields import meaningful
from logger import logger

from .base import SITE_DAYS, Store, StoreError

_JSON_COLS = ("last_alert_state", "rules_snapshot")
_COLS = ("id", "cvss_score", "epss_score", "is_kev", "last_alert_state",
         "last_alert_at", "has_official_rules", "rules_snapshot",
         "last_rule_check_at", "updated_at")
_WRITE_CHUNK = 200
_STATE_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _days_ago(days: int) -> str:
    return (datetime.datetime.now(datetime.timezone.utc)
            - datetime.timedelta(days=days)).isoformat()


def _has_vendor(state) -> int:
    if not isinstance(state, dict):
        return 0
    return int(any(meaningful(a.get("vendor"))
                   for a in (state.get("affected") or []) if isinstance(a, dict)))


class TursoStore(Store):

    def __init__(self, url: Optional[str] = None, auth_token: Optional[str] = None):
        url = (url if url is not None else os.environ.get("TURSO_DATABASE_URL", "")).strip()
        token = (auth_token if auth_token is not None
                 else os.environ.get("TURSO_AUTH_TOKEN", "")).strip()
        if not url:
            raise StoreError("TURSO_DATABASE_URL 이 설정되지 않음")
        self._lock = threading.Lock()
        try:
            self._conn = libsql.connect(database=url, auth_token=token)
        except Exception as e:
            raise StoreError(f"Turso 연결 실패: {e}") from e
        turso_schema.apply(self._conn)
        logger.info("Turso 연결 성공")

    def _query(self, sql: str, params=()) -> List[tuple]:
        try:
            with self._lock:
                return self._conn.execute(sql, params).fetchall()
        except Exception as e:
            raise StoreError(f"조회 실패: {e}") from e

    def _write(self, sql: str, params=()) -> int:
        try:
            with self._lock:
                cur = self._conn.execute(sql, params)
                self._conn.commit()
                return cur.rowcount
        except Exception as e:
            raise StoreError(f"저장 실패: {e}") from e

    @staticmethod
    def _row(values: tuple, cols=_COLS) -> Dict:
        out = dict(zip(cols, values))
        for key in _JSON_COLS:
            raw = out.get(key)
            if isinstance(raw, str) and raw:
                try:
                    out[key] = json.loads(raw)
                except ValueError:
                    out[key] = None
        if "is_kev" in out:
            out["is_kev"] = bool(out["is_kev"])
        if "has_official_rules" in out:
            out["has_official_rules"] = bool(out["has_official_rules"])
        return out

    def get_cve(self, cve_id: str) -> Optional[Dict]:
        rows = self._query(f"SELECT {', '.join(_COLS)} FROM cves WHERE id = ?", (cve_id,))
        return self._row(rows[0]) if rows else None

    def get_cves(self, cve_ids) -> Tuple[Dict[str, Dict], Set[str]]:
        ids = [str(c) for c in cve_ids if c]
        rows: Dict[str, Dict] = {}
        covered: Set[str] = set()
        if not ids:
            return rows, covered
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            marks = ",".join("?" * len(chunk))
            found = self._query(
                f"SELECT {', '.join(_COLS)} FROM cves WHERE id IN ({marks})", tuple(chunk))
            for values in found:
                row = self._row(values)
                rows[row["id"]] = row
            covered.update(chunk)
        return rows, covered

    @staticmethod
    def _params(data: Dict) -> Tuple[List[str], List]:
        cols, vals = [], []
        for key, value in data.items():
            if key not in _COLS:
                continue
            cols.append(key)
            if key in _JSON_COLS:
                vals.append(None if value is None
                            else json.dumps(value, ensure_ascii=False))
            elif key in ("is_kev", "has_official_rules"):
                vals.append(int(bool(value)))
            else:
                vals.append(value)
        if "last_alert_state" in data:
            cols.append("has_vendor")
            vals.append(_has_vendor(data.get("last_alert_state")))
        return cols, vals

    def _upsert_sql(self, data: Dict) -> Tuple[str, tuple]:
        cols, vals = self._params(data)
        if "id" not in cols:
            raise StoreError("upsert 에 id 가 없다")
        marks = ",".join("?" * len(cols))
        updates = ", ".join(f"{c}=excluded.{c}" for c in cols if c != "id")
        sql = (f"INSERT INTO cves ({', '.join(cols)}) VALUES ({marks}) "
               f"ON CONFLICT(id) DO UPDATE SET {updates}")
        return sql, tuple(vals)

    def upsert_cve(self, data: Dict) -> bool:
        try:
            sql, params = self._upsert_sql(data)
            self._write(sql, params)
            return True
        except StoreError as e:
            logger.error(f"CVE 저장 실패 ({data.get('id')}): {e}")
            return False

    def bulk_save_states(self, updates: List[Dict], label: str = "상태") -> int:
        if not updates:
            return 0
        done = 0
        for i in range(0, len(updates), _WRITE_CHUNK):
            chunk = updates[i:i + _WRITE_CHUNK]
            try:
                with self._lock:
                    for item in chunk:
                        sql, params = self._upsert_sql(item)
                        self._conn.execute(sql, params)
                    self._conn.commit()
                done += len(chunk)
            except Exception as e:
                with self._lock:
                    self._conn.rollback()
                logger.warning(f"{label} 배치 저장 실패({len(chunk)}건): {e} → 행 단위 재시도")
                for item in chunk:
                    if self.upsert_cve(item):
                        done += 1
            logger.info(f"  {label} 저장 {min(i + len(chunk), len(updates)):,}/{len(updates):,}")
        return done

    # last_alert_at — 묶음 알림을 보낸 뒤에 남기는 알림 시각(pipeline.record_held).
    _PATCH_COLS = ("cvss_score", "has_official_rules", "rules_snapshot", "last_rule_check_at", "last_alert_at")

    def _patch_sql(self, item: Dict) -> Tuple[str, tuple]:
        patch = item.get("patch") or {}
        if not item.get("id") or not patch:
            raise StoreError("patch 에 id 나 바꿀 키가 없다")
        sets, vals = [], []
        paths = []
        for key, value in patch.items():
            if not _STATE_KEY.match(str(key)):
                raise StoreError(f"상태 키 이름이 올바르지 않다: {key!r}")
            paths.append(f"'$.{key}', json(?)")
            vals.append(json.dumps(value, ensure_ascii=False))
        sets.append(f"last_alert_state = json_set(last_alert_state, {', '.join(paths)})")
        if "affected" in patch:
            sets.append("has_vendor = ?")
            vals.append(_has_vendor({"affected": patch["affected"]}))
        cols, col_vals = self._params({k: item[k] for k in self._PATCH_COLS if k in item})
        for col, val in zip(cols, col_vals):
            sets.append(f"{col} = ?")
            vals.append(val)
        vals.append(item["id"])
        return (f"UPDATE cves SET {', '.join(sets)} "
                f"WHERE id = ? AND last_alert_state IS NOT NULL", tuple(vals))

    def patch_states(self, updates: List[Dict], label: str = "상태") -> int:
        done = 0
        for i in range(0, len(updates), _WRITE_CHUNK):
            chunk = updates[i:i + _WRITE_CHUNK]
            try:
                with self._lock:
                    n = 0
                    for item in chunk:
                        sql, params = self._patch_sql(item)
                        n += max(0, self._conn.execute(sql, params).rowcount)
                    self._conn.commit()
                done += n
            except Exception as e:
                with self._lock:
                    self._conn.rollback()
                logger.warning(f"{label} 배치 갱신 실패({len(chunk)}건): {e} → 행 단위 재시도")
                for item in chunk:
                    try:
                        done += 1 if self._write(*self._patch_sql(item)) > 0 else 0
                    except StoreError as err:
                        logger.error(f"상태 갱신 실패 ({item.get('id')}): {err}")
            if len(updates) > _WRITE_CHUNK:
                logger.info(f"  {label} 갱신 {min(i + len(chunk), len(updates)):,}/{len(updates):,}")
        return done

    def count_tracked(self) -> int:
        rows = self._query("SELECT count(*) FROM cves WHERE last_alert_state IS NOT NULL")
        return rows[0][0] if rows else 0

    def get_tracked_ids(self) -> List[str]:
        rows = self._query(
            "SELECT id FROM cves WHERE last_alert_state IS NOT NULL ORDER BY id")
        return [r[0] for r in rows]

    def get_ids_missing_state_key(self, key: str) -> List[str]:
        """상태에 그 키가 아예 없는 추적 행 — 최근에 저장된 것부터(화면에 나가는 90일 창이 먼저 채워지게).
        값이 '' 인 행(확인했지만 출처에 없음)은 넣지 않는다."""
        if not _STATE_KEY.match(str(key)):
            raise StoreError(f"상태 키 이름이 올바르지 않다: {key!r}")
        rows = self._query(
            "SELECT id FROM cves WHERE last_alert_state IS NOT NULL "
            f"AND json_extract(last_alert_state, '$.{key}') IS NULL ORDER BY updated_at DESC, id")
        return [r[0] for r in rows]

    def get_rows_missing_vendor(self) -> List[Dict]:
        rows = self._query(
            "SELECT id, last_alert_state FROM cves "
            "WHERE last_alert_state IS NOT NULL AND has_vendor = 0 ORDER BY id")
        return [self._row(r, ("id", "last_alert_state")) for r in rows]

    def get_rows_needing_cvss(self) -> List[Dict]:
        rows = self._query(
            "SELECT id, last_alert_state FROM cves "
            "WHERE last_alert_state IS NOT NULL AND ("
            "  json_extract(last_alert_state, '$.cvss_version') IS NULL"
            "  OR coalesce(json_extract(last_alert_state, '$.cvss'), 0) <= 0"
            ") ORDER BY id")
        return [self._row(r, ("id", "last_alert_state")) for r in rows]

    # 번역에 쓰는 키만 꺼낸다 — 상태 전체(분석 · 참고 링크 · 룰)를 받지 않는다. 영향 제품은 앞의 세 개만.
    _TRANSLATION_FIELDS = (
        "json_object("
        "'title', json_extract(last_alert_state, '$.title'), "
        "'title_ko', json_extract(last_alert_state, '$.title_ko'), "
        "'description', substr(json_extract(last_alert_state, '$.description'), 1, 1500), "
        "'desc_ko', json_extract(last_alert_state, '$.desc_ko'), "
        "'cwe', json_extract(last_alert_state, '$.cwe'), "
        "'affected', json_array(json_extract(last_alert_state, '$.affected[0]'), "
        "json_extract(last_alert_state, '$.affected[1]'), json_extract(last_alert_state, '$.affected[2]')), "
        "'ko_tried', json_extract(last_alert_state, '$.ko_tried'), "
        "'ko_rule', json_extract(last_alert_state, '$.ko_rule'), "
        "'tier', tier, 'published', published)")
    _SHOWN_TITLE = ("coalesce(nullif(json_extract(last_alert_state, '$.title_ko'), ''), "
                    "json_extract(last_alert_state, '$.title'), '')")
    _SHOWN_DESC = ("coalesce(nullif(json_extract(last_alert_state, '$.desc_ko'), ''), "
                   "json_extract(last_alert_state, '$.description'), '')")
    # 지금 규칙(?)으로 이 제목을 보내 답을 받았지만 쓸 수 없었다 — translation.tried 와 같다.
    _TRIED = ("(coalesce(json_extract(last_alert_state, '$.ko_rule'), 0) >= ? "
              "AND coalesce(json_extract(last_alert_state, '$.ko_tried'), '') != '' "
              "AND json_extract(last_alert_state, '$.ko_tried') = "
              f"coalesce(nullif(json_extract(last_alert_state, '$.title'), ''), {_SHOWN_TITLE}))")
    _TIER_ORDER = "CASE tier WHEN 'T0' THEN 0 WHEN 'T1' THEN 1 WHEN 'T2' THEN 2 ELSE 3 END"
    _PRIORITY_ORDER = f"{_TIER_ORDER}, coalesce(published, '') DESC, id DESC"

    def _translation_rows(self, where: str, params: tuple, limit: int,
                          order: str = _PRIORITY_ORDER) -> List[Dict]:
        rows = self._query(
            f"SELECT id, {self._TRANSLATION_FIELDS} FROM cves "
            f"WHERE last_alert_state IS NOT NULL AND {where} "
            f"ORDER BY {order} LIMIT ?",
            params + (max(1, int(limit)),))
        out = []
        for cve_id, raw in rows:
            try:
                state = json.loads(raw) if raw else {}
            except ValueError:
                continue
            state["affected"] = [a for a in state.get("affected") or [] if isinstance(a, dict)]
            out.append({"id": cve_id, "last_alert_state": state})
        return out

    # 알림을 한 번도 보내지 않고 조용히 들어온 예전 행(seed · 탐지 룰 채우기 · since 전 공개) — 알림이 나갔거나 최근 공개된 행 뒤로.
    # T0(KEV 등)은 알림이 없었어도 앞에 둔다.
    _QUIET_LAST = ("CASE WHEN tier != 'T0' AND last_alert_at IS NULL AND coalesce(published, '') < ? "
                   "THEN 1 ELSE 0 END")

    def get_translation_priority_candidates(self, limit: int, since: str, rule: int) -> List[Dict]:
        """먼저 번역할 행 — 보이는 제목에 한글이 없고, 알림 등급(T0 · T1)이거나 since(YYYY-MM-DD) 이후 공개.
        지금 규칙(rule)으로 답을 받았지만 쓸 수 없었던 제목(ko_tried · ko_rule)은 뺀다(translation.tried 와 같다).
        알림이 나갔거나 since 이후 공개된 행 먼저, 그 안에서 T0 → T1 → T2 → T3, 같은 등급이면 최근 공개 먼저 —
        알림 없이 조용히 들어온 예전 알림 등급 행(2026-12 11차 탐지 룰 채우기)이 최근 행을 밀어내지 않는다."""
        return self._translation_rows(
            f"{self._SHOWN_TITLE} NOT GLOB '*[가-힣]*' "
            "AND (tier IN ('T0', 'T1') OR published >= ?) "
            f"AND NOT {self._TRIED}",
            (since, int(rule), since), limit, order=f"{self._QUIET_LAST}, {self._PRIORITY_ORDER}")

    def get_translation_backfill_candidates(self, limit: int, after: str, rule: int) -> List[Dict]:
        """CVE 번호 순서로 after 다음부터 — 보이는 제목에 한글이 없거나, 보이는 설명에 한글이 없고 로마자가 있는 행만.
        지금 규칙으로 답을 받았지만 쓸 수 없었던 제목은 뺀다. 정확한 판정(translation.wants)은 부르는 쪽이 한다 —
        여기서는 그 판정이 고를 행을 빠짐없이 담는 좁은 범위만 꺼낸다(2026-12-01 운영 22,661행 중 36행 · 번역할 행 34)."""
        return self._translation_rows(
            "id > ? "
            f"AND ({self._SHOWN_TITLE} NOT GLOB '*[가-힣]*' "
            f"OR ({self._SHOWN_DESC} NOT GLOB '*[가-힣]*' AND {self._SHOWN_DESC} GLOB '*[A-Za-z]*')) "
            f"AND NOT {self._TRIED}",
            (str(after or ""), int(rule)), limit, order="id")

    def get_title_regen_candidates(self, limit: int, rule: int) -> List[Dict]:
        """'…취약점'으로 끝나는 한국어 제목 중 지금 규칙(rule)으로 아직 안 본 행 — 알림 등급 · 최근 공개 먼저.
        '제품 이름 + 취약점'인지는 부르는 쪽(translation.is_generic_title)이 가린다. 낱말을 SQL 에서 지우려고
        replace() 를 32겹 감싸면 SQLite 가 'parser stack overflow' 로 거절한다."""
        return self._translation_rows(
            f"trim(coalesce(json_extract(last_alert_state, '$.title_ko'), '')) GLOB ? "
            "AND coalesce(json_extract(last_alert_state, '$.ko_rule'), 0) < ?",
            (f"*{translation.GENERIC_SUFFIX}", int(rule)), limit)

    def get_missing_report_candidates(self, limit: int = 20) -> List[Dict]:
        """분석이 없는 T0 · T1 — T0 먼저, 같은 등급이면 알림이 나간 행 먼저(알림 없이 조용히 들어온 행은 뒤 —
        main.backfill_reports 가 새 알림 몫을 남긴 만큼만 만든다)."""
        cols = ("id", "cvss_score", "epss_score", "is_kev", "last_alert_state", "updated_at", "last_alert_at")
        rows = self._query(
            f"SELECT {', '.join(cols)} FROM cves "
            "WHERE last_alert_state IS NOT NULL AND has_analysis = 0 "
            "AND tier IN ('T0', 'T1') "
            "ORDER BY CASE tier WHEN 'T0' THEN 0 ELSE 1 END, (last_alert_at IS NULL), "
            "  json_extract(last_alert_state, '$.is_kev_ransomware') DESC, "
            "  is_kev DESC, coalesce(published, '') DESC, cvss_score DESC "
            "LIMIT ?", (limit,))
        return [self._row(r, cols) for r in rows]

    def count_missing_reports(self) -> Dict[str, int]:
        rows = self._query(
            "SELECT tier, count(*) FROM cves "
            "WHERE last_alert_state IS NOT NULL AND has_analysis = 0 "
            "AND tier IN ('T0', 'T1') GROUP BY tier")
        return {t: n for t, n in rows}

    # 사이트에 보이는 행 — SITE_DAYS 안에 갱신됐거나, 공개 룰이 있거나(has_official_rules — nuclei 점검 템플릿 포함), KEV 에 있는
    # 행(2026-12 11차). 룰 · KEV 행은 창 밖으로 밀려도 보이고, 보존 정책도 지우지 않는다(export_dashboard_data._doomed).
    # export_rows(전량) · live_ids · get_rule_rows · 분석 다시 만들기가 같은 기준을 쓴다. '+' 는 그 컬럼의 인덱스를 고르지 않게 한다.
    VISIBLE = "(+updated_at >= ? OR +has_official_rules = 1 OR +is_kev = 1)"

    # analysis_rule 은 생성 컬럼(turso_schema.ANALYSIS_RULE_EXPR) — 인덱스(analysis_rule, is_kev DESC, tier) 순서대로 읽고
    # limit 에서 멈춘다. tier 앞의 '+' 는 tier 인덱스를 고르지 않게 한다(그러면 T0 · T1 전부를 읽고 정렬한다).
    # 사이트에 보이는 행만(VISIBLE — export_rows 와 같은 기준).
    _REFRESH_WHERE = f"analysis_rule < ? AND +tier IN ('T0', 'T1') AND {VISIBLE}"

    def get_analysis_refresh_candidates(self, limit: int, rule: int, days: int = SITE_DAYS) -> List[Dict]:
        cols = ("id", "cvss_score", "epss_score", "is_kev", "last_alert_state", "updated_at")
        rows = self._query(
            f"SELECT {', '.join(cols)} FROM cves WHERE {self._REFRESH_WHERE} "
            "ORDER BY analysis_rule, is_kev DESC, tier LIMIT ?", (rule, _days_ago(days), limit))
        return [self._row(r, cols) for r in rows]

    def count_analysis_refresh(self, rule: int, cap: int = 1000, days: int = SITE_DAYS) -> Dict[str, int]:
        rows = self._query(
            f"SELECT analysis_rule, count(*) FROM (SELECT analysis_rule FROM cves WHERE {self._REFRESH_WHERE} "
            "ORDER BY analysis_rule LIMIT ?) GROUP BY analysis_rule", (rule, _days_ago(days), cap))
        out = {"stale": 0, "old": 0}
        for level, n in rows:
            out["stale" if level == 0 else "old"] += n
        return out

    def analysis_trial_ids(self, days: int = SITE_DAYS) -> List[Tuple[str, str, bool]]:
        """생각 설정 시험(analysis_trial)의 표본 후보 — 사이트에 보이는, 분석이 있는 알림 등급 행의 (id, tier, is_kev). 세 칸만 읽는다."""
        rows = self._query(f"SELECT id, tier, is_kev FROM cves WHERE has_analysis = 1 AND +tier IN ('T0', 'T1') AND {self.VISIBLE}",
                           (_days_ago(days),))
        return [(str(cid), str(tier), bool(kev)) for cid, tier, kev in rows]

    _RECHECK_COLS = ("id", "cvss_score", "epss_score", "is_kev",
                     "has_official_rules", "last_rule_check_at", "last_alert_at")

    def get_rule_recheck_candidates(self, limit: int = 10) -> List[Dict]:
        cutoff_7d = _days_ago(7)
        rows = self._query(
            f"SELECT {', '.join(self._RECHECK_COLS)} FROM cves WHERE "
            "  (last_rule_check_at IS NULL OR last_rule_check_at < ?) "
            "  AND has_official_rules = 0 "
            "  AND ("
            "        rules_snapshot IS NOT NULL"
            "     OR (rules_snapshot IS NULL AND cvss_score >= 7.0)"
            "  ) "
            "  AND ("
            "        is_kev = 1 OR epss_score > 0"
            "     OR (cvss_score >= 9.0 AND (last_alert_at IS NULL OR last_alert_at >= ?))"
            "     OR (cvss_score >= 7.0 AND cvss_score < 9.0"
            "         AND (last_alert_at IS NULL OR last_alert_at >= ?))"
            "  ) "
            "ORDER BY is_kev DESC, cvss_score DESC, epss_score DESC LIMIT ?",
            (cutoff_7d, _days_ago(180), _days_ago(90), limit))
        out = [self._row(r, self._RECHECK_COLS) for r in rows]
        logger.info(f"공개 룰 재확인 대상 {len(out)}건")
        return out

    # updated_at — 사이트 창 밖이던 행인지 본다(rule_refresh.outside_before, 2026-12 11차).
    _RULE_COLS = ("id", "cvss_score", "epss_score", "is_kev",
                  "has_official_rules", "rules_snapshot", "last_rule_check_at", "updated_at")

    def get_rule_rows(self, cve_ids, days: int = 90) -> Dict[str, Dict]:
        # 대시보드에 나오는 행(live_ids 와 같은 기준)만 — 룰 스냅샷을 색인과 견줘 빠진 룰을 찾는다(rule_refresh).
        ids = [str(c) for c in cve_ids if c]
        cutoff = _days_ago(days)
        rows: Dict[str, Dict] = {}
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            marks = ",".join("?" * len(chunk))
            found = self._query(
                f"SELECT {', '.join(self._RULE_COLS)} FROM cves WHERE id IN ({marks}) "
                f"AND last_alert_state IS NOT NULL AND {self.VISIBLE}", (*chunk, cutoff))
            for values in found:
                row = self._row(values, self._RULE_COLS)
                rows[row["id"]] = row
        return rows

    _STAT_COLS = ("tier", "rows", "alerted", "fired", "vendor",
                  "published", "translated", "cvss")

    def seed_stats(self) -> List[Dict]:
        rows = self._query(
            "SELECT coalesce(tier, '?'), count(*), "
            "  sum(last_alert_at IS NOT NULL), "
            "  sum(coalesce(json_array_length("
            "        json_extract(last_alert_state, '$.fired_triggers')), 0) > 0), "
            "  sum(has_vendor), "
            "  sum(published IS NOT NULL AND published != ''), "
            "  sum(coalesce(json_extract(last_alert_state, '$.title_ko'), '') != ''), "
            "  sum(cvss_score > 0) "
            "FROM cves WHERE last_alert_state IS NOT NULL "
            "GROUP BY 1 ORDER BY 1")
        return [dict(zip(self._STAT_COLS, r)) for r in rows]

    def get_pipeline_state(self) -> Dict:
        rows = self._query("SELECT key, value FROM pipeline_state")
        state = {}
        for key, value in rows:
            try:
                state[key] = json.loads(value) if value is not None else None
            except ValueError:
                state[key] = value
        return state

    def set_pipeline_state(self, state: Dict) -> bool:
        try:
            now = _now()
            with self._lock:
                for key, value in state.items():
                    if value is None:
                        self._conn.execute(
                            "DELETE FROM pipeline_state WHERE key = ?", (key,))
                        continue
                    self._conn.execute(
                        "INSERT INTO pipeline_state (key, value, updated_at) "
                        "VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET "
                        "value=excluded.value, updated_at=excluded.updated_at",
                        (key, json.dumps(value, ensure_ascii=False), now))
                self._conn.commit()
            return True
        except Exception as e:
            logger.error(f"파이프라인 상태 저장 실패: {e}")
            return False

    def request_full_export(self) -> bool:
        return self.set_pipeline_state({"force_full_export": True})

    def has_full_export_flag(self) -> bool:
        rows = self._query("SELECT value FROM pipeline_state WHERE key = 'force_full_export'")
        return bool(rows and rows[0][0] and rows[0][0] != "false")

    def clear_full_export_flag(self) -> None:
        self._write("DELETE FROM pipeline_state WHERE key = 'force_full_export'")

    def take_full_export_flag(self) -> bool:
        if not self.has_full_export_flag():
            return False
        self.clear_full_export_flag()
        return True

    def get_snapshot_digest(self, source: str) -> Optional[str]:
        rows = self._query("SELECT digest FROM signal_snapshots WHERE source = ?", (source,))
        return rows[0][0] if rows else None

    def get_snapshot_ids(self, source: str) -> Set[str]:
        rows = self._query("SELECT cve_ids FROM signal_snapshots WHERE source = ?", (source,))
        if not rows:
            return set()
        try:
            ids = json.loads(rows[0][0])
        except ValueError as e:
            raise StoreError(f"스냅샷 집합 파싱 실패({source}): {e}") from e
        return {str(x) for x in ids} if isinstance(ids, list) else set()

    def save_snapshot(self, source: str, digest: str, ids) -> bool:
        try:
            self._write(
                "INSERT INTO signal_snapshots (source, digest, cve_ids, updated_at) "
                "VALUES (?, ?, ?, ?) ON CONFLICT(source) DO UPDATE SET "
                "digest=excluded.digest, cve_ids=excluded.cve_ids, "
                "updated_at=excluded.updated_at",
                (source, digest, json.dumps(sorted(ids)), _now()))
            return True
        except StoreError as e:
            logger.error(f"스냅샷 저장 실패({source}): {e}")
            return False

    _EXPORT_COLS = ("id", "cvss_score", "epss_score", "is_kev", "has_official_rules",
                    "last_alert_at", "last_alert_state", "rules_snapshot", "updated_at")

    def export_rows(self, since: Optional[str], days: int = SITE_DAYS) -> List[Dict]:
        """since 가 있으면 그 뒤에 바뀐 행(증분), 없으면 사이트에 보이는 행 전부(VISIBLE)."""
        where, params = ("updated_at >= ?", (since,)) if since else (self.VISIBLE, (_days_ago(days),))
        rows = self._query(
            f"SELECT {', '.join(self._EXPORT_COLS)} FROM cves "
            f"WHERE last_alert_state IS NOT NULL AND {where} ORDER BY id", params)
        return [self._row(r, self._EXPORT_COLS) for r in rows]

    def live_ids(self, days: int = SITE_DAYS) -> Set[str]:
        rows = self._query(
            f"SELECT id FROM cves WHERE last_alert_state IS NOT NULL AND {self.VISIBLE}",
            (_days_ago(days),))
        return {r[0] for r in rows}

    def count_rows(self, tracked: bool = False) -> int:
        sql = "SELECT count(*) FROM cves"
        if tracked:
            sql += " WHERE last_alert_state IS NOT NULL"
        rows = self._query(sql)
        return rows[0][0] if rows else 0

    def row_counts(self) -> Dict[str, int]:
        """보존 정책의 행 수를 한 번에 — 전체 · 추적 · 지우지 않는 추적 행(공개 룰 · KEV · 알림 등급으로 저장된 것).
        따로 세면 전체 행을 두 번 읽었다(Turso 는 읽은 행 수로 센다)."""
        rows = self._query(
            "SELECT count(*), coalesce(sum(last_alert_state IS NOT NULL), 0), "
            "coalesce(sum(last_alert_state IS NOT NULL AND (has_official_rules = 1 OR is_kev = 1 "
            "OR tier IN ('T0', 'T1'))), 0) FROM cves")
        total, tracked, kept = rows[0] if rows else (0, 0, 0)
        return {"total": total, "tracked": tracked, "protected": kept}

    _RETENTION_COLS = ("id", "is_kev", "cvss_score", "epss_score", "last_alert_state", "has_official_rules")

    def retention_rows(self, before: str, limit: int, *, tracked: bool = False,
                       unalerted: bool = False, oldest_first: bool = False,
                       offset: int = 0) -> List[Dict]:
        """before 보다 오래된 행 — 공개 룰 · KEV 행은 처음부터 빼고 읽는다(지우지 않는다, 2026-12 11차).
        갱신 시각 순서로 읽어 updated_at 인덱스로 오래된 행만 훑는다(번호 순서면 표 전체를 훑었다)."""
        clauses = ["updated_at < ?", "has_official_rules = 0", "is_kev = 0"]
        if tracked:
            clauses.append("last_alert_state IS NOT NULL")
        if unalerted:
            clauses.append("last_alert_at IS NULL")
        rows = self._query(
            f"SELECT {', '.join(self._RETENTION_COLS)} FROM cves "
            f"WHERE {' AND '.join(clauses)} "
            "ORDER BY updated_at, id LIMIT ? OFFSET ?",
            (before, max(1, limit), max(0, offset)))
        return [self._row(r, self._RETENTION_COLS) for r in rows]

    def delete_markers(self, before: str, limit: int) -> int:
        return self._write(
            "DELETE FROM cves WHERE id IN ("
            "  SELECT id FROM cves WHERE last_alert_state IS NULL "
            "  AND last_alert_at IS NULL AND updated_at < ? "
            "  ORDER BY updated_at LIMIT ?)",
            (before, max(1, limit)))

    def _by_ids(self, sql_head: str, ids) -> int:
        todo = [str(i) for i in ids if i]
        done = 0
        for i in range(0, len(todo), _WRITE_CHUNK):
            chunk = todo[i:i + _WRITE_CHUNK]
            marks = ",".join("?" * len(chunk))
            done += self._write(f"{sql_head} WHERE id IN ({marks})", tuple(chunk))
        return done

    def blank_states(self, ids) -> int:
        return self._by_ids(
            "UPDATE cves SET last_alert_state = NULL, rules_snapshot = NULL", ids)

    def delete_rows(self, ids) -> int:
        return self._by_ids("DELETE FROM cves", ids)
