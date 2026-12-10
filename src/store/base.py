from abc import ABC, abstractmethod
from typing import Dict, List, Optional, Set, Tuple

# 사이트(export)가 싣는 기간 — 최근 이만큼 안에 다시 저장된(updated_at) 행이 화면에 나간다(export_rows · live_ids ·
# export_dashboard_data.export_cves 의 기본값). 공개 룰 · KEV 행은 이 기간 밖이어도 나간다(2026-12 11차, TursoStore.VISIBLE).
# AI 분석 다시 만들기도 보이는 행만 한다 — 안 보이는 행을 다시 만들면 모델 호출만 쓰고 화면은 그대로다
# (2026-12-09 운영: 안 보이는 T0/T1 분석 2,294행이 다시 만들 줄에 있었다).
SITE_DAYS = 90


class StoreError(Exception):
    pass


class Store(ABC):

    @abstractmethod
    def get_cve(self, cve_id: str) -> Optional[Dict]:
        raise NotImplementedError

    @abstractmethod
    def get_cves(self, cve_ids) -> Tuple[Dict[str, Dict], Set[str]]:
        raise NotImplementedError

    @abstractmethod
    def upsert_cve(self, data: Dict) -> bool:
        raise NotImplementedError

    @abstractmethod
    def bulk_save_states(self, updates: List[Dict], label: str = "상태") -> int:
        raise NotImplementedError

    @abstractmethod
    def patch_states(self, updates: List[Dict], label: str = "상태") -> int:
        """저장된 상태에서 일부 키만 바꾼다 — updates 는 {"id", "patch": {키: 값}, (그 밖의 열)}.
        그 밖의 열은 cvss_score · has_official_rules · rules_snapshot · last_rule_check_at · last_alert_at 만 받는다.

        상태를 읽고 → 오래 걸리는 일을 하고 → 통째로 다시 쓰면 그 사이 fast-lane 이 바꾼 값
        (발화 이력 · 등급 · KEV)이 옛 값으로 되돌아간다. 백필은 자기가 만든 키만 쓴다.
        """
        raise NotImplementedError

    @abstractmethod
    def count_tracked(self) -> int:
        raise NotImplementedError

    @abstractmethod
    def get_tracked_ids(self) -> List[str]:
        raise NotImplementedError

    @abstractmethod
    def get_rows_missing_vendor(self) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def get_rows_needing_cvss(self) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def get_translation_backfill_candidates(self, limit: int, after: str, rule: int) -> List[Dict]:
        """CVE 번호가 after 보다 큰 행 중 번역할 것(보이는 제목에 한글이 없거나 보이는 설명이 영어)만 번호 순서로."""
        raise NotImplementedError

    @abstractmethod
    def get_translation_priority_candidates(self, limit: int, since: str, rule: int) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def get_title_regen_candidates(self, limit: int, rule: int) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def get_missing_report_candidates(self, limit: int = 20) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def count_missing_reports(self) -> Dict[str, int]:
        raise NotImplementedError

    @abstractmethod
    def get_analysis_refresh_candidates(self, limit: int, rule: int, days: int = SITE_DAYS) -> List[Dict]:
        """다시 만들 AI 분석(T0 · T1, 사이트에 보이는 행 — 최근 days 일 안에 다시 저장된 행) —
        근거가 바뀐 분석 → 규칙 판이 rule 보다 낮은 분석, 그 안에서 KEV → T0 → T1."""
        raise NotImplementedError

    @abstractmethod
    def count_analysis_refresh(self, rule: int, cap: int = 1000, days: int = SITE_DAYS) -> Dict[str, int]:
        """{'stale': 근거가 바뀐 분석, 'old': 예전 판 분석} — 사이트에 보이는 행만, 많으면 cap 까지만 센다(읽는 행 수를 줄인다)."""
        raise NotImplementedError

    @abstractmethod
    def get_rule_recheck_candidates(self, limit: int = 10) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def get_rule_rows(self, cve_ids, days: int = 90) -> Dict[str, Dict]:
        raise NotImplementedError

    @abstractmethod
    def get_pipeline_state(self) -> Dict:
        raise NotImplementedError

    @abstractmethod
    def set_pipeline_state(self, state: Dict) -> bool:
        raise NotImplementedError

    @abstractmethod
    def request_full_export(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    def get_snapshot_digest(self, source: str) -> Optional[str]:
        raise NotImplementedError

    @abstractmethod
    def get_snapshot_ids(self, source: str) -> Set[str]:
        raise NotImplementedError

    @abstractmethod
    def save_snapshot(self, source: str, digest: str, ids) -> bool:
        raise NotImplementedError

    @abstractmethod
    def take_full_export_flag(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    def has_full_export_flag(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    def clear_full_export_flag(self) -> None:
        raise NotImplementedError

    @abstractmethod
    def export_rows(self, since: Optional[str], days: int = SITE_DAYS) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def live_ids(self, days: int = SITE_DAYS) -> Set[str]:
        raise NotImplementedError

    @abstractmethod
    def count_rows(self, tracked: bool = False) -> int:
        raise NotImplementedError

    @abstractmethod
    def row_counts(self) -> Dict[str, int]:
        """{total, tracked, protected} — protected 는 보존 정책이 지우지 않는 추적 행(알림 등급 · 공개 룰 · KEV)."""
        raise NotImplementedError

    @abstractmethod
    def retention_rows(self, before: str, limit: int, *, tracked: bool = False,
                       unalerted: bool = False, oldest_first: bool = False,
                       offset: int = 0) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def delete_markers(self, before: str, limit: int) -> int:
        raise NotImplementedError

    @abstractmethod
    def blank_states(self, ids) -> int:
        raise NotImplementedError

    @abstractmethod
    def delete_rows(self, ids) -> int:
        raise NotImplementedError
