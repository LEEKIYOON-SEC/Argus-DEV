"""사이트에 보이는 행 · 보존(2026-12 11차) — 공개 룰 · KEV 행은 사이트 창(90일) 밖이어도 싣고 지우지 않는다.
실제 SQL(메모리 SQLite)로 TursoStore 를 돌린다."""
import datetime
import os
import sqlite3
import sys
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
for _k in ("GH_TOKEN", "SLACK_WEBHOOK_URL", "GEMINI_API_KEY", "TURSO_DATABASE_URL", "TURSO_AUTH_TOKEN"):
    os.environ.setdefault(_k, "test")
if "libsql" not in sys.modules:
    _stub = types.ModuleType("libsql")
    _stub.connect = lambda database=None, auth_token=None: sqlite3.connect(":memory:", check_same_thread=False)
    sys.modules["libsql"] = _stub

import export_dashboard_data as ex  # noqa: E402
from store.turso_store import TursoStore  # noqa: E402

UTC = datetime.timezone.utc


def ago(days):
    return (datetime.datetime.now(UTC) - datetime.timedelta(days=days)).isoformat()


def store():
    db = TursoStore(url="libsql://test", auth_token="t")
    rows = [
        ("CVE-2026-0001", ago(5), {}, "T2"),                                    # 최근 — 보인다
        ("CVE-2019-0002", ago(200), {"has_official_rules": True}, "T2"),        # 창 밖 · 룰 — 보인다
        ("CVE-2018-0003", ago(300), {"is_kev": True}, "T0"),                    # 창 밖 · KEV — 보인다
        ("CVE-2017-0004", ago(200), {}, "T2"),                                  # 창 밖 — 안 보인다
    ]
    for cve_id, updated, extra, tier in rows:
        db.upsert_cve({"id": cve_id, "updated_at": updated, "cvss_score": 5.0,
                       "last_alert_state": {"id": cve_id, "tier": tier, "published": "2019-01-01"}, **extra})
    return db


class StoreVisibilityTests(unittest.TestCase):
    def test_full_export_live_ids_and_rule_rows(self):
        db = store()
        visible = ["CVE-2018-0003", "CVE-2019-0002", "CVE-2026-0001"]
        self.assertEqual([r["id"] for r in db.export_rows(None)], visible)
        self.assertEqual(sorted(db.live_ids()), visible)
        self.assertEqual(sorted(db.get_rule_rows(["CVE-2017-0004", "CVE-2018-0003", "CVE-2019-0002", "CVE-2026-0001"])),
                         visible)

    def test_incremental_export_is_still_by_update_time(self):
        db = store()
        self.assertEqual([r["id"] for r in db.export_rows(ago(10))], ["CVE-2026-0001"])

    def test_analysis_refresh_covers_visible_rows(self):
        db = store()
        for cve_id in ("CVE-2018-0003", "CVE-2017-0004"):
            row = db.get_cve(cve_id)
            state = dict(row["last_alert_state"], tier="T0", analysis={"rule": 3, "root_cause": "x"})
            db.upsert_cve({"id": cve_id, "last_alert_state": state, "updated_at": row["updated_at"]})
        got = [r["id"] for r in db.get_analysis_refresh_candidates(limit=10, rule=8)]
        self.assertEqual(got, ["CVE-2018-0003"], "KEV 는 창 밖이어도 보여 다시 만들고, 안 보이는 행은 하지 않는다")
        self.assertEqual(db.count_analysis_refresh(8), {"stale": 0, "old": 1})


class RetentionTests(unittest.TestCase):
    def test_rule_and_kev_rows_are_never_read_for_retention(self):
        db = store()
        got = [r["id"] for r in db.retention_rows(ago(90), 10, tracked=True)]
        self.assertEqual(got, ["CVE-2017-0004"])

    def test_counts_in_one_query(self):
        db = store()
        db.upsert_cve({"id": "CVE-2016-0005", "updated_at": ago(10)})   # 상태가 빈 표시 행
        self.assertEqual(db.row_counts(), {"total": 5, "tracked": 4, "protected": 2})

    def test_policy_keeps_rule_and_kev_rows(self):
        db = store()
        ex.apply_retention_policy(db)
        self.assertIsNone(db.get_cve("CVE-2017-0004"), "창 밖 · 룰 없음 · 알림 없음 → 지운다(예전 규칙 그대로)")
        for cve_id in ("CVE-2019-0002", "CVE-2018-0003", "CVE-2026-0001"):
            self.assertIsNotNone(db.get_cve(cve_id)["last_alert_state"], cve_id)

    def cap_ran(self, max_rows):
        db = store()
        real = db.retention_rows
        capped = []

        def spy(before, limit, **kw):
            if kw.get("oldest_first"):
                capped.append(limit)
            return real(before, limit, **kw)

        with mock.patch.object(db, "retention_rows", side_effect=spy):
            ex.apply_retention_policy(db, max_rows=max_rows, watch_days=10000, delete_days=10000, days=10000)
        return capped

    def test_cap_counts_only_rows_it_may_delete(self):
        self.assertEqual(self.cap_ran(2), [], "추적 4행 중 룰 · KEV 2행은 세지 않는다 — 지울 수 있는 2행은 상한(2) 안")
        self.assertEqual(self.cap_ran(1), [2], "지울 수 있는 2행이 상한(1)을 1행 넘는다 — 넘친 수의 두 배까지 읽어 본다")


class MergeTests(unittest.TestCase):
    def test_pinned_entries_survive_the_window(self):
        old, recent = ago(200), ago(3)
        previous = [{"id": "CVE-2019-0002", "updated": old, "has_official_rules": True},
                    {"id": "CVE-2018-0003", "updated": old, "is_kev": True},
                    {"id": "CVE-2017-0004", "updated": old}]
        fresh = [{"id": "CVE-2026-0001", "updated": recent}]
        merged = ex.merge_exports(previous, fresh)
        self.assertEqual([r["id"] for r in merged], ["CVE-2026-0001", "CVE-2019-0002", "CVE-2018-0003"])

    def test_export_schema_bump_forces_one_full_export(self):
        self.assertEqual(ex._EXPORT_SCHEMA, 6)


if __name__ == "__main__":
    unittest.main()
