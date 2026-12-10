"""공개 탐지 · 차단 룰이 있는 CVE — T2(detection_rule, 알림 아님)로 저장하고 사이트에 싣는다(2026-12 11차).

- 판정: 상태의 has_detection_rules · export 는 룰 스냅샷의 탐지 엔진으로도 T2
- 벌크 레인 출처 '공개 탐지 룰': 추적하지 않던 CVE 만 알림 없이 저장하고 룰 스냅샷을 함께 남긴다. 추적 중인 CVE 는 '본 것'으로만
  두고(공식 룰 재확인이 맡는다), 레코드가 아직 없는 CVE 는 다음 회차에 다시 본다
- 리포트 보강: 알림 없이 들어온 T1 은 새 알림 몫(analysis_refresh_reserve)을 남긴 만큼만
"""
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
import main  # noqa: E402
import pipeline  # noqa: E402
import risk  # noqa: E402
import signal_snapshot as ss  # noqa: E402
from store.turso_store import TursoStore  # noqa: E402


class TriggerTests(unittest.TestCase):
    def test_detection_rules_make_a_quiet_t2(self):
        v = risk.evaluate({"has_detection_rules": True})
        self.assertEqual((v.tier, v.alerting_triggers), (risk.T2, frozenset()))
        self.assertIn("detection_rule", v.triggers)
        self.assertFalse(risk.decide({"has_detection_rules": True}, None).alert, "알림 등급이 아니다")
        self.assertEqual(risk.evaluate({"has_detection_rules": True, "has_nuclei_template": True}).tier, risk.T1)

    def test_export_reads_the_rule_snapshot(self):
        self.assertEqual(ex._verdict_of({}, {"rule_engines": ["suricata7"]}).tier, risk.T2,
                         "상태에 표시가 없는 예전 행도 스냅샷의 탐지 룰로 T2")
        self.assertEqual(ex._verdict_of({}, {"rule_engines": ["crowdsec_appsec"]}).tier, risk.T2)
        self.assertEqual(ex._verdict_of({}, {"rule_engines": ["nuclei"]}).tier, risk.T3, "nuclei 점검 템플릿은 탐지 룰이 아니다")
        self.assertEqual(ex._tier_of({"tier": risk.T3}, {"rule_engines": ["sigma"]}), risk.T2)

    def test_state_field_is_kept(self):
        self.assertIn("has_detection_rules", pipeline.STATE_FIELDS)
        last = {"has_detection_rules": True, "tier": risk.T2}
        self.assertTrue(pipeline.carry_forward({}, last)["has_detection_rules"], "레코드가 바뀌어 다시 처리돼도 이어진다")


class FakeStore:
    def __init__(self, tracked=()):
        self.tracked = set(tracked)

    def get_cves(self, ids):
        return {i: {"id": i, "last_alert_state": {"tier": "T2"}} for i in ids if i in self.tracked}, set(ids)


class SweepTests(unittest.TestCase):
    """main.sweep_heavy_signals 의 '공개 탐지 룰' 출처"""

    def run_sweep(self, added, tracked=(), absent=(), incomplete=()):
        source = ss.SOURCES["detection_rules"]
        diff = ss.Diff(source=source, added=list(added), known={"CVE-2020-0001"}, pending=len(added))
        calls, committed = [], []

        class Rules:
            def search_public_only(self, cve_id):
                return {"network": [{"engine": "snort2", "code": "alert"}]}, cve_id not in incomplete

        def process(st, db, notifier, **kw):
            calls.append((st["id"], st.get("has_detection_rules"), kw))
            return pipeline.Outcome(st["id"], "tracked", risk.T2, fresh=True)

        records = {c: {"cveMetadata": {"cveId": c}} for c in added if c not in absent}
        with mock.patch.object(main.signal_snapshot, "sweep", return_value=[diff]), \
                mock.patch.object(main.feed, "fetch_records", return_value=(records, set(absent))) as fetch, \
                mock.patch.object(main.pipeline, "build_state", side_effect=lambda cve, rec, col, epss: {"id": cve}), \
                mock.patch.object(main.pipeline, "process", side_effect=process), \
                mock.patch.object(main, "RuleManager", Rules), \
                mock.patch.object(main.enrichment_sources, "load_epss_above", return_value={}), \
                mock.patch.object(main.signal_snapshot, "commit", side_effect=lambda db, d, done: committed.append(list(done))):
            main.sweep_heavy_signals(object(), FakeStore(tracked), object(), deadline_ts=float("inf"))
        return calls, committed, fetch

    def test_untracked_cves_are_saved_silently_with_their_rules(self):
        calls, committed, _ = self.run_sweep(["CVE-2026-0002", "CVE-2019-0003"])
        self.assertEqual([(c, flag) for c, flag, _ in calls], [("CVE-2026-0002", True), ("CVE-2019-0003", True)])
        for _c, _flag, kw in calls:
            self.assertTrue(kw["silent"])
            self.assertFalse(kw["hold"], "알림이 없으니 묶지도 않는다")
            self.assertEqual(kw["rules_info"]["rules"]["network"][0]["engine"], "snort2")
        self.assertEqual(committed, [["CVE-2026-0002", "CVE-2019-0003"]])

    def test_tracked_cves_are_only_marked_seen(self):
        calls, committed, fetch = self.run_sweep(["CVE-2026-0002", "CVE-2026-0004"], tracked={"CVE-2026-0004"})
        self.assertEqual([c for c, _f, _k in calls], ["CVE-2026-0002"])
        self.assertEqual(fetch.call_args[0][0], ["CVE-2026-0002"], "추적 중인 CVE 의 레코드는 받지 않는다")
        self.assertEqual(sorted(committed[0]), ["CVE-2026-0002", "CVE-2026-0004"])

    def test_unpublished_or_incomplete_ones_are_seen_again(self):
        calls, committed, _ = self.run_sweep(["CVE-2026-0005", "CVE-2026-0006", "CVE-2026-0007"],
                                             absent={"CVE-2026-0005"}, incomplete={"CVE-2026-0006"})
        self.assertEqual([c for c, _f, _k in calls], ["CVE-2026-0007"])
        self.assertEqual(committed, [["CVE-2026-0007"]], "공개 전(404) · 룰 원문을 다 못 받은 CVE 는 다음 회차에 다시")

    def test_the_source_is_bulk_only_and_waits_for_the_index(self):
        source = ss.SOURCES["detection_rules"]
        self.assertFalse(source.fast)
        self.assertIsNone(source.catch_up, "처음 기록 때 이미 있던 CVE 는 정비 작업(backfill_rules)이 채운다")
        with mock.patch.object(ss.rule_manager, "index_ok", return_value=False):
            self.assertIsNone(source.load(), "색인이 없으면 대조하지 않는다")
        with mock.patch.object(ss.rule_manager, "index_ok", return_value=True), \
                mock.patch.object(ss.rule_manager, "_index", return_value={
                    "CVE-2026-0001": [{"engine": "nuclei"}], "CVE-2026-0002": [{"engine": "nuclei"}, {"engine": "sigma"}]}):
            self.assertEqual(source.load(), {"CVE-2026-0002"})


class ProcessTests(unittest.TestCase):
    def test_given_rules_are_saved_with_the_row(self):
        saved = []

        class DB:
            def get_cve(self, cve_id):
                return None

            def upsert_cve(self, payload):
                saved.append(payload)
                return True

        class Slack:
            def should_hold(self):
                return False

            def send_alert(self, *a, **k):
                raise AssertionError("알림 없음")

        rules = {"has_official": True, "rules": {"network": [{"engine": "snort2"}]}}
        out = pipeline.process({"id": "CVE-2019-0001", "has_detection_rules": True, "has_nuclei_template": True},
                               DB(), Slack(), silent=True, rules_info=rules)
        self.assertEqual((out.status, out.tier), ("tracked", risk.T1))
        [row] = saved
        self.assertEqual((row["rules_snapshot"], row["has_official_rules"]), (rules["rules"], True))
        self.assertNotIn("last_alert_at", row)
        self.assertEqual(row["last_alert_state"]["fired_triggers"], ["nuclei"],
                         "알림 없이 저장해도 발화 이력은 남긴다 — 다음에 다시 알리지 않는다(이력부터 채우는 규칙)")


def _db():
    return TursoStore(url="libsql://test", auth_token="t")


class ReportOrderTests(unittest.TestCase):
    def add(self, db, cve_id, tier, alerted=None, published="2025-01-01"):
        db.upsert_cve({"id": cve_id, "last_alert_state": {"id": cve_id, "tier": tier, "published": published},
                       "updated_at": "2026-12-10T00:00:00+00:00"})
        if alerted:
            db.upsert_cve({"id": cve_id, "last_alert_at": alerted})

    def test_quiet_rows_go_after_alerted_ones_within_a_tier(self):
        db = _db()
        self.add(db, "CVE-2019-0001", "T1", published="2026-11-01")
        self.add(db, "CVE-2018-0002", "T1", alerted="2026-12-01T00:00:00+09:00", published="2018-01-01")
        self.add(db, "CVE-2017-0003", "T0", published="2017-01-01")
        ids = [r["id"] for r in db.get_missing_report_candidates(limit=10)]
        self.assertEqual(ids, ["CVE-2017-0003", "CVE-2018-0002", "CVE-2019-0001"],
                         "T0 먼저, 같은 T1 이면 알림이 나간 행 먼저")


class ReserveTests(unittest.TestCase):
    def run_backfill(self, rows, headroom):
        made = []

        class DB:
            def get_missing_report_candidates(self, limit):
                return rows

            def count_missing_reports(self):
                return {"T1": len(rows)}

            def request_full_export(self):
                pass

        with mock.patch.object(main.rate_limit_manager, "is_rpd_exhausted", return_value=False), \
                mock.patch.object(main, "_attack_table_missing", return_value=False), \
                mock.patch.object(main, "_analysis_headroom", return_value=headroom), \
                mock.patch.object(main, "make_analysis", side_effect=lambda st, reason: made.append(st["id"]) or (None, None)):
            main.backfill_reports(DB(), deadline_ts=float("inf"))
        return made

    ROWS = [{"id": "CVE-2026-0001", "last_alert_state": {"tier": "T0"}, "last_alert_at": None},
            {"id": "CVE-2026-0002", "last_alert_state": {"tier": "T1"}, "last_alert_at": "2026-12-01T00:00:00+09:00"},
            {"id": "CVE-2019-0003", "last_alert_state": {"tier": "T1"}, "last_alert_at": None}]

    def test_quiet_rows_wait_while_only_the_alert_share_is_left(self):
        self.assertEqual(self.run_backfill(self.ROWS, headroom=300), ["CVE-2026-0001", "CVE-2026-0002"],
                         "T0 · 알림이 나간 T1 은 만들고, 알림 없이 들어온 T1 은 새 알림 몫(300회)을 남긴다")
        self.assertEqual(self.run_backfill(self.ROWS, headroom=301), [r["id"] for r in self.ROWS])


if __name__ == "__main__":
    unittest.main()
