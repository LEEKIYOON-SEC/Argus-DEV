"""한 번 채우기(backfill_rules) — 실제 SQL(메모리 SQLite) · 가짜 레코드 · 가짜 룰 색인."""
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

import backfill_rules as br  # noqa: E402
import risk  # noqa: E402
from store.turso_store import TursoStore  # noqa: E402

UTC = datetime.timezone.utc
OLD = (datetime.datetime.now(UTC) - datetime.timedelta(days=200)).isoformat()
RECENT = (datetime.datetime.now(UTC) - datetime.timedelta(days=5)).isoformat()
RULES = {"network": [{"engine": "snort2", "source": "Snort 2.9 ET Open", "code": "alert tcp any any -> any any (sid:2000001;)"}],
         "sigma": None, "yara": None, "nuclei": None, "splunk": None}


def _db():
    db = TursoStore(url="libsql://test", auth_token="t")
    return db


def _tracked(db, cve_id, updated, snapshot=None, kev=False, tier="T3"):
    db.upsert_cve({"id": cve_id, "is_kev": kev, "last_alert_state": {"id": cve_id, "tier": tier, "published": "2019-01-01"},
                   "rules_snapshot": snapshot, "has_official_rules": bool(snapshot), "updated_at": updated})


class FakeCollector:
    kev_loaded = False

    def fetch_kev(self):
        pass

    def fetch_vulncheck_kev(self):
        pass


class FakeRules:
    def __init__(self, complete=True):
        self.complete = complete

    def search_public_only(self, cve_id):
        return RULES, self.complete


class PlanTests(unittest.TestCase):
    def test_split(self):
        db = _db()
        _tracked(db, "CVE-2019-0001", OLD)                       # 창 밖 · 스냅샷 없음 → 스냅샷만
        _tracked(db, "CVE-2019-0002", RECENT)                    # 창 안 → 공식 룰 재확인이 맡는다
        _tracked(db, "CVE-2019-0003", OLD, snapshot=RULES)       # 이미 탐지 룰 스냅샷
        _tracked(db, "CVE-2019-0004", OLD, kev=True)             # KEV 는 늘 보인다(11차-5)
        db.upsert_cve({"id": "CVE-2019-0005", "updated_at": OLD})  # 상태가 빈 표시 행 → 추적하지 않던 것
        ids = ["CVE-2019-0001", "CVE-2019-0002", "CVE-2019-0003", "CVE-2019-0004", "CVE-2019-0005", "CVE-2019-0006"]
        untracked, hidden, unknown = br.plan(db, ids)
        self.assertEqual((untracked, hidden, unknown), (["CVE-2019-0005", "CVE-2019-0006"], ["CVE-2019-0001"], 0))

    def test_newest_first(self):
        self.assertEqual(br._newest_first(["CVE-2019-0001", "CVE-2026-0002", "CVE-2026-10000", "bad"]),
                         ["CVE-2026-10000", "CVE-2026-0002", "CVE-2019-0001", "bad"])


class SnapshotOnlyTests(unittest.TestCase):
    def test_keeps_the_update_time(self):
        db = _db()
        _tracked(db, "CVE-2019-0001", OLD)
        with mock.patch.object(br.rule_manager, "RuleManager", lambda: FakeRules()):
            got = br.snapshot_only(db, ["CVE-2019-0001"], deadline=float("inf"), dry_run=False)
        self.assertEqual(got, {"snapshot": 1, "saved": 1})
        row = db.get_cve("CVE-2019-0001")
        self.assertEqual((row["rules_snapshot"], row["has_official_rules"], row["updated_at"]), (RULES, True, OLD),
                         "갱신 시각은 그대로 — 목록 위로 몰리지 않는다")
        self.assertTrue(row["last_alert_state"]["has_detection_rules"])
        self.assertEqual(row["last_alert_state"]["tier"], "T3", "상태의 다른 키는 그대로")

    def test_dry_run_and_incomplete(self):
        db = _db()
        _tracked(db, "CVE-2019-0001", OLD)
        self.assertEqual(br.snapshot_only(db, ["CVE-2019-0001"], float("inf"), dry_run=True), {"would_snapshot": 1})
        with mock.patch.object(br.rule_manager, "RuleManager", lambda: FakeRules(complete=False)):
            self.assertEqual(br.snapshot_only(db, ["CVE-2019-0001"], float("inf"), dry_run=False), {"incomplete": 1})
        self.assertIsNone(db.get_cve("CVE-2019-0001")["rules_snapshot"])


class TrackTests(unittest.TestCase):
    def run_track(self, db, ids, dry_run=False, states=None, absent=()):
        states = states or {}
        records = {c: {"cveMetadata": {"cveId": c}} for c in ids if c not in absent}
        with mock.patch.object(br, "Collector", FakeCollector), \
                mock.patch.object(br.enrichment_sources, "load_epss_above", return_value={}), \
                mock.patch.object(br.feed, "fetch_records", return_value=(records, set(absent))), \
                mock.patch.object(br.pipeline, "build_state",
                                  side_effect=lambda cve, rec, col, epss: dict(states.get(cve, {}), id=cve)), \
                mock.patch.object(br.rule_manager, "RuleManager", lambda: FakeRules()):
            return br.track(db, list(ids), deadline=float("inf"), dry_run=dry_run, workers=1)

    def test_untracked_cves_are_saved_quietly_with_their_rules(self):
        db = _db()
        got = self.run_track(db, ["CVE-2019-0001", "CVE-2018-0002", "CVE-2026-0003"],
                             states={"CVE-2018-0002": {"has_nuclei_template": True}}, absent={"CVE-2026-0003"})
        self.assertEqual(got, {"tier_T2": 1, "tier_T1": 1, "saved": 2, "absent": 1})
        row = db.get_cve("CVE-2019-0001")
        self.assertEqual((row["last_alert_state"]["tier"], row["rules_snapshot"], row["has_official_rules"]),
                         (risk.T2, RULES, True))
        self.assertIsNone(row["last_alert_at"], "알림 없이")
        self.assertEqual(db.get_cve("CVE-2018-0002")["last_alert_state"]["fired_triggers"], ["nuclei"],
                         "발화 이력은 남긴다 — 같은 근거로 다시 알리지 않는다")

    def test_dry_run_counts_tiers_without_saving(self):
        db = _db()
        got = self.run_track(db, ["CVE-2019-0001", "CVE-2018-0002"], dry_run=True,
                             states={"CVE-2018-0002": {"is_kev": True}})
        self.assertEqual(got, {"tier_T2": 1, "tier_T0": 1})
        self.assertIsNone(db.get_cve("CVE-2019-0001"))


class RunTests(unittest.TestCase):
    def test_stops_without_an_index(self):
        with mock.patch.object(br.rule_manager, "index_ok", return_value=False):
            self.assertEqual(br.run(dry_run=True, budget_s=60), 1)

    def test_full_export_is_requested_after_saving(self):
        db = _db()
        _tracked(db, "CVE-2019-0001", OLD)
        with mock.patch.object(br.rule_manager, "index_ok", return_value=True), \
                mock.patch.object(br.rule_manager, "detection_ids", return_value=["CVE-2019-0001"]), \
                mock.patch.object(br, "create_store", return_value=db), \
                mock.patch.object(br.rule_manager, "RuleManager", lambda: FakeRules()), \
                mock.patch.object(br, "track", return_value={}):
            self.assertEqual(br.run(dry_run=False, budget_s=60), 0)
        self.assertTrue(db.has_full_export_flag())


if __name__ == "__main__":
    unittest.main()
