"""묶음 알림 — 실제 pipeline.process · flush_digest 를 메모리 SQLite(Turso 와 같은 SQL)와 실제 SlackNotifier(전송만 가짜)로 돌린다.

출처 하나에서 새로 생긴 것이 묶음 기준을 넘으면 그 알림은 회차 끝 한 통으로, 하나씩 보낸 알림이 회차의 기준에 닿으면
그다음부터 묶는다. KEV 새 등재(CISA · VulnCheck)는 늘 하나씩. 묶은 알림은 묶음이 나간 뒤에만 발화 이력 · 알림 시각을 남긴다
(DECISIONS 2026-12-01 '8차', INVARIANTS §4).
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
    os.environ.setdefault(_k, "test")  # 테스트는 어디에도 접속하지 않는다

if "libsql" not in sys.modules:
    _stub = types.ModuleType("libsql")
    _stub.connect = lambda database=None, auth_token=None: sqlite3.connect(":memory:", check_same_thread=False)
    sys.modules["libsql"] = _stub

# google-genai 가 없는 곳에서도 main 을 들여올 수 있게 빈 껍데기를 넣는다(test_official_rules.py 와 같은 방식).
try:
    from google import genai as _real_genai  # noqa: F401
except ImportError:
    class _Any:
        def __init__(self, *a, **k):
            pass

        def __call__(self, *a, **k):
            return _Any()

        def __getattr__(self, name):
            return _Any()
    _genai = types.ModuleType("google.genai")
    _gtypes = types.ModuleType("google.genai.types")
    _gtypes.__getattr__ = lambda name: _Any
    _genai.types = _gtypes
    _genai.Client = _Any
    try:
        import google
    except ImportError:
        google = types.ModuleType("google")
        google.__path__ = []
        sys.modules["google"] = google
    google.genai = _genai
    sys.modules["google.genai"] = _genai
    sys.modules["google.genai.types"] = _gtypes

import fast_lane  # noqa: E402
import main  # noqa: E402
import notifier as nt  # noqa: E402
import pipeline  # noqa: E402
import signal_snapshot as ss  # noqa: E402
from store.turso_store import TursoStore  # noqa: E402


def state(cve_id, **signals):
    base = {"id": cve_id, "title": f"{cve_id} 제목", "published": "2026-11-20", "cvss": 7.5, "references": []}
    base.update(signals)
    return base


class Slack:
    """requests.post 대신 — 보낸 메시지의 머리글을 모은다. fail 이 참이면 400 으로 거부한다."""

    def __init__(self):
        self.heads = []
        self.fail = False

    def __call__(self, url, json=None, timeout=None):
        self.heads.append(json["blocks"][0]["text"]["text"])
        resp = mock.Mock(status_code=400 if self.fail else 200, text="")
        resp.raise_for_status = mock.Mock()
        return resp


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.db = TursoStore(url="libsql://test", auth_token="t")
        self.slack = Slack()
        for p in (mock.patch.object(nt.requests, "post", self.slack),
                  mock.patch.object(nt.package_index, "fixes_for", return_value={}),
                  mock.patch.object(nt.time, "sleep")):
            p.start()
            self.addCleanup(p.stop)
        self.notifier = nt.SlackNotifier(bundle_over=10)

    def run_one(self, st, **kw):
        return pipeline.process(st, self.db, self.notifier, **kw)

    def stored(self, cve_id):
        row = self.db.get_cve(cve_id)
        return (row["last_alert_state"] or {}).get("fired_triggers"), row["last_alert_at"]

    def test_bulk_source_is_one_digest_and_history_is_written_after_it(self):
        ids = [f"CVE-2019-{2000 + i}" for i in range(12)]
        outs = [self.run_one(state(c, has_public_exploit=True), hold=True, source="Exploit-DB",
                             reason_prefix="[Exploit-DB] ") for c in ids]
        self.assertEqual({o.status for o in outs}, {"held"})
        self.assertEqual(self.slack.heads, [], "하나씩 보내지 않는다")
        self.assertEqual(self.stored(ids[0]), ([], None), "묶음이 나가기 전에는 발화 이력 · 알림 시각을 남기지 않는다")

        self.assertEqual(pipeline.flush_digest(self.db, self.notifier), 12)
        self.assertEqual(self.slack.heads, ["📦 Argus 묶음 알림 (12건)"])
        fired, at = self.stored(ids[0])
        self.assertEqual(fired, ["exploitdb"])
        self.assertTrue(at)

        self.assertEqual(self.run_one(state(ids[0], has_public_exploit=True), hold=True).status, "tracked",
                         "다음 회차는 다시 알리지 않는다")
        self.assertEqual(pipeline.flush_digest(self.db, self.notifier), 0)
        self.assertEqual(len(self.slack.heads), 1)

    def test_kev_listing_is_sent_alone_even_inside_a_bulk(self):
        out = self.run_one(state("CVE-2012-10064", has_public_exploit=True, is_vulncheck_kev=True),
                           hold=True, source="Exploit-DB")
        self.assertEqual(out.status, "alerted")
        self.assertEqual(self.slack.heads, ["🚨 즉시 대응: CVE-2012-10064"], "오래된 CVE 라도 KEV 새 등재는 하나씩")
        self.assertEqual(self.notifier.held_alerts(), [])
        self.assertEqual(self.stored("CVE-2012-10064")[0], ["exploitdb", "vulncheck_kev"])

    def test_cve_already_alerted_for_kev_goes_into_the_bundle_for_a_new_signal(self):
        self.run_one(state("CVE-2021-0001", is_kev=True))
        out = self.run_one(state("CVE-2021-0001", is_kev=True, has_public_exploit=True), hold=True, source="Exploit-DB")
        self.assertEqual(out.status, "held", "KEV 알림은 이미 나갔다 — 새로 켜진 것은 Exploit-DB 뿐")
        self.assertEqual(len(self.slack.heads), 1)

    def test_after_ten_alerts_in_a_run_the_rest_are_bundled_but_kev_is_not(self):
        outs = [self.run_one(state(f"CVE-2026-{3000 + i}", has_nuclei_template=True)) for i in range(13)]
        self.assertEqual([o.status for o in outs], ["alerted"] * 10 + ["held"] * 3)
        kev = self.run_one(state("CVE-2026-3999", is_kev=True))
        self.assertEqual(kev.status, "alerted", "KEV 새 등재는 기준을 넘어도 하나씩")
        pipeline.flush_digest(self.db, self.notifier)
        self.assertEqual(len(self.slack.heads), 12)
        self.assertEqual(self.slack.heads[-1], "📦 Argus 묶음 알림 (3건)")

    def test_failed_digest_writes_no_history_and_the_next_processing_alerts_again(self):
        self.run_one(state("CVE-2019-4000", has_public_exploit=True), hold=True, source="Exploit-DB")
        self.slack.fail = True
        self.assertEqual(pipeline.flush_digest(self.db, self.notifier), 0)
        self.assertEqual(self.stored("CVE-2019-4000"), ([], None))
        self.slack.fail = False
        again = nt.SlackNotifier(bundle_over=10)
        out = pipeline.process(state("CVE-2019-4000", has_public_exploit=True), self.db, again, hold=True)
        self.assertEqual(out.status, "held")
        self.assertEqual(pipeline.flush_digest(self.db, again), 1)
        self.assertEqual(self.stored("CVE-2019-4000")[0], ["exploitdb"])

    def test_bundled_alerts_do_not_make_the_ai_report_now(self):
        report = mock.Mock(return_value=({"root_cause": "x"}, None))
        self.run_one(state("CVE-2019-5000", has_public_exploit=True), hold=True, make_report=report)
        report.assert_not_called()
        self.run_one(state("CVE-2026-5001", has_nuclei_template=True), make_report=report)
        report.assert_called_once()

    def test_silent_processing_never_touches_the_notifier(self):
        out = pipeline.process(state("CVE-2026-6000", is_kev=True), self.db, None, silent=True)
        self.assertEqual(out.status, "tracked")
        self.assertEqual(self.stored("CVE-2026-6000"), (["kev"], None), "시드 · 백필은 발화 이력만 채운다")

    def test_t2_only_run_sends_nothing(self):
        out = self.run_one(state("CVE-2026-7000", has_poc=True))
        self.assertEqual((out.status, out.fresh), ("tracked", True))
        self.assertEqual(pipeline.flush_digest(self.db, self.notifier), 0)
        self.assertEqual(self.slack.heads, [], "'관찰 등록'만 있는 요약은 없다")

    def test_replay_of_a_bulk_like_the_exploit_db_change(self):
        # 2026-11-23 Exploit-DB 일괄 수정 — 새로 생긴 2,837건을 회차마다 80건씩 처리했고 그때는 회차마다 알림 80통이었다.
        # 지금 규칙이면 회차마다 묶음 한 통이고, 그 안에 KEV 새 등재가 있으면 그것만 따로 나간다.
        pending = 2837
        for run in range(3):
            self.slack.heads.clear()
            notifier = nt.SlackNotifier(bundle_over=10)
            added = [f"CVE-2020-{30000 + run * 80 + i}" for i in range(80)]
            diff = ss.Diff(source=ss.SOURCES["exploitdb"], added=added, known={"CVE-2000-0001"}, pending=pending)
            for i, cve_id in enumerate(added):
                pipeline.process(state(cve_id, has_public_exploit=True, is_vulncheck_kev=(i == 7)), self.db, notifier,
                                 hold=diff.bulk(10), source=diff.source.label)
            pipeline.flush_digest(self.db, notifier)
            self.assertEqual(self.slack.heads, [f"🚨 즉시 대응: CVE-2020-{30000 + run * 80 + 7}", "📦 Argus 묶음 알림 (79건)"],
                             f"{run + 1}회차 — 80통이 아니라 2통")
            pending -= 80


class LaneWiringTests(unittest.TestCase):
    """두 레인의 소스 대조가 묶음 기준을 넘는 출처를 묶음으로 넘기고, 회차 끝에 한 통을 보내는지 — 대조 · 레코드는 가짜"""

    def setUp(self):
        self.db = TursoStore(url="libsql://test", auth_token="t")
        self.slack = Slack()
        for p in (mock.patch.object(nt.requests, "post", self.slack),
                  mock.patch.object(nt.package_index, "fixes_for", return_value={}),
                  mock.patch.object(nt.time, "sleep")):
            p.start()
            self.addCleanup(p.stop)

    def diff(self, key, n, pending):
        return ss.Diff(source=ss.SOURCES[key], added=[f"CVE-2021-{4000 + i}" for i in range(n)], known={"CVE-2000-0001"},
                       pending=pending)

    def lane_patches(self, module, diffs, signals):
        return [mock.patch.object(module.signal_snapshot, "sweep", return_value=diffs),
                mock.patch.object(module.signal_snapshot, "commit"),
                mock.patch.object(module.feed, "fetch_records",
                                  side_effect=lambda ids, workers=0: ({i: {"id": i} for i in ids}, set())),
                mock.patch.object(module.pipeline, "build_state",
                                  side_effect=lambda cve_id, record, collector, epss: state(cve_id, **signals))]

    def test_bulk_lane_bundles_a_big_source_and_skips_the_report(self):
        report = mock.Mock(return_value=({}, None))
        notifier = nt.SlackNotifier(bundle_over=10)
        patches = self.lane_patches(main, [self.diff("exploitdb", 12, 2837)], {"has_public_exploit": True})
        patches += [mock.patch.object(main.enrichment_sources, "load_epss_above", return_value={}),
                    mock.patch.object(main, "make_analysis", report)]
        for p in patches:
            p.start()
        try:
            outs = main.sweep_heavy_signals(None, self.db, notifier, deadline_ts=time_far())
        finally:
            for p in reversed(patches):
                p.stop()
        self.assertEqual({o.status for o in outs}, {"held"})
        report.assert_not_called()
        self.assertEqual(pipeline.flush_digest(self.db, notifier), 12)
        self.assertEqual(self.slack.heads, ["📦 Argus 묶음 알림 (12건)"])

    def test_small_source_is_sent_one_by_one(self):
        notifier = nt.SlackNotifier(bundle_over=10)
        patches = self.lane_patches(main, [self.diff("nuclei", 3, 3)], {"has_nuclei_template": True})
        patches += [mock.patch.object(main.enrichment_sources, "load_epss_above", return_value={}),
                    mock.patch.object(main, "make_analysis", mock.Mock(return_value=({}, None)))]
        for p in patches:
            p.start()
        try:
            outs = main.sweep_heavy_signals(None, self.db, notifier, deadline_ts=time_far())
        finally:
            for p in reversed(patches):
                p.stop()
        self.assertEqual([o.status for o in outs], ["alerted"] * 3)
        self.assertEqual(len(self.slack.heads), 3)

    def test_fast_lane_kev_source_is_never_bundled(self):
        notifier = nt.SlackNotifier(bundle_over=10)
        patches = self.lane_patches(fast_lane, [self.diff("vulncheck_kev", 12, 44)], {"is_vulncheck_kev": True})
        for p in patches:
            p.start()
        try:
            outs = fast_lane._sweep_signals(None, self.db, notifier, None, deadline=time_far())
        finally:
            for p in reversed(patches):
                p.stop()
        self.assertEqual([o.status for o in outs], ["alerted"] * 12, "VulnCheck 가 한꺼번에 올려도 KEV 새 등재는 하나씩")
        self.assertEqual(pipeline.flush_digest(self.db, notifier), 0)


def time_far():
    import time
    return time.time() + 3600


if __name__ == "__main__":
    unittest.main()
