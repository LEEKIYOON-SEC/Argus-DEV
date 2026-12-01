"""공식 룰 재확인과 '공식 룰 발견' 알림 — 실제 main.check_for_official_rules 를 가짜 DB · Slack · 룰 색인으로 돌린다.
Gemini 클라이언트는 처음 쓸 때 한 번만 만든다(main 을 들여오기만 해서는 만들지 않는다)."""
import datetime
import os
import sqlite3
import subprocess
import sys
import threading
import time
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
sys.path.insert(0, SRC)
for _k in ("GH_TOKEN", "SLACK_WEBHOOK_URL", "GEMINI_API_KEY", "TURSO_DATABASE_URL", "TURSO_AUTH_TOKEN"):
    os.environ.setdefault(_k, "test")  # config 가 import 때 확인한다. 이 검사는 어디에도 접속하지 않는다

if "libsql" not in sys.modules:
    _stub = types.ModuleType("libsql")
    _stub.connect = lambda database=None, auth_token=None: sqlite3.connect(":memory:", check_same_thread=False)
    sys.modules["libsql"] = _stub

# google-genai 가 없는 곳에서도 main 을 들여올 수 있게 빈 껍데기를 넣는다(test_translation.py 와 같은 방식).
_STUB_GENAI = """
import sys, types
class _Any:
    def __init__(self, *a, **k): pass
    def __call__(self, *a, **k): return _Any()
    def __getattr__(self, name): return _Any()
genai = types.ModuleType("google.genai")
gtypes = types.ModuleType("google.genai.types")
gtypes.__getattr__ = lambda name: _Any
genai.types = gtypes
try:
    import google
except ImportError:
    google = types.ModuleType("google")
    google.__path__ = []
    sys.modules["google"] = google
google.genai = genai
sys.modules["google.genai"] = genai
sys.modules["google.genai.types"] = gtypes
"""
try:
    from google import genai as _real_genai  # noqa: F401
except ImportError:
    exec(_STUB_GENAI + "genai.Client = _Any\n")

import main  # noqa: E402
import rule_refresh  # noqa: E402
from rate_limiter import rate_limit_manager  # noqa: E402

UTC = datetime.timezone.utc


def _at(**delta):
    return (datetime.datetime.now(UTC) + datetime.timedelta(**delta)).isoformat()


def _rules(**found):
    out = {"network": [], "sigma": None, "yara": None, "nuclei": None, "splunk": None}
    out.update(found)
    return out


SIGMA = _rules(sigma={"source": "SigmaHQ", "code": "title: suspicious request", "url": "https://example.invalid/r.yml"})
SIGMA_V2 = _rules(sigma={"source": "SigmaHQ", "code": "title: suspicious request v2", "url": "https://example.invalid/r.yml"})
NUCLEI = _rules(nuclei={"source": "nuclei-templates", "code": "id: cve-check", "url": "https://example.invalid/t.yaml"})
NOTHING = _rules()


class FakeDB:
    def __init__(self, rows, regular=()):
        self.rows = {r["id"]: dict(r) for r in rows}
        self.regular = list(regular)
        self.writes = []

    def get_rule_rows(self, ids, days=90):
        return {i: dict(self.rows[i]) for i in ids if i in self.rows}

    def get_rule_recheck_candidates(self, limit=10):
        return [dict(self.rows[i]) for i in self.regular if i in self.rows][:limit]

    def get_cve(self, cve_id):
        row = self.rows.get(cve_id)
        return dict(row) if row else None

    def upsert_cve(self, payload):
        self.writes.append(dict(payload))
        self.rows.setdefault(payload["id"], {"id": payload["id"]}).update(payload)
        return True

    def wrote(self, cve_id):
        return [w for w in self.writes if w["id"] == cve_id]


class FakeSlack:
    def __init__(self, ok=True):
        self.ok = ok
        self.sent = []
        self.updates = []
        self.digests = []

    def send_official_rule_update(self, cve_id, title, rules_info, dashboard_url=None):
        self.sent.append({"cve_id": cve_id, "title": title, "rules": rules_info, "url": dashboard_url})
        return self.ok

    def send_rule_update(self, cve_id, title, changes, dashboard_url=None):
        self.updates.append({"cve_id": cve_id, "title": title, "texts": [c["text"] for c in changes], "url": dashboard_url})
        return self.ok

    def send_rule_update_digest(self, items, dashboard_url=None):
        self.digests.append([i["id"] for i in items])
        return self.ok


def _row(cve_id, snapshot=None, checked=None, title=None, **extra):
    row = {"id": cve_id, "is_kev": True, "cvss_score": 9.8, "epss_score": 0.5, "rules_snapshot": snapshot,
           "last_rule_check_at": checked, "has_official_rules": bool(snapshot)}
    if title:
        row["last_alert_state"] = {"title_ko": title}
    row.update(extra)
    return row


class OfficialRuleTests(unittest.TestCase):
    """색인(index)은 CVE → 지금 색인에 있는 룰. 스냅샷이 그 룰과 다르면 '빠진 룰이 있다'(rule_manager.missing 과 같은 뜻)."""

    BUILT = _at(days=-1)

    def run_check(self, db, slack, index, answers=None, built=None, deadline=None, index_ok=True, clock=None,
                  updates_on=False):
        answers = answers if answers is not None else {cve: (rules, True) for cve, rules in index.items()}

        class Rules:
            def search_public_only(self, cve_id):
                answer = answers[cve_id]
                if isinstance(answer, Exception):
                    raise answer
                return answer

        patches = [mock.patch.object(main, "RuleManager", Rules),
                   mock.patch.object(main, "rule_manager_index_ok", return_value=index_ok),
                   mock.patch.object(main, "rule_manager_ids", return_value=list(index)),
                   mock.patch.object(main, "rule_manager_built_at", return_value=built or self.BUILT),
                   mock.patch.object(main, "rule_manager_missing", lambda cve_id, snapshot: snapshot != index.get(cve_id)),
                   mock.patch.object(main, "_rule_updates_on", return_value=updates_on),
                   mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": "owner/Argus"})]
        if clock is not None:
            patches.append(mock.patch.object(main, "time", types.SimpleNamespace(time=clock, sleep=time.sleep)))
        for p in patches:
            p.start()
        try:
            main.check_for_official_rules(db, slack, deadline)
        finally:
            for p in reversed(patches):
                p.stop()

    def assertRecent(self, stamp):
        when = datetime.datetime.fromisoformat(stamp)
        self.assertLess(abs((datetime.datetime.now(UTC) - when).total_seconds()), 3600)

    def assertSoon(self, stamp):
        # '곧 다시 확인' — 지금보다 6일 전 시각(main._recheck_soon). 7일 쿨다운보다 하루 이르게 다시 대상이 된다.
        when = datetime.datetime.fromisoformat(stamp)
        expected = datetime.datetime.now(UTC) - datetime.timedelta(days=6)
        self.assertLess(abs((expected - when).total_seconds()), 3600)

    def test_index_not_loaded_changes_nothing(self):
        # 쿨다운을 쓰면 7일 동안 다시 못 본다 — 색인이 없으면 아무것도 적지 않는다.
        db, slack = FakeDB([_row("CVE-2026-0001")]), FakeSlack()
        self.run_check(db, slack, {"CVE-2026-0001": SIGMA}, index_ok=False)
        self.assertEqual((db.writes, slack.sent), ([], []))

    def test_new_detection_rule_alerts_once_and_saves_the_snapshot(self):
        db, slack = FakeDB([_row("CVE-2026-0001", title="원격 코드 실행 취약점")]), FakeSlack()
        self.run_check(db, slack, {"CVE-2026-0001": SIGMA})
        self.assertEqual(slack.sent, [{"cve_id": "CVE-2026-0001", "title": "원격 코드 실행 취약점", "rules": SIGMA,
                                       "url": "https://owner.github.io/Argus/cve.html?cve=CVE-2026-0001"}])
        [w] = db.wrote("CVE-2026-0001")
        self.assertTrue(w["has_official_rules"])
        self.assertEqual(w["rules_snapshot"], SIGMA)
        self.assertRecent(w["last_rule_check_at"])
        # 다음 회차 — 스냅샷이 지금 색인과 같으니 다시 알리지 않는다.
        self.run_check(db, slack, {"CVE-2026-0001": SIGMA})
        self.assertEqual(len(slack.sent), 1)

    def test_title_falls_back_to_the_cve_id(self):
        db, slack = FakeDB([_row("CVE-2026-0001")]), FakeSlack()
        self.run_check(db, slack, {"CVE-2026-0001": SIGMA})
        self.assertEqual(slack.sent[0]["title"], "CVE-2026-0001")

    def test_nuclei_template_only_saves_the_snapshot_without_an_alert(self):
        # nuclei 는 대상에 요청을 보내 확인하는 점검 템플릿이라 탐지 룰이 아니다(rule_refresh.found_kind).
        db, slack = FakeDB([_row("CVE-2026-0001")]), FakeSlack()
        self.run_check(db, slack, {"CVE-2026-0001": NUCLEI})
        self.assertEqual(slack.sent, [])
        [w] = db.wrote("CVE-2026-0001")
        self.assertTrue(w["has_official_rules"])
        self.assertEqual(w["rules_snapshot"], NUCLEI)

    def test_detection_rule_after_a_nuclei_only_snapshot_still_alerts(self):
        db, slack = FakeDB([_row("CVE-2026-0001", snapshot=NUCLEI, checked=_at(days=-10))]), FakeSlack()
        both = dict(NUCLEI, sigma=SIGMA["sigma"])
        self.run_check(db, slack, {"CVE-2026-0001": both})
        self.assertEqual([s["cve_id"] for s in slack.sent], ["CVE-2026-0001"])

    def test_nothing_found_only_records_the_check(self):
        db, slack = FakeDB([_row("CVE-2026-0001")]), FakeSlack()
        self.run_check(db, slack, {"CVE-2026-0001": SIGMA}, answers={"CVE-2026-0001": (NOTHING, True)})
        self.assertEqual(slack.sent, [])
        [w] = db.wrote("CVE-2026-0001")
        self.assertEqual(sorted(w), ["id", "last_rule_check_at", "updated_at"])
        self.assertRecent(w["last_rule_check_at"])

    def test_incomplete_search_is_checked_again_soon_without_an_alert(self):
        # 원문을 다 못 받았다 — '곧 다시 확인'(6일 전 시각)으로 남겨 다음 확인 때 다시 본다.
        db, slack = FakeDB([_row("CVE-2026-0001")]), FakeSlack()
        self.run_check(db, slack, {"CVE-2026-0001": SIGMA}, answers={"CVE-2026-0001": (SIGMA, False)})
        self.assertEqual(slack.sent, [])
        [w] = db.wrote("CVE-2026-0001")
        self.assertEqual(sorted(w), ["id", "last_rule_check_at", "updated_at"])
        self.assertSoon(w["last_rule_check_at"])

    def test_lookup_error_is_checked_again_soon_and_the_next_cve_goes_on(self):
        db, slack = FakeDB([_row("CVE-2026-0001"), _row("CVE-2026-0002", cvss_score=9.0)]), FakeSlack()
        index = {"CVE-2026-0001": SIGMA, "CVE-2026-0002": SIGMA}
        self.run_check(db, slack, index, answers={"CVE-2026-0001": RuntimeError("조회 실패"), "CVE-2026-0002": (SIGMA, True)})
        self.assertEqual([s["cve_id"] for s in slack.sent], ["CVE-2026-0002"])
        [w] = db.wrote("CVE-2026-0001")
        self.assertSoon(w["last_rule_check_at"])

    def test_time_budget_stops_before_the_next_cve(self):
        db, slack = FakeDB([_row("CVE-2026-0001"), _row("CVE-2026-0002", cvss_score=9.0)]), FakeSlack()
        now = time.time()
        ticks = iter([now, now + 3600])  # 첫 CVE 는 예산 안, 두 번째 CVE 앞에서 예산이 끝난다
        self.run_check(db, slack, {"CVE-2026-0001": SIGMA, "CVE-2026-0002": SIGMA},
                       deadline=now + 60, clock=lambda: next(ticks, now + 7200))
        self.assertEqual([s["cve_id"] for s in slack.sent], ["CVE-2026-0001"])
        self.assertEqual(db.wrote("CVE-2026-0002"), [])  # 쿨다운을 쓰지 않아 다음 실행이 그대로 이어받는다

    def test_first_index_with_update_alerts_refreshes_without_an_alert(self):
        # 갱신 알림을 처음 켠 색인까지의 차이는 알림 없이 화면만 맞춘다(main._rule_updates_on)
        db, slack = FakeDB([_row("CVE-2026-0001", snapshot=SIGMA, checked=_at(days=-10))]), FakeSlack()
        self.run_check(db, slack, {"CVE-2026-0001": SIGMA_V2})
        self.assertEqual((slack.sent, slack.updates, slack.digests), ([], [], []))
        self.assertEqual(db.rows["CVE-2026-0001"]["rules_snapshot"], SIGMA_V2)

    def test_changed_rule_on_a_cve_with_rules_is_announced_then_saved(self):
        old = _rules(network=[{"engine": "suricata7", "source": "Suricata 7 ET Open", "url": "",
                               "code": 'alert http any any -> any any (content:"/a"; sid:2027094; rev:3;)'}])
        new = _rules(network=[{"engine": "suricata7", "source": "Suricata 7 ET Open", "url": "",
                               "code": 'alert http any any -> any any (content:"/b"; sid:2027094; rev:4;)'}])
        db, slack = FakeDB([_row("CVE-2017-6334", snapshot=old, checked=_at(days=-10), title="Netgear RCE")]), FakeSlack()
        self.run_check(db, slack, {"CVE-2017-6334": new}, updates_on=True)
        self.assertEqual(slack.sent, [], "'공식 룰 발견'은 탐지 룰이 없던 CVE 에만")
        self.assertEqual(slack.updates, [{"cve_id": "CVE-2017-6334", "title": "Netgear RCE",
                                          "texts": ["ET Open SID 2027094 rev 3 → 4 (Suricata 7) — 탐지 조건 바뀜"],
                                          "url": "https://owner.github.io/Argus/cve.html?cve=CVE-2017-6334"}])
        self.assertEqual(db.rows["CVE-2017-6334"]["rules_snapshot"], new)
        self.run_check(db, slack, {"CVE-2017-6334": new}, updates_on=True)
        self.assertEqual(len(slack.updates), 1, "다음 회차는 다시 알리지 않는다")

    def test_failed_update_alert_keeps_the_old_snapshot(self):
        old = _rules(sigma={"engine": "sigma", "source": "SigmaHQ", "url": "https://example.invalid/r.yml",
                            "code": "title: a\ndetection:\n  sel: x\n"})
        new = _rules(sigma={"engine": "sigma", "source": "SigmaHQ", "url": "https://example.invalid/r.yml",
                            "code": "title: a\ndetection:\n  sel: y\n"})
        db = FakeDB([_row("CVE-2026-0001", snapshot=old, checked=_at(days=-10))])
        self.run_check(db, FakeSlack(ok=False), {"CVE-2026-0001": new}, updates_on=True)
        self.assertEqual(db.rows["CVE-2026-0001"]["rules_snapshot"], old)
        self.assertSoon(db.rows["CVE-2026-0001"]["last_rule_check_at"])
        ok = FakeSlack()
        self.run_check(db, ok, {"CVE-2026-0001": new}, updates_on=True)
        self.assertEqual([u["cve_id"] for u in ok.updates], ["CVE-2026-0001"], "다음 확인 때 다시 알린다")
        self.assertEqual(db.rows["CVE-2026-0001"]["rules_snapshot"], new)

    def test_slack_failure_saves_nothing_and_the_next_check_alerts_again(self):
        db = FakeDB([_row("CVE-2026-0001", title="제목")])
        index = {"CVE-2026-0001": SIGMA}
        failed = FakeSlack(ok=False)
        self.run_check(db, failed, index)
        self.assertEqual(len(failed.sent), 1)
        [w] = db.wrote("CVE-2026-0001")
        self.assertEqual(sorted(w), ["id", "last_rule_check_at", "updated_at"])  # 룰 있음 · 스냅샷을 적지 않는다
        self.assertSoon(w["last_rule_check_at"])
        self.assertFalse(db.rows["CVE-2026-0001"]["has_official_rules"])
        self.assertIsNone(db.rows["CVE-2026-0001"]["rules_snapshot"])
        fresh, _known = rule_refresh.due(db.get_rule_rows(list(index)), self.BUILT,
                                         lambda cve_id, snapshot: snapshot != index.get(cve_id))
        self.assertEqual([r["id"] for r in fresh], ["CVE-2026-0001"])
        # 다음 회차 — 다시 찾아 이번에는 알림이 나가고 스냅샷을 적는다. 그다음 회차는 다시 알리지 않는다.
        ok = FakeSlack()
        self.run_check(db, ok, index)
        self.assertEqual([s["cve_id"] for s in ok.sent], ["CVE-2026-0001"])
        self.assertEqual(db.rows["CVE-2026-0001"]["rules_snapshot"], SIGMA)
        self.run_check(db, ok, index)
        self.assertEqual(len(ok.sent), 1)

    def test_slack_failure_late_in_the_index_week_waits_for_the_next_index(self):
        # 색인은 일주일마다 만든다. 만든 지 6일이 넘은 색인으로 실패하면 '곧 다시 확인'(6일 전)이 이 색인보다 뒤라
        # 이 색인으로는 다시 보지 않고, 다음 색인(하루 안)이 다시 본다.
        built = _at(days=-6, hours=-12)
        db, index = FakeDB([_row("CVE-2026-0001")]), {"CVE-2026-0001": SIGMA}
        self.run_check(db, FakeSlack(ok=False), index, built=built)
        missing = lambda cve_id, snapshot: snapshot != index.get(cve_id)  # noqa: E731
        self.assertEqual(rule_refresh.due(db.get_rule_rows(list(index)), built, missing)[0], [])
        self.assertEqual([r["id"] for r in rule_refresh.due(db.get_rule_rows(list(index)), _at(), missing)[0]],
                         ["CVE-2026-0001"])


class RuleUpdatesOnTests(unittest.TestCase):
    """탐지 룰 갱신 알림은 처음 켠 회차의 색인을 기준으로 기록하고, 그 뒤에 만든 색인부터 켠다"""

    def check(self, built, baseline):
        written = []
        with mock.patch.object(main.pstate, "read_rule_update_baseline", return_value=baseline), \
                mock.patch.object(main.pstate, "write_rule_update_baseline", written.append):
            return main._rule_updates_on(built), written

    def test_first_run_records_the_index_and_stays_quiet(self):
        self.assertEqual(self.check("2026-11-29T12:33:25+00:00", ""), (False, ["2026-11-29T12:33:25+00:00"]))

    def test_later_index_turns_alerts_on(self):
        self.assertEqual(self.check("2026-12-06T03:40:00+00:00", "2026-11-29T12:33:25+00:00"), (True, []))
        self.assertEqual(self.check("2026-11-29T12:33:25+00:00", "2026-11-29T12:33:25+00:00"), (False, []))

    def test_old_index_without_a_build_time_records_nothing(self):
        self.assertEqual(self.check("", ""), (False, []))


class GeminiClientTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, main, "gemini_client", main.gemini_client)
        main.gemini_client = None

    def test_importing_main_does_not_make_the_client(self):
        code = (_STUB_GENAI + "CALLS = []\n"
                "class Client:\n"
                "    def __init__(self, *a, **k): CALLS.append(k.get('api_key'))\n"
                "genai.Client = Client\n"
                f"sys.path.insert(0, {SRC!r})\n"
                "import main\n"
                "print('RESULT', len(CALLS), main.gemini_client is None)\n"
                "first = main._gemini(); second = main._gemini()\n"
                "print('RESULT', len(CALLS), first is second, CALLS)\n")
        env = dict(os.environ, GEMINI_API_KEY="key-for-check")
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        got = [line for line in out.stdout.split("\n") if line.startswith("RESULT ")]
        self.assertEqual(got, ["RESULT 0 True", "RESULT 1 True ['key-for-check']"])

    def test_concurrent_first_use_makes_one_client(self):
        made = []

        def slow():
            time.sleep(0.05)
            made.append(object())
            return made[-1]

        got = []
        with mock.patch.object(main, "_new_gemini_client", slow):
            threads = [threading.Thread(target=lambda: got.append(main._gemini())) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(len(made), 1)
        self.assertTrue(all(g is made[0] for g in got))

    def test_client_failure_is_an_other_error_and_takes_no_quota_slot(self):
        def broken():
            raise RuntimeError("클라이언트를 만들지 못함")

        chunk = [{"id": "CVE-2026-0001", "title": "t", "description": "d"}]
        with mock.patch.object(main, "_new_gemini_client", broken), \
                mock.patch.object(rate_limit_manager, "check_and_wait", return_value=True) as slot:
            self.assertEqual(main._translate_chunk_with(chunk, "p", "m", "gemma_31b", 1), (None, "other"))
        slot.assert_not_called()
        self.assertIsNone(main.gemini_client)  # 다음 번에 다시 만들어 본다


if __name__ == "__main__":
    unittest.main()
