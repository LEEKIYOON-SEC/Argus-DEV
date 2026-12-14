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

    def send_official_rule_digest(self, items, dashboard_url=None):
        self.found_digests = getattr(self, "found_digests", []) + [[(i["id"], i["engines"]) for i in items]]
        return self.ok


def _row(cve_id, snapshot=None, checked=None, title=None, **extra):
    row = {"id": cve_id, "is_kev": True, "cvss_score": 9.8, "epss_score": 0.5, "rules_snapshot": snapshot,
           "last_rule_check_at": checked, "has_official_rules": bool(snapshot)}
    if title:
        row["last_alert_state"] = {"title_ko": title}
    row.update(extra)
    return row


class RuleCheckCase(unittest.TestCase):
    """실제 check_for_official_rules 를 가짜 DB · Slack · 룰 색인으로 돌리는 틀."""

    BUILT = _at(days=-1)

    def run_check(self, db, slack, index, answers=None, built=None, deadline=None, index_ok=True, clock=None,
                  updates_on=False, units=frozenset(rule_refresh.LEGACY_UNITS), seen=None, window=None):
        answers = answers if answers is not None else {cve: (rules, True) for cve, rules in index.items()}
        self.seen = dict(seen or {})
        # 사이트 창 기준 시각(pipeline_state rule_window_baseline) — 주지 않으면 회차 사이에 이어진다(처음 회차가 지금을 남긴다).
        if window is not None:
            self.window = window
        elif not hasattr(self, "window"):
            self.window = ""

        def read_window():
            if isinstance(self.window, Exception):
                raise self.window
            return self.window

        def write_window(at):
            self.window = at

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
                   mock.patch.object(main, "rule_manager_units", return_value=set(units)),
                   mock.patch.object(main.pstate, "read_rule_units_seen", lambda: dict(self.seen)),
                   mock.patch.object(main.pstate, "write_rule_units_seen", lambda table: self.seen.update(table)),
                   mock.patch.object(main.pstate, "read_rule_window_baseline", read_window),
                   mock.patch.object(main.pstate, "write_rule_window_baseline", write_window),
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


class OfficialRuleTests(RuleCheckCase):
    """색인(index)은 CVE → 지금 색인에 있는 룰. 스냅샷이 그 룰과 다르면 '빠진 룰이 있다'(rule_manager.missing 과 같은 뜻)."""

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


VC_NET = {"engine": "snort2", "source": "VulnCheck Community", "url": "https://example.invalid/vc.snort.rule#L1-L3",
          "code": 'alert tcp any any -> any any (msg:"VULNCHECK x"; sid:12900067; rev:1;)'}
CS_APPSEC = {"engine": "crowdsec_appsec", "source": "CrowdSec", "ver": "0.2", "url": "https://example.invalid/vpatch.yaml",
             "code": "name: crowdsecurity/vpatch-x\nrules:\n  - zones: [URI]\n"}


class NewRuleSourceTests(RuleCheckCase):
    """새로 넣은 출처(VulnCheck · CrowdSec)는 처음 들어온 색인부터 36시간 그 출처의 룰로 알리지 않는다 — 스냅샷은 바꾼다.
    '공식 룰 발견'이 한 회차에 묶음 기준(10건)을 넘으면 한 통으로."""

    UNITS = frozenset(rule_refresh.LEGACY_UNITS | {"vulncheck", "crowdsec_appsec"})

    def test_rules_only_from_a_new_source_are_saved_without_an_alert(self):
        db, slack = FakeDB([_row("CVE-2026-0001"), _row("CVE-2026-0002", cvss_score=9.0)]), FakeSlack()
        index = {"CVE-2026-0001": _rules(network=[VC_NET]), "CVE-2026-0002": _rules(crowdsec_appsec=CS_APPSEC)}
        self.run_check(db, slack, index, units=self.UNITS)
        self.assertEqual(slack.sent, [])
        self.assertEqual({c: db.rows[c]["rules_snapshot"] for c in index}, index)
        self.assertEqual(self.seen, {"vulncheck": self.BUILT, "crowdsec_appsec": self.BUILT}, "처음 본 색인 시각을 남긴다")

    def test_an_old_source_rule_found_together_still_alerts(self):
        db, slack = FakeDB([_row("CVE-2026-0001")]), FakeSlack()
        both = dict(SIGMA, network=[VC_NET])
        self.run_check(db, slack, {"CVE-2026-0001": both}, units=self.UNITS)
        self.assertEqual([s["cve_id"] for s in slack.sent], ["CVE-2026-0001"])

    def test_after_the_quiet_window_a_new_source_alerts_like_the_others(self):
        db, slack = FakeDB([_row("CVE-2026-0001")]), FakeSlack()
        first = _at(days=-3)
        self.run_check(db, slack, {"CVE-2026-0001": _rules(network=[VC_NET])}, units=self.UNITS,
                       seen={"vulncheck": first, "crowdsec_appsec": first})
        self.assertEqual([s["cve_id"] for s in slack.sent], ["CVE-2026-0001"])

    def test_update_alerts_skip_new_source_rules_but_the_snapshot_follows_the_index(self):
        old = SIGMA_V2
        new = dict(SIGMA_V2, network=[VC_NET], crowdsec_appsec=CS_APPSEC)
        db, slack = FakeDB([_row("CVE-2026-0001", snapshot=old, checked=_at(days=-10))]), FakeSlack()
        self.run_check(db, slack, {"CVE-2026-0001": new}, updates_on=True, units=self.UNITS)
        self.assertEqual((slack.updates, slack.digests), ([], []))
        self.assertEqual(db.rows["CVE-2026-0001"]["rules_snapshot"], new)

    def test_many_found_in_one_run_is_one_digest(self):
        cves = [f"CVE-2026-{1000 + i}" for i in range(11)]
        db, slack = FakeDB([_row(c) for c in cves]), FakeSlack()
        self.run_check(db, slack, {c: SIGMA for c in cves})
        self.assertEqual(slack.sent, [], "하나씩 보내지 않는다")
        self.assertEqual(slack.found_digests, [[(c, ["Sigma"]) for c in cves]], "한 통 — 재확인 순서(중요도 · 번호)대로")
        self.assertTrue(all(db.rows[c]["rules_snapshot"] == SIGMA for c in cves), "묶음이 나간 뒤 저장한다")
        ten = [f"CVE-2026-{2000 + i}" for i in range(10)]
        db, slack = FakeDB([_row(c) for c in ten]), FakeSlack()
        self.run_check(db, slack, {c: SIGMA for c in ten})
        self.assertEqual((len(slack.sent), getattr(slack, "found_digests", [])), (10, []), "10건까지는 하나씩")

    def test_failed_digest_saves_nothing_and_checks_again_soon(self):
        cves = [f"CVE-2026-{1000 + i}" for i in range(11)]
        db = FakeDB([_row(c) for c in cves])
        self.run_check(db, FakeSlack(ok=False), {c: SIGMA for c in cves})
        for c in cves:
            self.assertIsNone(db.rows[c]["rules_snapshot"])
            self.assertSoon(db.rows[c]["last_rule_check_at"])


SIGMA_V3 = _rules(sigma={"source": "SigmaHQ", "code": "title: suspicious request v3", "url": "https://example.invalid/r.yml"})


class OutsideWindowTests(RuleCheckCase):
    """11차부터 사이트 창(90일) 밖의 공개 룰 · KEV 행도 보이고 룰 비교를 받는다. 기준 시각(처음 룰을 비교한 때)에 이미 창 밖이던
    행은 창 밖에 있던 동안 비교를 받지 않았다 — 그 차이는 첫 비교에서 알리지 않고 맞춘다. 맞춘 뒤에는 다른 행처럼 알린다."""

    OLD = _at(days=-200)

    def test_rules_changed_while_outside_the_window_are_matched_without_an_alert(self):
        db, slack = FakeDB([_row("CVE-2021-0001", snapshot=SIGMA, checked=self.OLD, updated_at=self.OLD)]), FakeSlack()
        self.run_check(db, slack, {"CVE-2021-0001": SIGMA_V2}, updates_on=True)
        self.assertEqual((slack.sent, slack.updates, slack.digests), ([], [], []))
        self.assertEqual(db.rows["CVE-2021-0001"]["rules_snapshot"], SIGMA_V2)
        self.assertRecent(db.rows["CVE-2021-0001"]["updated_at"])
        self.assertRecent(self.window)  # 처음 회차가 기준 시각을 남긴다
        # 맞춘 뒤(갱신 시각이 창 안)에는 다른 행처럼 알린다.
        db.rows["CVE-2021-0001"]["last_rule_check_at"] = _at(days=-3)
        self.run_check(db, slack, {"CVE-2021-0001": SIGMA_V3}, updates_on=True)
        self.assertEqual([u["cve_id"] for u in slack.updates], ["CVE-2021-0001"])

    def test_detection_rules_found_while_outside_the_window_are_saved_without_an_alert(self):
        both = dict(NUCLEI, sigma=SIGMA["sigma"])
        db, slack = FakeDB([_row("CVE-2021-0002", snapshot=NUCLEI, checked=self.OLD, updated_at=self.OLD)]), FakeSlack()
        self.run_check(db, slack, {"CVE-2021-0002": both})
        self.assertEqual(slack.sent, [])
        self.assertEqual(db.rows["CVE-2021-0002"]["rules_snapshot"], both)
        self.assertRecent(db.rows["CVE-2021-0002"]["updated_at"])

    def test_an_unfinished_try_leaves_the_update_time_so_the_next_one_is_quiet_too(self):
        both = dict(NUCLEI, sigma=SIGMA["sigma"])
        db = FakeDB([_row("CVE-2021-0001", snapshot=SIGMA, checked=self.OLD, updated_at=self.OLD),
                     _row("CVE-2021-0002", snapshot=NUCLEI, checked=self.OLD, updated_at=self.OLD)])
        index = {"CVE-2021-0001": SIGMA_V2, "CVE-2021-0002": both}
        self.run_check(db, FakeSlack(), index, updates_on=True,
                       answers={"CVE-2021-0001": (SIGMA_V2, False), "CVE-2021-0002": (both, False)})
        for cve in index:
            [w] = db.wrote(cve)
            self.assertEqual(sorted(w), ["id", "last_rule_check_at"], "갱신 시각을 건드리지 않는다")
            self.assertSoon(w["last_rule_check_at"])
        slack = FakeSlack()
        self.run_check(db, slack, index, updates_on=True)
        self.assertEqual((slack.sent, slack.updates, slack.digests), ([], [], []))
        self.assertEqual({c: db.rows[c]["rules_snapshot"] for c in index}, index)

    def test_a_row_that_left_the_window_after_the_baseline_alerts_as_before(self):
        # 기준 시각이 100일 전이면 그때의 창은 190일 전까지 — 120일 전에 갱신된 행은 그때 창 안이라 비교를 받아 왔다.
        row = _row("CVE-2025-0001", snapshot=SIGMA, checked=_at(days=-120), updated_at=_at(days=-120))
        db, slack = FakeDB([row]), FakeSlack()
        self.run_check(db, slack, {"CVE-2025-0001": SIGMA_V2}, updates_on=True, window=_at(days=-100))
        self.assertEqual([u["cve_id"] for u in slack.updates], ["CVE-2025-0001"])

    def test_regular_recheck_rows_carry_no_update_time_and_alert_as_before(self):
        # 기존 재확인 대상(get_rule_recheck_candidates — 룰을 못 찾은 행을 7일마다 본다)은 갱신 시각을 싣지 않는다. 11차 전에도
        # 창과 상관없이 보던 행이라 그대로 알린다.
        class RecheckOnly(FakeDB):
            def get_rule_rows(self, ids, days=90):
                return {}

            def get_rule_recheck_candidates(self, limit=10):
                return [{k: v for k, v in r.items() if k != "updated_at"}
                        for r in super().get_rule_recheck_candidates(limit)]

        db = RecheckOnly([_row("CVE-2026-0001", updated_at=self.OLD)], regular=["CVE-2026-0001"])
        slack = FakeSlack()
        self.run_check(db, slack, {"CVE-2026-0001": SIGMA})
        self.assertEqual([s["cve_id"] for s in slack.sent], ["CVE-2026-0001"])

    def test_unreadable_baseline_keeps_rows_outside_the_window_now_quiet(self):
        db, slack = FakeDB([_row("CVE-2021-0001", snapshot=SIGMA, checked=self.OLD, updated_at=self.OLD)]), FakeSlack()
        self.run_check(db, slack, {"CVE-2021-0001": SIGMA_V2}, updates_on=True, window=RuntimeError("상태 조회 실패"))
        self.assertEqual((slack.updates, slack.digests), ([], []))
        self.assertEqual(db.rows["CVE-2021-0001"]["rules_snapshot"], SIGMA_V2)
        self.assertIsInstance(self.window, RuntimeError, "읽지 못했으면 기준 시각을 새로 적지 않는다")

    def test_cutoff(self):
        cut = rule_refresh.window_cutoff("2026-12-10T00:00:00+00:00", 90)
        self.assertEqual(cut, datetime.datetime(2026, 9, 11, tzinfo=UTC))
        # 시간대를 따져 견준다 — '2026-09-11T08:00+09:00' 은 글자로는 기준보다 뒤지만 UTC 로 9-10 23:00 이라 앞이다.
        self.assertTrue(rule_refresh.outside_before({"updated_at": "2026-09-11T08:00:00+09:00"}, cut))
        self.assertFalse(rule_refresh.outside_before({"updated_at": "2026-09-11T10:00:00+09:00"}, cut))
        self.assertFalse(rule_refresh.outside_before({"updated_at": "2026-01-01T00:00:00+00:00"}, None))
        self.assertFalse(rule_refresh.outside_before({}, cut))
        self.assertIsNone(rule_refresh.window_cutoff("", 90))


class QuietUnitsTests(unittest.TestCase):
    def test_window(self):
        built = "2026-12-11T03:40:00+00:00"
        quiet, table = rule_refresh.quiet_units({"sigma", "vulncheck"}, built, {})
        self.assertEqual((quiet, table), (frozenset({"vulncheck"}), {"vulncheck": built}))
        later = "2026-12-12T03:40:00+00:00"
        self.assertEqual(rule_refresh.quiet_units({"vulncheck"}, later, table)[0], frozenset({"vulncheck"}),
                         "다음 날 색인까지는 조용히")
        self.assertEqual(rule_refresh.quiet_units({"vulncheck"}, "2026-12-13T03:40:00+00:00", table)[0], frozenset())
        self.assertEqual(rule_refresh.quiet_units({"vulncheck"}, "", {})[0], frozenset(), "만든 시각이 없는 옛 색인")

    def test_without(self):
        rules = dict(SIGMA, network=[VC_NET, {"engine": "snort2", "source": "Snort 2.9 ET Open", "code": "alert"}],
                     crowdsec_appsec=CS_APPSEC)
        out = rule_refresh.without(rules, {"vulncheck", "crowdsec_appsec"})
        self.assertEqual([r["source"] for r in out["network"]], ["Snort 2.9 ET Open"])
        self.assertIsNone(out["crowdsec_appsec"])
        self.assertEqual(out["sigma"], SIGMA["sigma"])
        self.assertIs(rule_refresh.without(rules, frozenset()), rules)

    def test_found_labels(self):
        rules = dict(SIGMA, network=[VC_NET, dict(VC_NET, engine="suricata7"),
                                     {"engine": "snort2", "source": "Snort 2.9 ET Open", "code": "alert"}],
                     crowdsec_appsec=CS_APPSEC)
        rules["sigma"] = dict(rules["sigma"], engine="sigma")
        self.assertEqual(rule_refresh.found_labels(rules),
                         ["Snort 2.9 (VulnCheck)", "Suricata 7 (VulnCheck)", "Snort 2.9 (ET Open)", "Sigma", "CrowdSec AppSec"])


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


class BulkLaneOrderTests(unittest.TestCase):
    """16차 — 공식 룰 재확인은 대조 · 묶음 알림 바로 뒤, AI 분석 · 번역보다 먼저 돈다. 대조는 재확인 몫을 남기고 멈추고,
    분석 · 번역이 시간 예산을 다 써도 재확인은 빠지지 않는다. 끝에 단계마다 걸린 시간을 한 줄로 남긴다.
    17차 — 분석 다시 만들기는 맨 끝(번역 뒤)이라 남은 시간만 쓴다."""
    ORDER = ["sweep", "digest", "rules", "backfill", "translate", "refresh"]

    def run_lane(self, spend):
        """가짜 시계로 bulk-lane 을 돌린다 — spend: 단계 이름 → 그 단계가 쓰는 초."""
        clock = {"now": 1_000_000.0}
        calls = []

        def stage(name, at):
            def run(*args, **kwargs):
                calls.append((name, args[at] if at is not None else None, clock["now"]))
                clock["now"] += spend.get(name, 0)
            return run
        patches = [
            mock.patch.object(main.time, "time", side_effect=lambda: clock["now"]),
            mock.patch.object(main, "Collector"), mock.patch.object(main, "create_store"),
            mock.patch.object(main, "SlackNotifier"),
            mock.patch.object(main.pstate, "read_rpd_state", return_value={}),
            mock.patch.object(main.pstate, "merge_rpd_state"),
            mock.patch.object(main.ai_provenance, "load_anthropic_ledger", return_value=None),
            mock.patch.object(main.package_index, "get"),
            mock.patch.object(main, "sweep_heavy_signals", side_effect=stage("sweep", 3)),
            mock.patch.object(main.pipeline, "flush_digest", side_effect=stage("digest", None)),
            mock.patch.object(main, "check_for_official_rules", side_effect=stage("rules", 2)),
            mock.patch.object(main, "backfill_reports", side_effect=stage("backfill", 1)),
            mock.patch.object(main, "refresh_reports", side_effect=stage("refresh", 1)),
            mock.patch.object(main, "translate_tracked", side_effect=stage("translate", 1)),
        ]
        for p in patches:
            p.start()
        try:
            with self.assertLogs("Argus", level="INFO") as logs:
                main._main()
        finally:
            for p in reversed(patches):
                p.stop()
        return calls, "\n".join(logs.output), 1_000_000.0

    def test_rule_recheck_runs_before_analysis_and_translation(self):
        budget = main.config.PERFORMANCE["bulk_deadline_minutes"] * 60
        reserve = main.config.PERFORMANCE["rule_recheck_reserve_minutes"] * 60
        self.assertGreater(reserve, 0)
        # 대조가 제 몫을 다 쓰고, 리포트 보강이 남은 예산을 다 써도
        calls, log, started = self.run_lane({"sweep": budget - reserve, "backfill": budget})
        self.assertEqual([name for name, _d, _t in calls], self.ORDER)
        deadlines = {name: d for name, d, _t in calls}
        self.assertEqual(deadlines["sweep"], started + budget - reserve, "대조는 재확인 몫을 남기고 멈춘다")
        self.assertEqual(deadlines["rules"], started + budget)
        rules_at = next(t for name, _d, t in calls if name == "rules")
        self.assertLessEqual(rules_at, deadlines["rules"] - reserve, "재확인은 적어도 제 몫의 시간이 남았을 때 시작한다")
        self.assertNotIn("건너뛴다", log)
        self.assertRegex(log, r"⏱ 단계 시간: 준비 0초 · 대조 · 묶음 알림 \d+초 · 공식 룰 재확인 0초 · 리포트 보강 \d+초 · "
                              r"번역 0초 · 분석 다시 만들기 0초 \(예산 \d+분\)")
        self.assertIn(f"대조 · 묶음 알림 {budget - reserve}초", log)
        self.assertIn(f"리포트 보강 {budget}초", log)

    def test_regeneration_runs_last_and_takes_only_what_is_left(self):
        """17차 — 번역이 먼저 돌고, 다시 만들기는 같은 마감으로 맨 끝에서 남은 시간만 쓴다."""
        budget = main.config.PERFORMANCE["bulk_deadline_minutes"] * 60
        calls, log, started = self.run_lane({"backfill": 600, "translate": 400, "refresh": 300})
        self.assertEqual([name for name, _d, _t in calls], self.ORDER)
        at = {name: t for name, _d, t in calls}
        self.assertEqual(at["refresh"] - at["translate"], 400, "번역이 끝난 뒤에 시작한다")
        self.assertEqual({name: d for name, d, _t in calls}["refresh"], started + budget)
        self.assertIn("번역 400초 · 분석 다시 만들기 300초", log)

    def test_rule_recheck_is_called_even_after_the_sweep_overruns(self):
        """대조가 예산을 넘겨도 재확인을 부르는 쪽에서 건너뛰지 않는다 — 무엇을 할 수 있는지는 재확인이 스스로 본다."""
        budget = main.config.PERFORMANCE["bulk_deadline_minutes"] * 60
        calls, log, _started = self.run_lane({"sweep": budget + 60})
        self.assertEqual([name for name, _d, _t in calls], self.ORDER)
        self.assertNotIn("건너뛴다", log)


if __name__ == "__main__":
    unittest.main()
