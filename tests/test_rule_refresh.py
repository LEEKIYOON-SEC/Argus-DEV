import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

import rule_manager as rm  # noqa: E402
import rule_refresh as rr  # noqa: E402

BUILT = "2026-10-25T03:40:00+00:00"


class FakeStore:
    def __init__(self, rows, regular=(), fail=False):
        self.rows = rows
        self.regular = list(regular)
        self.fail = fail
        self.writes = []
        self.limits = []
        self.asked = []

    def get_rule_rows(self, ids, days=90):
        if self.fail:
            raise RuntimeError("조회 실패")
        self.asked.append(list(ids))
        return {i: self.rows[i] for i in ids if i in self.rows}

    def get_rule_recheck_candidates(self, limit=10):
        self.limits.append(limit)
        return self.regular[:limit]

    def upsert_cve(self, data):
        self.writes.append(dict(data))


SIGMA_SNAP = {"sigma": {"engine": "sigma", "source": "SigmaHQ", "url": "https://github.com/SigmaHQ/sigma/blob/x/r.yml"},
              "network": [], "yara": None, "nuclei": None, "splunk": None}
NUCLEI_SNAP = {"sigma": None, "network": [], "yara": None, "splunk": None,
               "nuclei": {"engine": "nuclei", "source": "nuclei-templates", "link_only": True,
                          "url": "https://github.com/projectdiscovery/nuclei-templates/blob/main/x.yaml"}}


def row(cve, has_rules, checked=None, kev=False, cvss=0.0, epss=0.0, snapshot="auto"):
    """has_rules — 탐지 룰이 이미 있는 행(운영처럼 has_official_rules 와 탐지 룰이 든 스냅샷을 함께 둔다)."""
    snap = (SIGMA_SNAP if has_rules else None) if snapshot == "auto" else snapshot
    return {"id": cve, "has_official_rules": has_rules, "last_rule_check_at": checked,
            "rules_snapshot": snap, "is_kev": kev, "cvss_score": cvss, "epss_score": epss}


def lacking(*cves):
    """스냅샷에 지금 색인의 룰이 빠진 CVE (rule_manager.missing 대신)"""
    return lambda cve, _snapshot: cve in cves


def ids(rows):
    return [r["id"] for r in rows]


class DueTests(unittest.TestCase):
    """스냅샷에 지금 색인의 룰이 빠졌고 이 색인으로 아직 다시 보지 않은 CVE 만 — 룰이 없던 것과 있던 것으로 나눈다"""

    def test_only_rows_missing_rules_not_yet_seen_with_this_index(self):
        rows = {"CVE-2026-0001": row("CVE-2026-0001", False),
                "CVE-2026-0002": row("CVE-2026-0002", True, "2026-10-20T10:00:00+09:00"),
                "CVE-2026-0003": row("CVE-2026-0003", True, "2026-10-25T13:40:00+09:00"),
                "CVE-2026-0004": row("CVE-2026-0004", True, "2026-10-25T13:39:59+09:00"),
                "CVE-2026-0005": row("CVE-2026-0005", False)}
        fresh, known = rr.due(rows, BUILT, lacking("CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004"))
        self.assertEqual(ids(fresh), ["CVE-2026-0001"], "0005 는 스냅샷이 색인과 같다")
        self.assertEqual(ids(known), ["CVE-2026-0002", "CVE-2026-0004"],
                         "색인을 만들고 한 시간 안에 본 것(0004)은 옛 색인으로 봤을 수 있어 한 번 더, 그 뒤에 본 것(0003)은 "
                         "넘어간다 — 시간대가 달라도 시각으로 비교한다(KST 13:40 = UTC 04:40)")

    def test_most_important_first(self):
        rows = {c: row(c, False, kev=k, cvss=s, epss=e) for c, k, s, e in (
            ("CVE-2026-0001", False, 9.8, 0.1), ("CVE-2026-0002", True, 5.0, 0.0),
            ("CVE-2026-0003", False, 9.8, 0.5), ("CVE-2026-0004", True, 9.1, 0.0))}
        fresh, _ = rr.due(rows, BUILT, lambda *_: True)
        self.assertEqual(ids(fresh), ["CVE-2026-0004", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0001"],
                         "KEV → CVSS → EPSS (기존 재확인과 같은 순서)")

    def test_without_build_time_nothing_is_due(self):
        rows = {"CVE-2026-0001": row("CVE-2026-0001", False)}
        self.assertEqual(rr.due(rows, "", lambda *_: True), ([], []), "옛 색인(generated_at 없음)")
        self.assertEqual(rr.due(rows, "언젠가", lambda *_: True), ([], []))

    def test_split_by_detection_rules_in_the_snapshot_not_by_the_flag(self):
        rows = {"CVE-2026-0001": row("CVE-2026-0001", True, snapshot=NUCLEI_SNAP),
                "CVE-2026-0002": row("CVE-2026-0002", True),
                "CVE-2026-0003": row("CVE-2026-0003", True, snapshot=None),
                "CVE-2026-0004": row("CVE-2026-0004", True, snapshot={**NUCLEI_SNAP, "network": [{"engine": "snort3"}]})}
        fresh, known = rr.due(rows, BUILT, lambda *_: True)
        self.assertEqual(ids(fresh), ["CVE-2026-0001", "CVE-2026-0003"],
                         "nuclei 만 있던 행(has_official_rules 는 nuclei 로 켜졌다)과 어떤 룰인지 없는 행은 탐지 룰이 없던 것 — "
                         "나중에 탐지 룰이 생기면 알린다")
        self.assertEqual(ids(known), ["CVE-2026-0002", "CVE-2026-0004"], "탐지 룰이 이미 있으면 알림 없이 스냅샷만")


class FoundKindTests(unittest.TestCase):
    """탐지 룰(Sigma · Snort · Suricata · Splunk · YARA)과 nuclei 점검 템플릿을 가른다 — 화면 PUBLIC_DETECTION 과 같은 기준"""

    def test_detection_rules(self):
        for snap in ({"sigma": {"x": 1}}, {"yara": {"x": 1}}, {"splunk": {"x": 1}}, {"network": [{"engine": "suricata7"}]},
                     {**NUCLEI_SNAP, "network": [{"engine": "snort2"}]}):
            self.assertTrue(rr.has_detection(snap), snap)
            self.assertEqual(rr.found_kind(snap), "detection", snap)

    def test_nuclei_only_is_a_check_template(self):
        self.assertFalse(rr.has_detection(NUCLEI_SNAP))
        self.assertEqual(rr.found_kind(NUCLEI_SNAP), "check")

    def test_nothing(self):
        empty = {"sigma": None, "network": [], "yara": None, "nuclei": None, "splunk": None}
        for snap in (empty, {}, None, "not a dict"):
            self.assertFalse(rr.has_detection(snap))
            self.assertIsNone(rr.found_kind(snap))

    def test_keys(self):
        self.assertEqual(set(rr.DETECTION_KEYS) | set(rr.CHECK_KEYS), set(rr.RULE_KEYS), "색인이 주는 룰 종류를 빠짐없이 가른다")
        self.assertFalse(set(rr.DETECTION_KEYS) & set(rr.CHECK_KEYS))


class WeeklyReportRuleCountTests(unittest.TestCase):
    """주간 리포트 '공개 탐지 룰 확보' — nuclei 점검 템플릿만 있는 CVE 는 세지 않는다"""

    def test_counts_detection_engines_only(self):
        import datetime
        import weekly_report as wr
        start, end = datetime.date(2026, 11, 16), datetime.date(2026, 11, 22)
        base = {"date": "2026-11-18T10:00:00+09:00", "published": "2026-11-17", "cvss": 7.5, "affected": []}
        week = [dict(base, id="CVE-2026-0001", rule_engines=["nuclei"], has_official_rules=True),
                dict(base, id="CVE-2026-0002", rule_engines=["snort2", "nuclei"], has_official_rules=True),
                dict(base, id="CVE-2026-0003", rule_engines=["sigma"], has_official_rules=True),
                dict(base, id="CVE-2026-0004", rule_engines=[], has_official_rules=True),
                dict(base, id="CVE-2026-0005", rule_engines=[])]
        with mock.patch.object(wr.pages, "base_url", return_value=None):
            body = wr.build_weekly_body(week, "2026-W47", start, end)
        self.assertIn("| 🛡️ 공개 탐지 룰 확보 | 2 |", body, "Snort · Sigma 만 — nuclei 만(0001) · 엔진 없는 공식 룰 표시(0004)는 아님")


class PlanTests(unittest.TestCase):
    """알림 예산은 그대로 — 룰이 빠진 CVE 가 먼저, 남는 자리는 기존 재확인 대상"""

    def test_missing_first_then_regular_within_budget(self):
        rows = {f"CVE-2026-000{i}": row(f"CVE-2026-000{i}", i > 3) for i in range(1, 6)}
        db = FakeStore(rows, regular=[row("CVE-2026-0001", False), row("CVE-2025-1111", False),
                                      row("CVE-2025-2222", False)])
        candidates, known = rr.plan(db, sorted(rows) + ["CVE-2026-9999"], BUILT, 5, lambda *_: True)
        self.assertEqual(ids(candidates), ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2025-1111"],
                         "기존 대상과 겹치는 CVE 는 한 번만")
        self.assertEqual(db.limits, [2])
        self.assertEqual(ids(known), ["CVE-2026-0004", "CVE-2026-0005"])

    def test_missing_fills_the_budget_and_regular_is_not_queried(self):
        rows = {f"CVE-2026-000{i}": row(f"CVE-2026-000{i}", False) for i in range(1, 5)}
        db = FakeStore(rows, regular=[row("CVE-2025-1111", False)])
        candidates, _ = rr.plan(db, sorted(rows), BUILT, 3, lambda *_: True)
        self.assertEqual(len(candidates), 3)
        self.assertEqual(db.limits, [], "자리가 없으면 기존 대상을 조회하지 않는다")

    def test_lookup_failure_falls_back_to_regular(self):
        db = FakeStore({}, regular=[row("CVE-2025-1111", False)], fail=True)
        candidates, known = rr.plan(db, ["CVE-2026-0001"], BUILT, 10, lambda *_: True)
        self.assertEqual((ids(candidates), known), (["CVE-2025-1111"], []))

    def test_old_index_keeps_previous_behavior(self):
        db = FakeStore({"CVE-2026-0001": row("CVE-2026-0001", False)}, regular=[row("CVE-2025-1111", False)])
        candidates, known = rr.plan(db, ["CVE-2026-0001"], "", 10, lambda *_: True)
        self.assertEqual((ids(candidates), known, db.limits, db.asked), (["CVE-2025-1111"], [], [10], []))


def net(engine, source, sid, rev=1):
    return {"engine": engine, "source": source, "url": "", "path": f"{source}:sid{sid}", "license": "GPLv2",
            "code": f'alert http any any -> any any ( msg:"SERVER-WEBAPP x"; reference:cve,2026-109618; '
                    f'sid:{sid}; rev:{rev}; )'}


NUCLEI = {"engine": "nuclei", "source": "nuclei-templates", "license": "MIT", "link_only": True,
          "path": "http/cves/2026/CVE-2026-109618.yaml",
          "url": "https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/CVE-2026-109618.yaml"}
YARA_NO_LICENSE = {"engine": "yara", "source": "YARA Forge", "license_url": "N/A",
                   "url": "https://github.com/SIFalcon/Detection/blob/2d7c/a.yar"}
YARA_DRL = {"engine": "yara", "source": "YARA Forge", "author": "F",
            "license_url": "https://github.com/Neo23x0/signature-base/blob/94a1c48d/LICENSE",
            "url": "https://github.com/Neo23x0/signature-base/blob/278165d7/yara/b.yar#L2-L31"}
# 2026-10-22 운영 색인의 CVE-2026-109618 과 같은 꼴(본문만 줄였다) + 라이선스가 다른 YARA 둘
INDEX = {"CVE-2026-109618": [NUCLEI,
                             net("snort2", "Snort 2.9 Community", 67359), net("snort2", "Snort 2.9 Community", 67375),
                             net("snort3", "Snort 3 Community", 67359), net("snort3", "Snort 3 Community", 67375),
                             YARA_NO_LICENSE, YARA_DRL]}


class MissingTests(unittest.TestCase):
    """스냅샷을 지금 색인과 견준다 — search_public_only 가 고를 룰 가운데 스냅샷에 없는 것이 있으면 다시 본다"""

    def setUp(self):
        patches = [mock.patch.object(rm, "_index", return_value=INDEX),
                   mock.patch.object(rm, "_fetch_text", lambda e: e.get("code") or "rule b {}")]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def made_now(self):
        rules, complete = rm.RuleManager().search_public_only("CVE-2026-109618")
        self.assertTrue(complete)
        return json.loads(json.dumps(rules))  # DB 를 거친 꼴

    def test_snapshot_without_the_index_rules_is_missing(self):
        self.assertTrue(rm.missing("CVE-2026-109618", None), "분석 전이라 스냅샷이 없다")
        empty = {"sigma": None, "network": [], "yara": None, "nuclei": None, "splunk": None}
        self.assertTrue(rm.missing("CVE-2026-109618", empty), "운영의 CVE-2026-109618 — 색인에 Snort 룰이 있는데 비어 있다")
        self.assertTrue(rm.missing("CVE-2026-109618", {**empty, "nuclei": rm._pack(NUCLEI)}))
        self.assertFalse(rm.missing("CVE-2026-0000", None), "색인에 없는 CVE")

    def test_snapshot_made_from_this_index_misses_nothing(self):
        snap = self.made_now()
        self.assertEqual([r["engine"] for r in snap["network"]], ["snort2", "snort2", "snort3", "snort3"])
        self.assertEqual([r["url"] for r in snap["yara"]], [YARA_DRL["url"], YARA_NO_LICENSE["url"]],
                         "엔진 칸은 목록(12차) — 본문을 실을 수 있는 YARA 가 앞서고 링크만 둔 YARA 는 뒤에")
        self.assertFalse(rm.missing("CVE-2026-109618", snap))

    def test_new_revision_of_the_same_rule_is_seen_again(self):
        snap = self.made_now()
        for r in snap["network"]:
            r["code"] = r["code"].replace("rev:1", "rev:0")
        self.assertTrue(rm.missing("CVE-2026-109618", snap),
                        "같은 SID 라도 rev 가 다르면 다시 본다 — 2026-12 전에는 보지 않아 화면에 옛 판이 남았다(운영 57건)")

    def test_sigma_and_splunk_versions_come_from_the_index(self):
        index = {"CVE-2026-0001": [{"engine": "sigma", "source": "SigmaHQ", "url": "https://github.com/SigmaHQ/sigma/blob/master/r.yml",
                                    "ver": "2026-11-20"},
                                   {"engine": "splunk", "source": "Splunk ESCU", "ver": "7",
                                    "url": "https://github.com/splunk/security_content/blob/develop/detections/d.yml"}]}
        snap = {"network": [], "yara": None, "nuclei": None,
                "sigma": {"engine": "sigma", "source": "SigmaHQ", "url": index["CVE-2026-0001"][0]["url"],
                          "code": "title: x\ndate: 2021-08-25\nmodified: 2026-11-20\n"},
                "splunk": {"engine": "splunk", "source": "Splunk ESCU", "url": index["CVE-2026-0001"][1]["url"],
                           "code": "name: d\nversion: 7\nsearch: x\n"}}
        with mock.patch.object(rm, "_index", return_value=index):
            self.assertFalse(rm.missing("CVE-2026-0001", snap), "판이 같다")
            index["CVE-2026-0001"][1]["ver"] = "8"
            self.assertTrue(rm.missing("CVE-2026-0001", snap), "Splunk version 7 → 8")
            index["CVE-2026-0001"][1]["ver"] = ""
            self.assertFalse(rm.missing("CVE-2026-0001", snap), "판을 적지 않은 옛 색인은 판을 견주지 않는다")
            index["CVE-2026-0001"][0]["ver"] = "2026-11-30"
            self.assertTrue(rm.missing("CVE-2026-0001", snap), "Sigma modified 가 바뀌었다")

    def test_snapshot_without_an_indexed_rule_or_with_moved_link_is_missing(self):
        snap = self.made_now()
        snap["network"] = [r for r in snap["network"] if rm.rule_key(r) != ("snort3", "Snort 3 Community:sid67375")]
        self.assertTrue(rm.missing("CVE-2026-109618", snap),
                        "CVE 당 3건으로 자르던 때의 운영 스냅샷 — Snort 3 sid 67375 가 없다")
        snap = self.made_now()
        snap["yara"][0]["url"] = "https://github.com/Neo23x0/signature-base/blob/3ce6640c/yara/b.yar#L2-L31"
        self.assertTrue(rm.missing("CVE-2026-109618", snap), "YARA Forge 가 링크를 새 커밋으로 옮겼다")


    def test_snapshot_body_longer_than_its_line_range_is_missing(self):
        snap = self.made_now()
        self.assertFalse(rm.missing("CVE-2026-109618", snap))
        snap["yara"][0]["code"] = "\n".join(f"line {n}" for n in range(200))
        self.assertTrue(rm.missing("CVE-2026-109618", snap), "파일 앞 6000자를 통째로 실은 옛 스냅샷 — 링크는 30줄")


class CutTests(unittest.TestCase):
    """원문은 링크의 줄 범위(#L2-L31)만 싣는다 — 여러 룰이 든 YARA 파일에서 다른 룰이 실리지 않게"""

    FILE = "\n".join(f"line {n}" for n in range(1, 101))

    def test_cuts_to_the_line_range(self):
        self.assertEqual(rm._cut(self.FILE, "https://github.com/a/b/blob/c/d.yar#L40-L42"), "line 40\nline 41\nline 42")
        self.assertEqual(rm._cut(self.FILE, "https://github.com/a/b/blob/c/d.yar#L7"), "line 7")

    def test_keeps_the_text_when_there_is_no_usable_range(self):
        self.assertEqual(rm._cut(self.FILE, "https://github.com/a/b/blob/c/d.yml"), self.FILE)
        self.assertEqual(rm._cut(self.FILE, "https://github.com/a/b/blob/c/d.yar#L500-L510"), self.FILE)
        self.assertEqual(rm._cut(self.FILE, "https://github.com/a/b/blob/c/d.yar#L9-L3"), self.FILE)

    def test_fetch_requests_the_file_without_the_fragment_and_cuts(self):
        resp = mock.Mock(text=self.FILE)
        with mock.patch.object(rm.requests, "get", return_value=resp) as get:
            code = rm._fetch_text({"url": "https://github.com/a/b/blob/c/d e.yar#L99-L100"})
        self.assertEqual(code, "line 99\nline 100")
        self.assertEqual(get.call_args[0][0], "https://raw.githubusercontent.com/a/b/c/d e.yar")

    def test_overrun_ignores_the_truncation_mark(self):
        url = "https://github.com/a/b/blob/c/d.yar#L1-L2"
        self.assertFalse(rm._overrun({"url": url, "code": "a\nb" + rm._CUT_MARK}))
        self.assertTrue(rm._overrun({"url": url, "code": "a\nb\nc"}))
        self.assertFalse(rm._overrun({"url": url, "link_only": True}))


class RefreshKnownTests(unittest.TestCase):
    """이미 탐지 룰이 있던 CVE — 알림 없이 스냅샷만, 못 찾은 것으로 지우지 않는다"""

    def run_refresh(self, results, rows=None, **kw):
        db = FakeStore({})
        calls = []

        def search(cve_id):
            calls.append(cve_id)
            return results[cve_id]

        rows = rows or [row(c, True) for c in results]
        done = rr.refresh_known(db, search, rows, now=lambda: "NOW", soon=lambda: "SOON", **kw)
        return done, db.writes, calls

    def test_writes_new_snapshot_when_rules_found(self):
        snort = {"network": [{"engine": "snort3", "code": "alert http (...)"}], "nuclei": {"engine": "nuclei"}}
        done, writes, _ = self.run_refresh({"CVE-2026-0001": (snort, True)})
        self.assertEqual(done, 1)
        self.assertEqual(writes, [{"id": "CVE-2026-0001", "has_official_rules": True, "rules_snapshot": snort,
                                   "last_rule_check_at": "NOW", "updated_at": "NOW"}])

    def test_keeps_old_snapshot_when_nothing_found_or_incomplete(self):
        empty = {"sigma": None, "network": [], "yara": None, "nuclei": None, "splunk": None}
        done, writes, _ = self.run_refresh({"CVE-2026-0001": (empty, True), "CVE-2026-0002": (empty, False)})
        self.assertEqual(done, 0)
        self.assertEqual(writes, [{"id": "CVE-2026-0001", "last_rule_check_at": "NOW", "updated_at": "NOW"},
                                  {"id": "CVE-2026-0002", "last_rule_check_at": "SOON", "updated_at": "NOW"}],
                         "rules_snapshot · has_official_rules 는 건드리지 않는다")

    def test_stops_at_deadline(self):
        results = {"CVE-2026-0001": ({"nuclei": {"engine": "nuclei"}}, True),
                   "CVE-2026-0002": ({"nuclei": {"engine": "nuclei"}}, True)}
        ticks = iter([0, 100])
        done, writes, calls = self.run_refresh(results, deadline_ts=50, clock=lambda: next(ticks))
        self.assertEqual((done, calls), (1, ["CVE-2026-0001"]))


def et(variant, sid, rev, body='content:"/cgi-bin/ViewLog.asp"; depth:20;', created="2019_03_20", updated="2019_03_20"):
    return {"engine": {"Snort 2.9": "snort2", "Suricata 5": "suricata5", "Suricata 7": "suricata7"}[variant],
            "source": f"{variant} ET Open", "url": "", "license": "BSD-3-Clause",
            "code": f'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET EXPLOIT Netgear RCE (CVE-2017-6334)"; '
                    f'flow:established,to_server; {body} reference:cve,2017-6334; classtype:attempted-admin; '
                    f'sid:{sid}; rev:{rev}; metadata:created_at {created}, updated_at {updated};)'}


ALL_ET = ("Snort 2.9", "Suricata 5", "Suricata 7")
EMPTY = {"sigma": None, "network": [], "yara": None, "nuclei": None, "splunk": None}
BUILT_DEC = "2026-12-06T03:40:00+00:00"


def snap(*network, **single):
    out = dict(EMPTY, network=list(network))
    out.update(single)
    return out


def sigma(modified="2026-11-20", detection="selection:\n    cs-uri-query|contains: '/x'"):
    return {"engine": "sigma", "source": "SigmaHQ", "license": "DRL-1.1",
            "url": "https://github.com/SigmaHQ/sigma/blob/master/rules/web/web_cve_2017_6334.yml",
            "code": f"title: x\nid: 1\ndate: 2021-08-25\nmodified: {modified}\nlogsource:\n    category: webserver\n"
                    f"detection:\n    {detection}\n    condition: selection\nlevel: high\n"}


def splunk(version, search="| tstats count from datamodel=Web where Web.url=\"*ViewLog.asp*\""):
    return {"engine": "splunk", "source": "Splunk ESCU", "license": "Apache-2.0",
            "url": "https://github.com/splunk/security_content/blob/develop/detections/web/netgear_rce.yml",
            "code": f"name: Netgear RCE\nid: 7\nversion: {version}\ncreation_date: '2025-04-16'\n"
                    f"modification_date: '2026-11-25'\ndescription: d{version}\nsearch: '{search}'\nhow_to_implement: x\n"}


def yara(commit, body="$a = \"x\""):
    return {"engine": "yara", "source": "YARA Forge", "license": "BSD-2-Clause",
            "url": f"https://github.com/ditekshen/detection/blob/{commit}/yara/indicator_office.yar#L1-L9",
            "code": f'rule INDICATOR_RTF_EXPLOIT_CVE_2017_0199_1 {{\n meta:\n  author = "d"\n  date = "2021-01-01"\n'
                    f' strings:\n  {body}\n condition:\n  all of them\n}}'}


class ChangesTests(unittest.TestCase):
    """이미 탐지 룰이 있던 CVE 에서 알릴 것 — 같은 룰의 새 판(갱신)과 스냅샷에 없던 룰(새 룰)"""

    def test_et_rule_in_three_flavors_is_one_line(self):
        old = snap(*[et(v, 2027094, 3) for v in ALL_ET])
        new = snap(*[et(v, 2027094, 4, body='content:"viewlog.asp"; fast_pattern;') for v in ALL_ET])
        [c] = rr.changes(old, new, BUILT_DEC)
        self.assertEqual(c["kind"], "updated")
        self.assertEqual(c["text"], "ET Open SID 2027094 rev 3 → 4 (Snort 2.9 · Suricata 5 · Suricata 7) — 탐지 조건 바뀜")
        self.assertEqual(c["label"], "ET Open SID 2027094 rev 4")
        self.assertEqual(c["rule"]["source"], "Suricata 7 ET Open", "본문은 Suricata 7 판을 싣는다")

    def test_flavors_with_different_revisions(self):
        old = snap(et("Snort 2.9", 2024121, 4), et("Suricata 5", 2024121, 6), et("Suricata 7", 2024121, 6))
        new = snap(et("Snort 2.9", 2024121, 5, body="x;"), et("Suricata 5", 2024121, 7, body="x;"),
                   et("Suricata 7", 2024121, 7, body="x;"))
        [c] = rr.changes(old, new, BUILT_DEC)
        self.assertEqual(c["text"], "ET Open SID 2024121 (Snort 2.9 rev 4 → 5 / Suricata 5 · Suricata 7 rev 6 → 7) — 탐지 조건 바뀜",
                         "운영 CVE-2016-10174 와 같은 꼴 — 판이 다른 묶음은 / 로 가른다")

    def test_metadata_only_change_is_marked(self):
        old = snap(et("Suricata 7", 2027094, 3))
        new = snap(et("Suricata 7", 2027094, 4, updated="2026_11_30"))
        [c] = rr.changes(old, new, BUILT_DEC)
        self.assertEqual(c["text"], "ET Open SID 2027094 rev 3 → 4 (Suricata 7) — 메타데이터만 바뀜")
        mixed_old = snap(et("Snort 2.9", 2027094, 3), et("Suricata 7", 2027094, 3))
        mixed_new = snap(et("Snort 2.9", 2027094, 4, updated="2026_11_30"), et("Suricata 7", 2027094, 4, body="y;"))
        [c] = rr.changes(mixed_old, mixed_new, BUILT_DEC)
        self.assertTrue(c["text"].endswith("— 탐지 조건 바뀜"), "한 판이라도 탐지 조건이 바뀌면")
        [c] = rr.changes(snap(splunk=splunk(6)), snap(splunk=splunk(7)), BUILT_DEC)
        self.assertEqual(c["text"], "Splunk ESCU netgear_rce version 6 → 7 — 메타데이터만 바뀜", "search 가 같다")
        [c] = rr.changes(snap(sigma=sigma("2025-01-02")), snap(sigma=sigma("2026-11-30", "selection:\n    cs-uri-query|contains: '/y'")),
                         BUILT_DEC)
        self.assertEqual(c["text"], "Sigma web_cve_2017_6334 modified 2025-01-02 → 2026-11-30 — 탐지 조건 바뀜")

    def test_new_rule_on_a_cve_that_already_had_rules(self):
        old = snap(*[et(v, 2027094, 3) for v in ALL_ET])
        new = snap(*[et(v, 2027094, 3) for v in ALL_ET], *[et(v, 2099999, 1, created="2026_12_01", updated="2026_12_01")
                                                          for v in ALL_ET])
        [c] = rr.changes(old, new, BUILT_DEC)
        self.assertEqual((c["kind"], c["text"]), ("added", "ET Open SID 2099999 rev 1 (Snort 2.9 · Suricata 5 · Suricata 7)"))

    def test_old_rule_that_only_came_into_view_is_not_new(self):
        # 색인은 엔진마다 3건까지 — 파일 순서가 바뀌어 예전부터 있던 룰이 화면에 들어오면 새 룰이라고 부르지 않는다
        old = snap(et("Suricata 7", 2027094, 3))
        new = snap(et("Suricata 7", 2027094, 3), et("Suricata 7", 2011111, 2, created="2015_01_01", updated="2019_05_05"))
        self.assertEqual(rr.changes(old, new, BUILT_DEC), [])
        recent = et("Suricata 7", 2011111, 3, created="2015_01_01", updated="2026_11_28")
        [c] = rr.changes(old, snap(et("Suricata 7", 2027094, 3), recent), BUILT_DEC)
        self.assertEqual(c["kind"], "added", "예전 룰이라도 최근에 고쳐 이 CVE 를 달았으면 새 룰이다")

    def test_yara_link_moves_with_the_upstream_commit_but_only_the_body_counts(self):
        self.assertEqual(rr.changes(snap(yara=yara("e76c93d")), snap(yara=yara("fffcaa4")), BUILT_DEC), [],
                         "YARA Forge 는 원 저장소에 새 커밋이 생기면 내용이 같아도 링크를 옮긴다")
        [c] = rr.changes(snap(yara=yara("e76c93d")), snap(yara=yara("fffcaa4", body='$a = "y"')), BUILT_DEC)
        self.assertEqual(c["text"], "YARA INDICATOR_RTF_EXPLOIT_CVE_2017_0199_1 — 탐지 조건 바뀜")

    def test_what_is_not_announced(self):
        link_only = {"engine": "yara", "source": "YARA Forge", "link_only": True, "url": "https://github.com/a/b/blob/1/c.yar"}
        moved = dict(link_only, url="https://github.com/a/b/blob/2/c.yar")
        self.assertEqual(rr.changes(snap(yara=link_only), snap(yara=moved), BUILT_DEC), [], "본문이 없으면 견줄 수 없다")
        nuclei_old = snap(et("Suricata 7", 1, 1), nuclei={"engine": "nuclei", "code": "id: a"})
        nuclei_new = snap(et("Suricata 7", 1, 1), nuclei={"engine": "nuclei", "code": "id: b"})
        self.assertEqual(rr.changes(nuclei_old, nuclei_new, BUILT_DEC), [], "nuclei 는 탐지 룰이 아니다")
        self.assertEqual(rr.changes(snap(et("Suricata 7", 1, 1), et("Suricata 7", 2, 1)), snap(et("Suricata 7", 1, 1)),
                                    BUILT_DEC), [], "사라진 룰은 알리지 않는다")
        self.assertEqual(rr.changes(snap(et("Suricata 7", 1, 1)), snap(et("Suricata 7", 1, 1)), BUILT_DEC), [])

    def test_updates_come_before_new_rules(self):
        old = snap(et("Suricata 7", 1, 1))
        new = snap(et("Suricata 7", 2, 1, created="2026_12_01"), et("Suricata 7", 1, 2, body="y;"))
        self.assertEqual([c["kind"] for c in rr.changes(old, new, BUILT_DEC)], ["updated", "added"])


class AfterTests(unittest.TestCase):
    def test_after(self):
        self.assertTrue(rr.after("2026-12-06T03:40:00+00:00", "2026-11-29T12:33:25+00:00"))
        self.assertFalse(rr.after("2026-11-29T12:33:25+00:00", "2026-11-29T12:33:25+00:00"), "기준 색인 그대로면 알리지 않는다")
        self.assertFalse(rr.after("", "2026-11-29T12:33:25+00:00"))
        self.assertFalse(rr.after("2026-12-06T03:40:00+00:00", "언젠가"))


class Announce:
    def __init__(self, ok=True):
        self.ok = ok
        self.one_calls, self.many_calls = [], []

    def one(self, cve_id, found):
        self.one_calls.append((cve_id, [c["text"] for c in found]))
        return self.ok

    def many(self, items):
        self.many_calls.append([cve_id for cve_id, _found in items])
        return self.ok


class RefreshAnnounceTests(unittest.TestCase):
    """룰이 바뀐 CVE 만 알리고, 알림이 나간 CVE 만 새 스냅샷을 저장한다 — 한 회차 10건을 넘으면 한 통"""

    OLD = snap(et("Suricata 7", 2027094, 3))
    NEW = snap(et("Suricata 7", 2027094, 4, body="y;"))

    def run_refresh(self, cves, announce, changed=True):
        db = FakeStore({})
        rows = [row(c, True, snapshot=self.OLD) for c in cves]
        done = rr.refresh_known(db, lambda c: (self.NEW if changed else self.OLD, True), rows, now=lambda: "NOW",
                                soon=lambda: "SOON", announce=announce, bundle_over=10, built_at=BUILT_DEC)
        return done, db.writes

    def test_one_alert_per_cve_and_snapshot_after_it(self):
        ann = Announce()
        done, writes = self.run_refresh(["CVE-2017-6334"], ann)
        self.assertEqual(ann.one_calls, [("CVE-2017-6334", ["ET Open SID 2027094 rev 3 → 4 (Suricata 7) — 탐지 조건 바뀜"])])
        self.assertEqual((done, writes[0]["rules_snapshot"], writes[0]["last_rule_check_at"]), (1, self.NEW, "NOW"))

    def test_failed_alert_keeps_the_old_snapshot_and_checks_again_soon(self):
        done, writes = self.run_refresh(["CVE-2017-6334"], Announce(ok=False))
        self.assertEqual((done, writes), (0, [{"id": "CVE-2017-6334", "last_rule_check_at": "SOON", "updated_at": "NOW"}]))

    def test_more_than_ten_is_one_digest(self):
        ann = Announce()
        cves = [f"CVE-2026-{1000 + i}" for i in range(11)]
        done, writes = self.run_refresh(cves, ann)
        self.assertEqual((ann.one_calls, ann.many_calls), ([], [cves]))
        self.assertEqual(done, 11)
        ann = Announce(ok=False)
        done, writes = self.run_refresh(cves, ann)
        self.assertEqual(done, 0)
        self.assertEqual({w["last_rule_check_at"] for w in writes}, {"SOON"}, "묶음이 실패하면 모두 다시 확인")

    def test_unchanged_rules_are_saved_without_an_alert(self):
        ann = Announce()
        done, writes = self.run_refresh(["CVE-2017-6334"], ann, changed=False)
        self.assertEqual((ann.one_calls, ann.many_calls, done), ([], [], 1))

    def test_without_announce_the_first_index_is_matched_silently(self):
        done, writes = self.run_refresh(["CVE-2017-6334"], None)
        self.assertEqual((done, writes[0]["rules_snapshot"]), (1, self.NEW))


class VersionOfTests(unittest.TestCase):
    """색인이 적는 판(ver) — 화면 스냅샷 본문에서 같은 함수로 읽은 값과 견준다"""

    def test_versions(self):
        import build_rule_index as bri
        self.assertEqual(bri.version_of("sigma", sigma("2026-11-20")["code"]), "2026-11-20")
        self.assertEqual(bri.version_of("sigma", "title: x\ndate: 2021/08/25\n"), "2021/08/25", "modified 가 없으면 date")
        self.assertEqual(bri.version_of("splunk", splunk(7)["code"]), "7")
        self.assertEqual(bri.version_of("yara", "rule x {}"), "")
        self.assertEqual(rm.version(et("Suricata 7", 1, 12)), "12")
        self.assertEqual(rm.version({"engine": "sigma", "ver": "2026-01-01"}), "2026-01-01", "본문이 없는 색인 항목")


class IndexMetaTests(unittest.TestCase):
    """색인을 만든 시각(generated_at)과 색인에 있는 CVE 는 재확인이 읽는다 — 옛 색인에는 만든 시각이 없다"""

    def setUp(self):
        self.saved = (rm._INDEX, rm._INDEX_OK, dict(rm._META))
        rm._INDEX, rm._INDEX_OK = None, False

    def tearDown(self):
        rm._INDEX, rm._INDEX_OK = self.saved[0], self.saved[1]
        rm._META.clear()
        rm._META.update(self.saved[2])

    def test_reads_build_time_and_indexed_ids(self):
        payload = {"generated_at": BUILT, "rules": {"CVE-2026-109618": [], "CVE-2026-0001": []}}
        with mock.patch.object(rm.pages, "fetch_published_json", return_value=payload):
            self.assertEqual((rm.built_at(), sorted(rm.indexed_ids())), (BUILT, ["CVE-2026-0001", "CVE-2026-109618"]))

    def test_old_index_has_no_build_time(self):
        with mock.patch.object(rm.pages, "fetch_published_json", return_value={"rules": {}}):
            self.assertEqual(rm.built_at(), "")


if __name__ == "__main__":
    unittest.main()
