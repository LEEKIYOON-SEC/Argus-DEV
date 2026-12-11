"""12차 — Sigma · Splunk · YARA · CrowdSec 도 엔진마다 하나가 아니라 색인에 있는 룰을 모두 싣는다.

스냅샷의 엔진 칸은 목록이고, 엔진마다 하나만 싣던 때의 dict 도 그대로 읽는다(DB 에 남은 옛 스냅샷 · export 행).
Splunk 가 ESCU 에서 뺀 탐지(removed/detections)는 지우지 않고 '제거한 룰'로 적는다(사용자 결정 2026-12-11).
"""
import io
import json
import os
import sys
import tarfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
for _k in ("SLACK_WEBHOOK_URL", "GEMINI_API_KEY", "TURSO_DATABASE_URL", "TURSO_AUTH_TOKEN"):
    os.environ.setdefault(_k, "test")  # config 가 import 때 확인한다. 테스트는 어디에도 접속하지 않는다

import build_rule_index as bri  # noqa: E402
import export_dashboard_data as ex  # noqa: E402
import notifier as nt  # noqa: E402
import report  # noqa: E402
import rule_license  # noqa: E402
import rule_manager as rm  # noqa: E402
import rule_refresh as rr  # noqa: E402

BUILT = "2026-12-11T03:40:00+00:00"
SIGMA = "https://github.com/SigmaHQ/sigma/blob/master/rules/windows/{}.yml"
SPLUNK = "https://github.com/splunk/security_content/blob/develop/{}.yml"


def sigma(name, modified="2025-01-01"):
    return {"engine": "sigma", "source": "SigmaHQ", "url": SIGMA.format(name), "ver": modified, "path": name}


def splunk(path, ver="3"):
    return {"engine": "splunk", "source": "Splunk ESCU", "url": SPLUNK.format(path), "ver": ver, "path": path}


def body(entry):
    if entry["engine"] == "sigma":
        return f"title: {entry['path']}\ndate: 2021-01-01\nmodified: {entry['ver']}\ndetection: x\n"
    if entry["engine"] == "splunk":
        status = "removed" if "/removed/" in entry["url"] else "production"
        return f"name: {entry['path'].rsplit('/', 1)[-1]}\nversion: {entry['ver']}\ndate: '2020-01-01'\nstatus: {status}\nsearch: x\n"
    return "rule x { condition: true }"


INDEX = {"CVE-2025-59287": [sigma("a"), splunk("removed/detections/endpoint/old"), sigma("b"),
                            splunk("detections/endpoint/one"), splunk("detections/endpoint/two"),
                            {"engine": "nuclei", "source": "nuclei-templates", "url": "https://github.com/pd/t/blob/main/x.yaml",
                             "path": "x.yaml"}]}


class Base(unittest.TestCase):
    def setUp(self):
        self.fetched = []

        def fetch(entry):
            self.fetched.append(entry["url"])
            return body(entry)

        for p in (mock.patch.object(rm, "_index", return_value=INDEX), mock.patch.object(rm, "_fetch_text", fetch)):
            p.start()
            self.addCleanup(p.stop)

    def made(self):
        rules, complete = rm.RuleManager().search_public_only("CVE-2025-59287")
        self.assertTrue(complete)
        return json.loads(json.dumps(rules))  # DB 를 거친 꼴


class SnapshotTests(Base):
    def test_every_rule_is_listed_and_nuclei_stays_one(self):
        rules = self.made()
        self.assertEqual([r["url"] for r in rules["sigma"]], [SIGMA.format("a"), SIGMA.format("b")])
        self.assertEqual([r["url"] for r in rules["splunk"]],
                         [SPLUNK.format("detections/endpoint/one"), SPLUNK.format("detections/endpoint/two"),
                          SPLUNK.format("removed/detections/endpoint/old")], "Splunk 가 뺀 룰은 지금 룰 뒤에")
        self.assertTrue(all(r["code"] for r in rules["sigma"] + rules["splunk"]), "목록의 룰마다 원문을 받는다")
        self.assertIsInstance(rules["nuclei"], dict, "nuclei 점검 템플릿은 지금도 하나")
        self.assertEqual(len(self.fetched), 5, "nuclei 는 받지 않는다")

    def test_one_failed_fetch_leaves_the_snapshot_incomplete(self):
        with mock.patch.object(rm, "_fetch_text", lambda e: None if e["path"] == "b" else body(e)):
            _rules, complete = rm.RuleManager().search_public_only("CVE-2025-59287")
        self.assertFalse(complete, "못 받은 룰이 있으면 '룰 없음'으로 기록하지 않는다")

    def test_old_single_rule_snapshot_is_seen_again_and_a_listed_one_is_not(self):
        rules = self.made()
        self.assertFalse(rm.missing("CVE-2025-59287", rules))
        old = dict(rules, sigma=rules["sigma"][0], splunk=rules["splunk"][0])   # 엔진마다 하나만 싣던 때의 스냅샷
        self.assertTrue(rm.missing("CVE-2025-59287", old), "나머지 룰이 빠져 다시 만든다")
        bumped = json.loads(json.dumps(rules))
        bumped["splunk"][1]["code"] = bumped["splunk"][1]["code"].replace("version: 3", "version: 2")
        self.assertTrue(rm.missing("CVE-2025-59287", bumped), "목록 안 룰의 판도 견준다")


class CompareTests(Base):
    def test_detection_rules_read_lists_and_old_dicts(self):
        rules = self.made()
        self.assertEqual(len(rr.detection_rules(rules)), 5)
        old = {"network": [], "sigma": {"source": "SigmaHQ", "url": SIGMA.format("a"), "code": "title: a"}}
        self.assertEqual([r["engine"] for r in rr.detection_rules(old)], ["sigma"], "옛 dict 의 engine 은 칸 이름으로 채운다")

    def test_second_rule_of_an_engine_is_announced_as_new(self):
        rules = self.made()
        old = dict(rules, sigma=rules["sigma"][0], splunk=rules["splunk"][:2])
        recent = json.loads(json.dumps(rules))
        recent["sigma"][1]["code"] = recent["sigma"][1]["code"].replace("modified: 2025-01-01", "modified: 2026-12-01")
        recent["splunk"][2]["code"] = recent["splunk"][2]["code"].replace("date: '2020-01-01'", "date: '2026-12-05'")
        found = rr.changes(old, recent, BUILT)
        self.assertEqual([(c["kind"], c["label"]) for c in found],
                         [("added", "Sigma b"), ("added", "Splunk ESCU old (Splunk 가 제거한 룰)")],
                         "엔진 칸의 두 번째 룰도 새 룰 — Splunk 가 뺀 룰은 그렇게 적는다")

    def test_old_dated_rules_are_not_new(self):
        rules = self.made()
        old = dict(rules, sigma=rules["sigma"][0], splunk=rules["splunk"][:2])
        found = rr.changes(old, rules, BUILT)
        self.assertEqual([c["label"] for c in found], [], "만든 날 · 고친 날이 30일보다 앞이면 알리지 않는다")

    def test_two_yara_rules_from_one_file_are_two_rules(self):
        url = "https://github.com/Neo23x0/signature-base/blob/{}/yara/expl_log4j.yar#L{}"
        a = {"engine": "yara", "source": "YARA Forge", "url": url.format("c1", "1-9"), "code": "rule EXPL_A { condition: true }"}
        b = {"engine": "yara", "source": "YARA Forge", "url": url.format("c1", "10-20"), "code": "rule EXPL_B { condition: false }"}
        moved = dict(b, url=url.format("c2", "12-22"))
        self.assertNotEqual(rr.ident(a), rr.ident(b), "같은 파일의 다른 룰")
        self.assertEqual(rr.ident(b), rr.ident(moved), "커밋 · 줄 범위가 옮겨도 같은 룰")
        self.assertEqual(rr.changes({"yara": [a, b]}, {"yara": [a, moved]}, BUILT), [], "옮겨 간 같은 룰은 바뀐 것이 없다")

    def test_link_only_rule_is_never_announced(self):
        link = {"engine": "yara", "source": "YARA Forge", "link_only": True, "url": "https://github.com/x/y/blob/1/z.yar"}
        a = {"engine": "yara", "source": "YARA Forge", "url": "https://github.com/a/b/blob/1/c.yar#L1-L3", "code": "rule A {}"}
        self.assertEqual(rr.changes({"yara": [a]}, {"yara": [a, link]}, BUILT), [], "본문이 없는 룰은 견줄 수 없다(INVARIANTS §6-2)")

    def test_without_and_labels_read_lists(self):
        vc = {"engine": "sigma", "source": "VulnCheck Community", "url": "https://x/vc.yml", "code": "title: v"}
        rules = {"network": [], "sigma": [vc, {"engine": "sigma", "source": "SigmaHQ", "url": SIGMA.format("a"), "code": "t"}]}
        kept = rr.without(rules, {"vulncheck"})
        self.assertEqual([r["source"] for r in kept["sigma"]], ["SigmaHQ"])
        self.assertIsNone(rr.without({"sigma": [vc]}, {"vulncheck"})["sigma"], "다 빠지면 빈 칸")
        self.assertEqual(rr.found_labels(rules), ["VulnCheck Sigma", "Sigma"])


class BriefTests(unittest.TestCase):
    def test_first_rule_of_each_engine_comes_before_network_and_the_rest(self):
        rules = {"sigma": [{"code": f"title: S{i}"} for i in range(5)],
                 "splunk": [{"engine": "splunk", "code": "name: gone", "url": SPLUNK.format("removed/detections/x/gone")}],
                 "network": [{"engine": "snort2", "source": "Snort 2.9 ET Open", "code": 'alert (msg:"ET X"; sid:1;)'}]}
        self.assertEqual(report.rules_brief(rules), ["Sigma: S0", "Splunk ESCU: gone (removed from Splunk ESCU)",
                                                     "Snort (ET Open) sid 1: ET X", "Sigma: S1", "Sigma: S2", "Sigma: S3"])

    def test_old_single_dict_still_reads(self):
        self.assertEqual(report.rules_brief({"yara": {"code": "rule Y {}"}}), ["YARA: Y"])


class SlackTests(unittest.TestCase):
    def send(self, rules):
        sent = []

        def post(url, json=None, timeout=None):
            sent.append(json)
            return mock.Mock(status_code=200, text="ok", raise_for_status=mock.Mock())

        with mock.patch.object(nt.requests, "post", post):
            self.assertTrue(nt.SlackNotifier().send_official_rule_update("CVE-2025-59287", "제목", rules))
        return sent[0]["blocks"]

    def test_found_message_stays_under_the_block_limit(self):
        net = [{"engine": "suricata7", "source": "Suricata 7 ET Open", "code": f"alert http any any -> any any (sid:{i};)"}
               for i in range(300)]
        rules = {"sigma": [{"source": "SigmaHQ", "code": f"title: s{i}"} for i in range(3)],
                 "splunk": [{"source": "Splunk ESCU", "code": "name: gone", "url": SPLUNK.format("removed/detections/x/gone")}],
                 "network": net}
        blocks = self.send(rules)
        self.assertLessEqual(len(blocks), 50, "Slack 메시지 칸 상한")
        texts = "\n".join(b["text"]["text"] for b in blocks if b.get("type") == "section")
        bodies = [b for b in blocks if b.get("type") == "section" and "🟢" in b["text"]["text"]]
        self.assertEqual(len(bodies), nt.SlackNotifier._FOUND_BODIES)
        self.assertIn("Splunk ESCU (Splunk 가 제거한 룰)", texts, "엔진마다 첫 룰이 먼저 — 제거한 룰은 그렇게 적는다")
        self.assertIn("*🟢 SURICATA7*", texts)
        self.assertIn(f"외 {304 - nt.SlackNotifier._FOUND_BODIES}개", texts)
        context = [e["text"] for b in blocks if b.get("type") == "context" for e in b["elements"]]
        self.assertIn("엔진 3개 · 공식 룰 304개 발견", context[0])


class ExportAndLicenseTests(unittest.TestCase):
    def test_old_dict_becomes_a_list_and_removed_is_kept(self):
        rows = [{"id": "CVE-2025-59287", "rules": {
            "splunk": {"engine": "splunk", "source": "Splunk ESCU", "code": "name: gone", "url": SPLUNK.format("removed/detections/x/gone")},
            "nuclei": {"engine": "nuclei", "source": "nuclei-templates", "url": "https://x"}}}]
        self.assertEqual(ex.normalize_rules(rows), 1)
        self.assertIsInstance(rows[0]["rules"]["splunk"], list)
        self.assertIsInstance(rows[0]["rules"]["nuclei"], dict, "nuclei 칸은 하나 그대로")
        self.assertTrue(rule_license.removed(rows[0]["rules"]["splunk"][0]))
        self.assertEqual(ex.normalize_rules(rows), 0, "두 번째 적용은 바꾸는 것이 없다")

    def test_helpers(self):
        self.assertEqual(rule_license.as_list(None), [])
        self.assertEqual(rule_license.as_list({"a": 1}), [{"a": 1}])
        self.assertEqual(rule_license.as_list([{"a": 1}, None, "x"]), [{"a": 1}])
        self.assertFalse(rule_license.removed({"engine": "splunk", "url": SPLUNK.format("detections/x/y")}))
        self.assertFalse(rule_license.removed({"engine": "sigma", "url": "https://x/removed/detections/y.yml"}))


def sigma_tarball(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, text in files.items():
            data = text.encode("utf-8")
            info = tarfile.TarInfo(f"SigmaHQ-sigma-97a340d/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class SigmaIndexTests(unittest.TestCase):
    """SigmaHQ 저장소는 룰마다 시험 정보(regression_data/rules-…/info.yml, 제목에 CVE)를 둔다 — 룰이 아니다.
    엔진마다 하나만 싣던 때 운영 CVE 3개(CVE-2024-49113 · CVE-2025-55182 · CVE-2026-33829)의 Sigma 칸이 이 파일이었다(2026-12-11)."""

    EXPLOIT = "rules-emerging-threats/2024/Exploits/CVE-2024-49113/win_application_error_exploit_cve_2024_49113_ldap_nightmare"

    def test_only_rules_folders_are_read(self):
        files = {
            f"{self.EXPLOIT}.yml": "title: CVE-2024-49113 Exploitation Attempt - LDAP Nightmare\ntags:\n  - cve.2024-49113\n"
                                   "date: 2025-01-02\nmodified: 2026-11-03\ndetection: x\n",
            f"regression_data/{self.EXPLOIT}/info.yml": "id: 1f957332\nrule_metadata:\n"
                                                        "    - title: CVE-2024-49113 Exploitation Attempt - LDAP Nightmare\n",
            "rules-placeholder/windows/cve_2021_1675.yml": "title: x\ntags:\n  - cve.2021-1675\ndetection: x\n",
            "deprecated/windows/posh_ps_invoke_nightmare.yml": "title: x\ntags:\n  - cve.2021-1675\ndetection: x\n",
            "unsupported/windows/x.yml": "title: CVE-2021-1675\ndetection: x\n",
        }
        index = {}
        with mock.patch.object(bri, "_github_tarball", return_value=sigma_tarball(files)):
            self.assertEqual(bri.collect_sigma(index), {"sigma"})
        self.assertEqual({cve: [e["path"] for e in es] for cve, es in index.items()},
                         {"CVE-2024-49113": [f"{self.EXPLOIT}.yml"],
                          "CVE-2021-1675": ["rules-placeholder/windows/cve_2021_1675.yml"]})
        self.assertEqual(index["CVE-2024-49113"][0]["ver"], "2026-11-03")


if __name__ == "__main__":
    unittest.main()
