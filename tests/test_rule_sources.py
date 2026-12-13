"""새 룰 출처 — VulnCheck Initial Access Community · CrowdSec Hub(2026-12 11차) · SIEM 분석 룰(14차: Microsoft Sentinel ·
Google SecOps · Elastic).

견본은 2026-12-10 에 받은 실제 파일과 같은 꼴로 만들었다(본문은 줄였다): VulnCheck 네트워크 룰은 줄 끝 '\\' 로 이어 쓰고
파일 하나에 시도 · 성공 룰이 함께 있으며 마지막 줄 뒤에 줄바꿈이 없기도 하다. CrowdSec 허브 색인은 항목마다 본문을 base64 로 싣는다.
"""
import base64
import collections
import copy
import io
import os
import sys
import tarfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

import build_rule_index as bri  # noqa: E402
import report  # noqa: E402
import rule_license as rl  # noqa: E402
import rule_manager as rm  # noqa: E402
import rule_refresh as rr  # noqa: E402

VC_SNORT = (
    'alert tcp any any -> any any ( \\\n'
    'msg:"VULNCHECK CVE-2026-0769 Langflow Eval Injection - Attempt"; \\\n'
    'flow:to_server,established; \\\n'
    'content:"/api/v1/custom_component"; nocase; http_uri; \\\n'
    'flowbits:set,vc-cve-2026-0769; \\\n'
    'reference:cve,CVE-2026-0769; \\\n'
    'reference:url,github.com/someone/php-cve-2026-10961x-lab-poc; \\\n'
    'classtype:web-application-attack; \\\n'
    'sid:12900067; rev:1; \\\n'
    'metadata: deployment Datacenter;)\n'
    '\n'
    'alert tcp any any -> any any ( \\\n'
    'msg:"VULNCHECK CVE-2026-0769 Langflow Eval Injection - Success"; \\\n'
    'flow:to_client,established; \\\n'
    'flowbits:isset,vc-cve-2026-0769; \\\n'
    'reference:cve,CVE-2026-0769; \\\n'
    'sid:12900068; rev:2; \\\n'
    'metadata: deployment Datacenter, impact successful-exploitation;)'
)
VC_SURICATA = VC_SNORT.replace("alert tcp", "alert http")
VC_CHAIN = (
    'alert http any any -> any any ( \\\n'
    '    msg:"VULNCHECK n8n CVE-2025-68613 & CVE-2026-1470 Expression Injection RCE"; \\\n'
    '    reference:cve,CVE-2025-68613; \\\n'
    '    reference:cve,CVE-2026-1470; \\\n'
    '    sid:12900001; rev:1;)\n'
)
VC_YARA = (
    'rule CVE_2021_21315_systeminformation_Command_Injection\n{\n  meta:\n'
    '    description = "CVE-2021-21315 systeminformation Command Injection"\n'
    '    cve = "CVE-2021-21315"\n    author = "VulnCheck"\n\n'
    '  strings:\n    $a = "/api/getServices?" nocase\n\n  condition:\n    any of them\n}\n'
)
VC_SIGMA = (
    "title: Nginx Process Spawning a Reverse Shell\nid: f4c5afe8-0000-0000-0000-000000000000\nstatus: experimental\n"
    "description: |\n  The same on-host effect as the CVE-2021-44228 chains.\n"
    "author: VulnCheck\ndate: 2026-05-26\ntags:\n  - attack.execution\nlogsource:\n  category: process_creation\n"
    "  product: linux\ndetection:\n  sel:\n    ParentImage|endswith: '/nginx'\n  condition: sel\nlevel: high\n"
)


def tarball(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, text in files.items():
            data = text.encode("utf-8")
            info = tarfile.TarInfo(f"vulncheck-oss-initial-access-community-1a2b3c/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


VC_FILES = {
    "README.md": "# Initial Access Community\n",
    "feed/flatten-snort-rules.sh": "set -e\n",
    "feed/cve-2026-0769/README.md": "---\ncve: CVE-2026-0769\n---\n",
    "feed/cve-2026-0769/cve-2026-0769.snort.rule": VC_SNORT,
    "feed/cve-2026-0769/cve-2026-0769.suricata.rule": VC_SURICATA,
    "feed/cve-2025-68613/cve-2025-68613.suricata.rule": VC_CHAIN,
    "feed/cve-2021-21315/cve-2021-21315.yara": VC_YARA,
    "feed/cve-2026-33032/cve-2026-33032.sigma": VC_SIGMA,
    # 폴더 안의 시험용 로그 설정 · 대상 환경 — 룰이 아니다
    "feed/cve-2026-63077/logs/logs.yml": "logsource:\n  x: 1\ndetection:\n  y: 2\n",
    "feed/cve-2026-63077/target-cve-2026-63077/docker-compose.yml": "services: {}\n",
    "feed/cve-2026-1470/cve-2026-1470.go": "package main\n",
}


def collect_vulncheck(files=None):
    index = {}
    with mock.patch.object(bri, "_github_tarball", return_value=tarball(files or VC_FILES)):
        done = bri.collect_vulncheck(index)
    return done, index


def hub_item(name, body, kind="appsec-rules", cves=(), version="0.2", deprecated=False, author=None):
    path = f"{kind}/{name}.yaml"
    return {"author": author or name.split("/")[0], "path": path, "version": version,
            "content": base64.b64encode(body.encode("utf-8")).decode("ascii"),
            "labels": {"classification": [f"cve.{c}" for c in cves] + ["attack.T1190"]},
            "versions": {version: {"deprecated": deprecated, "digest": "0" * 64}}}


APPSEC_BODY = ('name: crowdsecurity/vpatch-CVE-2023-35078\n'
               'description: "MobileIron Core Remote Unauthenticated API Access (CVE-2023-35078)"\n'
               'rules:\n  - zones:\n      - URI\n    match:\n      type: contains\n      value: /mifs/aad/api/v2/\n'
               'labels:\n  references:\n    - https://www.rapid7.com/blog/post/cve-2023-35082-mobileiron/\n'
               '  classification:\n    - cve.CVE-2023-35078\n')
SCENARIO_BODY = ("type: trigger\nname: crowdsecurity/CVE-2023-4911\n"
                 "description: \"exploitation of CVE-2023-4911\"\n"
                 "filter: \"evt.Meta.log_type == 'kernel' && evt.Meta.sub_log_type == 'segfault'\"\n"
                 "labels:\n  label: \"CVE-2023-4911\"\n")
HUB = {
    "appsec-rules": {
        "crowdsecurity/vpatch-CVE-2023-35078": hub_item("crowdsecurity/vpatch-CVE-2023-35078", APPSEC_BODY,
                                                         cves=("CVE-2023-35078",)),
        "crowdsecurity/vpatch-CVE-2020-0001": hub_item("crowdsecurity/vpatch-CVE-2020-0001", "name: x\n",
                                                        cves=("CVE-2020-0001",), deprecated=True),
        "crowdsecurity/base-config": hub_item("crowdsecurity/base-config", "name: base\n"),
    },
    "scenarios": {
        # 라벨에 cve. 가 없고 이름이 CVE 인 시나리오(운영 허브에 실제로 있다)
        "crowdsecurity/CVE-2023-4911": hub_item("crowdsecurity/CVE-2023-4911", SCENARIO_BODY, kind="scenarios",
                                                version="0.3"),
        "someone/CVE-2024-1111": hub_item("someone/CVE-2024-1111", "type: leaky\n", kind="scenarios",
                                          cves=("CVE-2024-1111",)),
    },
}


class FakeResp:
    def __init__(self, payload, status=200):
        self.payload, self.status_code = payload, status

    def raise_for_status(self):
        if self.status_code != 200:
            raise bri.requests.exceptions.HTTPError(str(self.status_code))

    def json(self):
        return self.payload


def collect_crowdsec(hub=None):
    index = {}
    with mock.patch.object(bri.requests, "get", return_value=FakeResp(HUB if hub is None else hub)):
        done = bri.collect_crowdsec(index)
    return done, index


class LicenseTests(unittest.TestCase):
    """라이선스 — VulnCheck 는 Apache-2.0(이름에 community 가 있어도 Snort Community 가 아니다), CrowdSec 은 MIT"""

    def test_vulncheck_is_not_snort_community(self):
        for engine in ("snort2", "suricata7", "yara", "sigma"):
            rule = {"engine": engine, "source": "VulnCheck Community"}
            self.assertEqual(rl.source_of(rule), "vulncheck-community", engine)
            t = rl.terms(rule)
            self.assertEqual((t["license"], t["link_only"]), ("Apache-2.0", False), engine)
            self.assertEqual(t["license_url"], "https://github.com/vulncheck-oss/initial-access-community/blob/main/LICENSE")
        self.assertEqual(rl.source_of({"engine": "snort2", "source": "Snort 2.9 Community"}), "snort-community")

    def test_vulncheck_yara_is_not_judged_by_its_repository(self):
        # YARA Forge 룰처럼 license_url 로 원 저장소를 찾지 않는다 — 없으면 link_only 가 되던 자리.
        out = rl.apply({"engine": "yara", "source": "VulnCheck Community", "code": "rule x {}", "license_url": "N/A"})
        self.assertEqual((out["license"], out["code"]), ("Apache-2.0", "rule x {}"))
        self.assertNotIn("license_url", out, "출처가 정해진 룰의 라이선스 링크는 화면이 안다")
        self.assertNotIn("link_only", out)
        self.assertEqual(rl.apply(out), out, "여러 번 적용해도 같다")

    def test_crowdsec(self):
        for engine in rl.CROWDSEC_ENGINES:
            t = rl.terms({"engine": engine, "source": "CrowdSec"})
            self.assertEqual((t["license"], t["link_only"]), ("MIT", False))
            self.assertEqual(t["license_url"], "https://github.com/crowdsecurity/hub/blob/master/LICENSE")

    def test_units(self):
        self.assertEqual(rl.unit_of({"engine": "snort2", "source": "VulnCheck Community"}), "vulncheck")
        self.assertEqual(rl.unit_of({"engine": "snort2", "source": "Snort 2.9 ET Open"}), "snort2")
        self.assertEqual(rl.unit_of({"engine": "crowdsec_appsec", "source": "CrowdSec"}), "crowdsec_appsec")
        self.assertEqual(bri.ALL_UNITS, bri.ALL_ENGINES | {"vulncheck"})


class NetworkRuleTests(unittest.TestCase):
    """이어 쓴 룰(줄 끝 '\\')은 한 룰 — 본문은 받은 모양 그대로, CVE · SID 는 한 줄로 펴서 찾는다"""

    def test_continued_rules_are_split_per_rule(self):
        found = bri.network_rules(VC_SNORT)
        self.assertEqual([(a, b) for a, b, _ in found], [(1, 10), (12, 18)], "마지막 줄 뒤에 줄바꿈이 없어도 읽는다")
        self.assertTrue(found[0][2].startswith("alert tcp any any -> any any ( \\\nmsg:"))
        self.assertIn("sid:12900067;", bri.flat(found[0][2]))
        self.assertNotIn("\\", bri.flat(found[1][2]))

    def test_single_line_rules_and_comments(self):
        body = '# alert tcp any any -> any any (msg:"off"; sid:1;)\n\nalert tcp any any -> any any (msg:"on"; sid:2;)\n'
        self.assertEqual([(a, b) for a, b, _ in bri.network_rules(body)], [(3, 3)])

    def test_cves_come_from_the_folder_and_the_rule_fields(self):
        code = bri.network_rules(VC_SNORT)[0][2]
        self.assertEqual(bri.vulncheck_cves("snort2", code, "cve-2026-0769"), {"CVE-2026-0769"},
                         "참고 링크의 저장소 이름(php-cve-2026-10961x-lab-poc)은 CVE 가 아니다")
        self.assertEqual(bri.vulncheck_cves("suricata7", VC_CHAIN, "cve-2025-68613"), {"CVE-2025-68613", "CVE-2026-1470"})
        self.assertEqual(bri.vulncheck_cves("yara", VC_YARA, "cve-2021-21315"), {"CVE-2021-21315"})
        self.assertEqual(bri.vulncheck_cves("sigma", VC_SIGMA, "cve-2026-33032"), {"CVE-2026-33032"},
                         "Sigma 설명에 다른 CVE 가 적혀도 폴더 CVE 와 cve. 태그만")


class VulnCheckCollectTests(unittest.TestCase):
    def test_collects_each_engine_from_cve_folders_only(self):
        done, index = collect_vulncheck()
        self.assertEqual(done, {"vulncheck"})
        self.assertEqual(sorted(index), ["CVE-2021-21315", "CVE-2025-68613", "CVE-2026-0769", "CVE-2026-1470",
                                         "CVE-2026-33032"], "logs/ · target-…/ 의 yml 은 룰이 아니다")
        engines = sorted((e["engine"], rm.rule_key(e)[1]) for e in index["CVE-2026-0769"])
        self.assertEqual(engines, [("snort2", "VulnCheck Community:sid12900067"), ("snort2", "VulnCheck Community:sid12900068"),
                                   ("suricata7", "VulnCheck Community:sid12900067"),
                                   ("suricata7", "VulnCheck Community:sid12900068")])
        first = next(e for e in index["CVE-2026-0769"] if e["engine"] == "snort2")
        self.assertEqual(first["url"], "https://github.com/vulncheck-oss/initial-access-community/blob/main/"
                                       "feed/cve-2026-0769/cve-2026-0769.snort.rule#L1-L10")
        self.assertEqual((first["license"], first["source"]), ("Apache-2.0", "VulnCheck Community"))
        self.assertIn("\\\n", first["code"], "본문은 받은 모양 그대로")
        yara = index["CVE-2021-21315"][0]
        self.assertEqual((yara["engine"], yara["author"], yara["code"]), ("yara", "VulnCheck", VC_YARA.strip("\n")))
        sigma = index["CVE-2026-33032"][0]
        self.assertEqual((sigma["engine"], sigma["ver"], sigma["author"]), ("sigma", "2026-05-26", "VulnCheck"))
        self.assertEqual(rm.version(next(e for e in index["CVE-2026-0769"] if "12900068" in e["path"])), "2")

    def test_a_cve_keeps_the_whole_set_and_is_not_crowded_out_by_et_open(self):
        rules = "\n".join(f'alert tcp any any -> any any ( \\\nmsg:"VULNCHECK CVE-2026-109618 v{i}"; \\\n'
                          f'reference:cve,CVE-2026-109618; sid:{12900200 + i}; rev:1;)' for i in range(13))
        index = {"CVE-2026-109618": [{"engine": "snort2", "source": "Snort 2.9 ET Open", "path": f"Snort 2.9 ET Open:sid{s}",
                                      "code": f"alert x (sid:{s};)"} for s in (2072931, 2072932, 2072933)]}
        with mock.patch.object(bri, "_github_tarball",
                               return_value=tarball({"feed/cve-2026-109618/cve-2026-109618.snort.rule": rules})):
            bri.collect_vulncheck(index)
        by_source = {}
        for e in index["CVE-2026-109618"]:
            by_source[e["source"]] = by_source.get(e["source"], 0) + 1
        self.assertEqual(by_source, {"Snort 2.9 ET Open": 3, "VulnCheck Community": 13},
                         "VulnCheck 묶음(시도 · 성공)은 다 싣고, ET Open 이 채운 세 자리와 따로 센다")

    def test_download_failure_or_empty_layout_is_carried(self):
        with mock.patch.object(bri, "_github_tarball", return_value=None):
            self.assertEqual(bri.collect_vulncheck({}), set())
        done, index = collect_vulncheck({"feed/README.md": "moved\n"})
        self.assertEqual((done, index), (set(), {}), "하나도 못 읽으면 '룰 없음'으로 만들지 않고 이월한다")


class CrowdSecCollectTests(unittest.TestCase):
    def test_appsec_rules_and_scenarios(self):
        done, index = collect_crowdsec()
        self.assertEqual(done, {"crowdsec_appsec", "crowdsec_scenario"})
        self.assertEqual(sorted(index), ["CVE-2023-35078", "CVE-2023-4911"],
                         "폐기된 판 · CVE 없는 항목 · crowdsecurity 가 아닌 작성자는 싣지 않는다 · 본문의 참고 링크 CVE 는 아니다")
        appsec = index["CVE-2023-35078"][0]
        self.assertEqual({k: appsec[k] for k in ("engine", "source", "ver", "license", "author")},
                         {"engine": "crowdsec_appsec", "source": "CrowdSec", "ver": "0.2", "license": "MIT",
                          "author": "crowdsecurity"})
        self.assertEqual(appsec["url"], "https://github.com/crowdsecurity/hub/blob/master/"
                                        "appsec-rules/crowdsecurity/vpatch-CVE-2023-35078.yaml")
        self.assertEqual(appsec["code"], APPSEC_BODY.rstrip())
        self.assertEqual(index["CVE-2023-4911"][0]["engine"], "crowdsec_scenario")

    def test_failures(self):
        with mock.patch.object(bri.requests, "get", side_effect=bri.requests.exceptions.ConnectionError("x")):
            self.assertEqual(bri.collect_crowdsec({}), set())
        done, index = collect_crowdsec({"appsec-rules": HUB["appsec-rules"]})
        self.assertEqual(done, {"crowdsec_appsec"}, "시나리오가 색인에 없으면 그 엔진만 이월")
        bad = copy.deepcopy(HUB)
        bad["appsec-rules"]["crowdsecurity/vpatch-CVE-2023-35078"]["content"] = "!!!"
        _, index = collect_crowdsec(bad)
        self.assertNotIn("code", index["CVE-2023-35078"][0], "본문을 못 읽으면 링크만 — 스냅샷 때 원문을 받는다")

    def test_long_body_is_clipped_like_fetched_rules(self):
        hub = {"appsec-rules": {"crowdsecurity/vpatch-CVE-2026-1": hub_item(
            "crowdsecurity/vpatch-CVE-2026-1", "x" * 7000, cves=("CVE-2026-0001",))}}
        _, index = collect_crowdsec(hub)
        code = index["CVE-2026-0001"][0]["code"]
        self.assertTrue(code.endswith(rm._CUT_MARK) and len(code) == rm._MAX_RULE_CHARS + len(rm._CUT_MARK))


class BuildTests(unittest.TestCase):
    """이월은 묶음(엔진 · VulnCheck 출처)마다 — 새 출처가 처음 실패해도 색인을 만든다"""

    def run_main(self, collectors, prev):
        out = {}

        def dump(payload, f, **kw):
            out["payload"] = payload
            f.write("{}")

        with mock.patch.object(bri, "COLLECTORS", collectors), mock.patch.object(bri, "load_previous", return_value=prev), \
                mock.patch.object(bri, "_OUT", os.devnull + ".argus-test"), mock.patch.object(bri.json, "dump", dump), \
                mock.patch.object(bri.os, "replace"), mock.patch.object(bri.os, "makedirs"), \
                mock.patch.object(bri.os.path, "getsize", return_value=0), \
                mock.patch("builtins.open", mock.mock_open()):
            rc = bri.main()
        return rc, out.get("payload")

    PREV = {"CVE-2026-0769": [
        {"engine": "snort2", "source": "VulnCheck Community", "path": "VulnCheck Community:sid12900067", "code": "alert a"},
        {"engine": "snort2", "source": "Snort 2.9 ET Open", "path": "Snort 2.9 ET Open:sid2072931", "code": "alert old"}]}

    def test_vulncheck_failure_carries_its_rules_even_when_et_open_is_fresh(self):
        def et(index):
            bri._add(index, "CVE-2026-0769", {"engine": "snort2", "source": "Snort 2.9 ET Open",
                                              "path": "Snort 2.9 ET Open:sid2072999", "code": "alert new"})
            return set(bri.ALL_ENGINES)

        rc, payload = self.run_main((et, lambda index: set()), self.PREV)
        self.assertEqual(rc, 0)
        self.assertEqual(payload["carried"], ["vulncheck"])
        self.assertEqual(sorted(e["path"] for e in payload["rules"]["CVE-2026-0769"]),
                         ["Snort 2.9 ET Open:sid2072999", "VulnCheck Community:sid12900067"],
                         "ET Open 은 새로 받은 것만, VulnCheck 는 직전 색인에서")
        self.assertEqual(payload["licenses"]["vulncheck-community"]["license"], "Apache-2.0")

    def test_new_source_failing_the_first_time_does_not_block_the_index(self):
        rc, payload = self.run_main((lambda index: (bri._add(index, "CVE-2026-0001", {"engine": "sigma", "path": "a"})
                                                    or set(bri.ALL_ENGINES)),), {"CVE-2020-0001": [{"engine": "sigma"}]})
        self.assertEqual((rc, payload["carried"]), (0, ["vulncheck"]))

    def test_without_any_previous_index_a_partial_build_is_not_written(self):
        rc, payload = self.run_main((lambda index: {"sigma"},), {})
        self.assertEqual((rc, payload), (1, None))


class _NetResp:
    def __init__(self, status, data=b""):
        self.status_code, self.content = status, data
        self.text = data.decode("utf-8", errors="ignore")


def fake_net(urls):
    """collect_network 이 받는 주소 — 주소 끝이 맞는 것만 200, 나머지는 404."""
    def get(url, **kw):
        for tail, data in urls.items():
            if url.endswith(tail):
                return _NetResp(200, data)
        return _NetResp(404)
    return get


def gz_member(member, text):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = text.encode("utf-8")
        info = tarfile.TarInfo(member)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


# 2026-12-11 실제 원본과 같은 꼴(본문은 줄임) — ET Open 8개(EXPLOIT M1~M4 · HUNTING 4개, HUNTING 은 msg 에 CVE 가 없고
# reference 로만 적는다)와 Snort Community(Talos) 3개가 같은 CVE 를 적는다.
NEMESIIS_ET = "\n".join(
    [f'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET EXPLOIT Microsoft IIS ASP.NET NemesIIS (CVE-2026-142748) M{i}"; '
     f'reference:cve,2026-142748; sid:{2072930 + i}; rev:1; metadata:created_at 2026_12_09, updated_at 2026_12_09;)'
     for i in range(1, 5)]
    + [f'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET HUNTING Microsoft IIS ASP.NET Cookieless Token {i}"; '
       f'reference:cve,2026-142748; sid:{2072934 + i}; rev:1; metadata:created_at 2026_12_09, updated_at 2026_12_09;)'
       for i in range(1, 5)])
NEMESIIS_TALOS = "\n".join(
    f'alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"SERVER-IIS Microsoft ASP.NET NemesIIS attempt {i}"; '
    f'reference:cve,2026-142748; sid:{67592 + i}; rev:1;)' for i in range(1, 4))


class SourceCapTests(unittest.TestCase):
    """색인 상한 — 네트워크 룰(Snort · Suricata)은 출처와 상관없이 다 싣는다(11차 보완 2, 2026-12-11). 그 전에는 엔진 · 출처마다
    3개라 CVE-2026-142748 의 ET Open 룰 8개 중 3개만 실렸다. 다른 엔진은 엔진 · 출처마다 3개(VulnCheck 20개) 그대로."""

    def collect(self):
        get = fake_net({"/community-rules.tar.gz": gz_member("community-rules/community.rules", NEMESIIS_TALOS),
                        "snort-2.9.0/emerging-all.rules": NEMESIIS_ET.encode(),
                        "suricata-7.0/emerging-all.rules": NEMESIIS_ET.encode()})
        index = {}
        with mock.patch.object(bri.requests, "get", get):
            done = bri.collect_network(index)
        return done, index

    def test_network_rules_are_all_kept_per_source(self):
        done, index = self.collect()
        self.assertEqual(done, {"snort2", "suricata7"}, "받지 못한 Snort 3 · Suricata 5 는 이월 대상")
        by = collections.Counter((e["engine"], e["source"]) for e in index["CVE-2026-142748"])
        self.assertEqual(by, {("snort2", "Snort 2.9 Community"): 3, ("snort2", "Snort 2.9 ET Open"): 8,
                              ("suricata7", "Suricata 7 ET Open"): 8})

    def test_file_order_is_kept(self):
        _done, index = self.collect()
        et = [e["path"] for e in index["CVE-2026-142748"] if e["source"] == "Snort 2.9 ET Open"]
        self.assertEqual(et, [f"Snort 2.9 ET Open:sid{s}" for s in range(2072931, 2072939)])

    def test_detection_rules_are_not_capped_but_check_templates_are(self):
        index = {}
        for i in range(15):
            for engine, source in (("sigma", "SigmaHQ"), ("splunk", "Splunk ESCU"), ("yara", "YARA Forge"),
                                   ("crowdsec_appsec", "CrowdSec"), ("sigma", "VulnCheck Community")):
                bri._add(index, "CVE-2026-1", {"engine": engine, "source": source, "path": f"{engine}-{source}-{i}"})
            bri._add(index, "CVE-2026-1", {"engine": "nuclei", "source": "nuclei-templates", "path": f"n{i}"})
        for i in range(30):
            bri._add(index, "CVE-2026-1", {"engine": "snort2", "source": "VulnCheck Community", "path": f"v{i}"})
        by = collections.Counter((e["engine"], e["source"]) for e in index["CVE-2026-1"])
        self.assertEqual(by, {("sigma", "SigmaHQ"): 15, ("splunk", "Splunk ESCU"): 15, ("yara", "YARA Forge"): 15,
                              ("crowdsec_appsec", "CrowdSec"): 15, ("sigma", "VulnCheck Community"): 15,
                              ("nuclei", "nuclei-templates"): bri.MAX_PER_ENGINE, ("snort2", "VulnCheck Community"): 30})

    def test_groups(self):
        talos = {"engine": "snort2", "source": "Snort 2.9 Community"}
        et = {"engine": "snort2", "source": "Snort 2.9 ET Open"}
        vc = {"engine": "snort2", "source": "VulnCheck Community"}
        self.assertEqual(len({bri._cap_group(e) for e in (talos, et, vc)}), 3)
        self.assertEqual({bri._limit(bri._cap_group(e)) for e in (talos, et, vc)}, {None}, "네트워크 룰은 상한이 없다")
        self.assertEqual({bri._limit((engine, "x")) for engine in ("sigma", "splunk", "yara", "crowdsec_appsec", "crowdsec_scenario")},
                         {None}, "Sigma · Splunk · YARA · CrowdSec 도 상한이 없다(12차)")
        self.assertEqual(bri._limit(("nuclei", "nuclei")), bri.MAX_PER_ENGINE)
        self.assertEqual(bri._cap_group({"engine": "sigma", "path": "x"}), ("sigma", "sigma"))


VC_NET = {"engine": "snort2", "source": "VulnCheck Community", "path": "VulnCheck Community:sid12900067",
          "url": "https://github.com/vulncheck-oss/initial-access-community/blob/main/feed/cve-2026-0769/x.snort.rule#L1-L10",
          "code": bri.network_rules(VC_SNORT)[0][2]}
VC_NET7 = dict(VC_NET, engine="suricata7", code=VC_NET["code"].replace("alert tcp", "alert http"))
CS_APPSEC = {"engine": "crowdsec_appsec", "source": "CrowdSec", "ver": "0.2", "author": "crowdsecurity",
             "path": "appsec-rules/crowdsecurity/vpatch-CVE-2023-35078.yaml",
             "url": "https://github.com/crowdsecurity/hub/blob/master/appsec-rules/crowdsecurity/vpatch-CVE-2023-35078.yaml",
             "code": APPSEC_BODY.rstrip()}


class SnapshotTests(unittest.TestCase):
    """스냅샷 — CrowdSec 은 엔진마다 하나씩, 판은 색인의 ver 로 견준다"""

    def search(self, entries):
        with mock.patch.object(rm, "_index", return_value={"CVE-2023-35078": entries}), \
                mock.patch.object(rm.requests, "get", side_effect=AssertionError("본문은 색인에 있다")):
            return rm.RuleManager().search_public_only("CVE-2023-35078")

    def test_crowdsec_rules_are_listed_with_their_version(self):
        scenario = dict(CS_APPSEC, engine="crowdsec_scenario", ver="0.3", url="https://github.com/crowdsecurity/hub/blob/master/s.yaml",
                        path="scenarios/crowdsecurity/s.yaml", code="type: trigger\nfilter: x\n")
        rules, complete = self.search([CS_APPSEC, scenario, dict(CS_APPSEC, path="other", url="https://x/other.yaml")])
        self.assertTrue(complete)
        self.assertEqual(set(rules), set(rr.RULE_KEYS))
        self.assertEqual([(r["ver"], r["license"]) for r in rules["crowdsec_appsec"]], [("0.2", "MIT"), ("0.2", "MIT")])
        self.assertEqual([r["url"] for r in rules["crowdsec_appsec"]], [CS_APPSEC["url"], "https://x/other.yaml"],
                         "엔진 칸은 목록(12차) — 색인 순서대로 다")
        self.assertEqual([r["ver"] for r in rules["crowdsec_scenario"]], ["0.3"])
        self.assertEqual(rr.found_kind(rules), "detection", "CrowdSec 가상 패치 · 시나리오는 탐지 룰이다")

    def test_new_crowdsec_version_is_seen_again(self):
        rules, _ = self.search([CS_APPSEC])
        with mock.patch.object(rm, "_index", return_value={"CVE-2023-35078": [dict(CS_APPSEC, ver="0.3")]}):
            self.assertTrue(rm.missing("CVE-2023-35078", rules))
        with mock.patch.object(rm, "_index", return_value={"CVE-2023-35078": [CS_APPSEC]}):
            self.assertFalse(rm.missing("CVE-2023-35078", rules))

    def test_vulncheck_network_rules_sit_beside_et_open(self):
        et = {"engine": "snort2", "source": "Snort 2.9 ET Open", "url": "", "path": "Snort 2.9 ET Open:sid2072931",
              "code": "alert tcp any any -> any any (msg:\"ET x\"; sid:2072931; rev:1;)"}
        rules, _ = self.search([et, VC_NET])
        self.assertEqual([(r["source"], r["license"]) for r in rules["network"]],
                         [("Snort 2.9 ET Open", "BSD"), ("VulnCheck Community", "Apache-2.0")])


class ChangeTests(unittest.TestCase):
    """룰 갱신 알림 줄 — VulnCheck 는 Snort · Suricata 판이 한 줄, CrowdSec 은 판(version)을 적는다"""

    BUILT = "2026-12-11T03:40:00+00:00"

    def test_vulncheck_rule_in_two_flavors_is_one_line(self):
        found = rr.changes({"network": [], "sigma": {"engine": "sigma", "url": "https://x/s.yml", "code": "title: a"}},
                           {"network": [VC_NET, VC_NET7]}, self.BUILT)
        self.assertEqual([c["text"] for c in found], ["VulnCheck SID 12900067 rev 1 (Snort 2.9 · Suricata 7)"])

    def test_crowdsec_version_update(self):
        old = {"crowdsec_appsec": dict(CS_APPSEC)}
        new = {"crowdsec_appsec": dict(CS_APPSEC, ver="0.3", code=CS_APPSEC["code"].replace("/mifs/aad/api/v2/", "/mifs/aad/api/"))}
        found = rr.changes(old, new, self.BUILT)
        self.assertEqual([c["text"] for c in found],
                         ["CrowdSec AppSec vpatch-CVE-2023-35078 version 0.2 → 0.3 — 탐지 조건 바뀜"])
        meta = {"crowdsec_appsec": dict(CS_APPSEC, ver="0.3", code=CS_APPSEC["code"].replace("rapid7.com", "example.com"))}
        self.assertTrue(rr.changes(old, meta, self.BUILT)[0]["text"].endswith("메타데이터만 바뀜"),
                        "라벨의 참고 링크만 바뀌었다")

    def test_detection_keys_cover_crowdsec(self):
        self.assertTrue(rr.has_detection({"crowdsec_scenario": {"engine": "crowdsec_scenario"}}))
        self.assertEqual(len(rr.detection_rules({"crowdsec_appsec": CS_APPSEC, "nuclei": {"engine": "nuclei"}})), 1)


class BriefTests(unittest.TestCase):
    """분석 지시문의 룰 요약 — VulnCheck 를 Snort Community 로 적지 않고, 엔진마다 하나씩 싣는 룰이 네트워크 룰에 밀리지 않는다"""

    def test_sources_and_order(self):
        many = [dict(VC_NET, code=VC_NET["code"].replace("12900067", str(12900100 + i))) for i in range(8)]
        lines = report.rules_brief({"network": many, "crowdsec_appsec": CS_APPSEC,
                                    "yara": {"engine": "yara", "code": VC_YARA}})
        self.assertEqual(lines[:2], ["YARA: CVE_2021_21315_systeminformation_Command_Injection",
                                     "CrowdSec AppSec (WAF virtual patch): "
                                     "MobileIron Core Remote Unauthenticated API Access (CVE-2023-35078)"])
        self.assertTrue(lines[2].startswith("Snort (VulnCheck) sid 12900100: VULNCHECK CVE-2026-0769"), lines[2])
        self.assertEqual(len(lines), report._MAX_RULE_LINES)


# ── SIEM 분석 룰(14차) — 2026-12-13 에 받은 실제 파일과 같은 꼴(본문은 줄였다) ─────────────────────────────────────
SENTINEL_RULE = (
    "id: 2de8abd6-a613-450e-95ed-08e503369fb3\n"
    "name: Azure WAF matching for Log4j vuln(CVE-2021-44228)\n"
    "description: |\n"
    "  'This query will alert on a positive pattern match by Azure WAF for CVE-2021-44228 log4j vulnerability\n"
    "   exploitation attempt. Related: CVE-2021-45046'\n"
    "severity: High\n"
    "tags:\n"
    "  - CVE-2021-44228\n"
    "query: |\n"
    "  AzureDiagnostics\n"
    "  | where Category == \"ApplicationGatewayFirewallLog\"\n"
    "version: 1.0.2\n"
    "kind: Scheduled\n"
)
# 옛 폴더에 남은 '옮겨 감' 안내 — 쿼리가 없다(2026-12-13 YAML 5,838개 중 522개).
SENTINEL_STUB = (
    "id: 4f971586-9624-429b-80c4-3c0c940c1962\n"
    "name: Azure WAF matching for Log4j vuln(CVE-2021-44228)\n"
    "description: |\n"
    "  'As part of content migration, this file is moved to a new location.'\n"
    "version: 1.0.2"
)
# 설명에 같은 저자의 다른 0-day 들을 나열한다 — 이름의 CVE 만 이 룰의 것이다.
SENTINEL_POLARBEAR = (
    "id: 5ce2e9a4-0000-0000-0000-000000000000\n"
    "name: detect-cve-2019-1069-bearlpe-exploit\n"
    "description: |\n"
    "  This query was originally published in the threat analytics report, May 2019 0-day disclosures.\n"
    "  CVE-2019-0863, CVE-2019-0973, CVE-2019-1053, CVE-2019-1069, CVE-2019-1129\n"
    "query: |\n"
    "  DeviceFileEvents | where FileName =~ 'bearlpe.exe'\n"
)
SENTINEL_FLASH = (
    "id: 6f1a7a6c-0000-0000-0000-000000000000\n"
    "name: Flash-CVE-2018-4848\n"
    "description: |\n"
    "  This query was originally published in the threat analytics report, Flash zero-day vulnerability CVE-2018-4878.\n"
    "query: |\n"
    "  DeviceProcessEvents | where InitiatingProcessFileName =~ 'excel.exe'\n"
)
ELASTIC_RULE = (
    '[metadata]\ncreation_date = "2025/11/12"\nintegration = ["endpoint"]\nmaturity = "production"\nupdated_date = "2026/09/18"\n\n'
    '[rule]\nauthor = ["Elastic"]\n'
    'description = """\nThis rule detects Git CVE-2025-48384 exploitation. See also CVE-2025-48385.\n"""\n'
    'name = "Potential Git CVE-2025-48384 Exploitation"\n'
    'references = ["https://nvd.nist.gov/vuln/detail/CVE-2025-48386"]\n'
    'tags = ["Domain: Endpoint", "Use Case: Vulnerability", "Vuln: CVE-2025-48384"]\n'
    'query = """\nprocess where event.type == "start"\n"""\n'
)
# 일반 룰이 참고 글의 CVE 를 적는다 — 이름 · 태그에 없으면 이 룰의 CVE 가 아니다.
ELASTIC_GENERIC = (
    '[metadata]\ncreation_date = "2024/05/01"\nmaturity = "production"\nupdated_date = "2026/09/18"\n\n'
    '[rule]\nname = "Multiple DHCP Servers Responding to the Same Transaction"\n'
    'references = ["https://nvd.nist.gov/vuln/detail/CVE-2024-3661"]\ntags = ["Domain: Network"]\n'
)
ELASTIC_DEPRECATED = ELASTIC_RULE.replace('maturity = "production"', 'maturity = "deprecated"')
ELASTIC_HUNT = '[hunt]\nname = "Hunting CVE-2026-20316 on Cisco FMC"\ndescription = "x CVE-2026-1"\nquery = ["from logs"]\n'
SECOPS_RULE = (
    "/*\n * Copyright 2025 Google LLC\n *\n * Licensed under the Apache License, Version 2.0 (the \"License\");\n */\n\n"
    "rule ttp_sharepoint_cve_2025_49706_exploitation {\n\n  meta:\n"
    "    author = \"Google Cloud Security\"\n"
    "    rule_name = \"SharePoint CVE-2025-49706 Exploitation\"\n"
    "    description = \"Detects attempts to exploit CVE-2025-49706. Chained with CVE-2025-49704.\"\n"
    "    reference = \"https://nvd.nist.gov/vuln/detail/CVE-2025-49706, https://example.com/CVE-2025-53770\"\n"
    "    version = \"0.01\"\n"
    "    created = \"2025-07-21\"\n\n"
    " events:\n    $e.network.http.method = \"POST\"\n\n  condition:\n    $e\n}\n"
)


def siem_fetch(files, fail=()):
    """collect_siem 이 부르는 받기 — 저장소마다 (경로, 본문) 목록. fail 에 든 저장소는 git 실패."""
    import subprocess

    def fetch(url, patterns, dest):
        repo = url.split("github.com/", 1)[1][:-len(".git")]
        if repo in fail:
            raise subprocess.CalledProcessError(128, ["git", "clone"], stderr=b"fatal: unable to access")
        yield from files.get(repo, [])
    return fetch


class SiemParseTests(unittest.TestCase):
    """CVE 는 룰의 이름 · 태그에서만 — 설명 · 참고 링크 · 쿼리 본문의 CVE 는 그 룰의 것이 아닐 때가 많다(2026-12-13 검토)"""

    def test_sentinel_name_and_tags_only(self):
        name, cves = bri.sentinel_rule(SENTINEL_RULE)
        self.assertEqual((name, cves), ("Azure WAF matching for Log4j vuln(CVE-2021-44228)", {"CVE-2021-44228"}),
                         "설명의 CVE-2021-45046 은 아니다")
        self.assertIsNone(bri.sentinel_rule(SENTINEL_STUB), "쿼리 없는 '옮겨 감' 안내 파일은 룰이 아니다")
        self.assertEqual(bri.sentinel_rule(SENTINEL_POLARBEAR)[1], {"CVE-2019-1069"}, "설명에 나열된 다른 0-day 는 아니다")
        self.assertEqual(bri.sentinel_rule("name: x\ntags:\n  - Schema: ASimDns\nquery: |\n  x\n")[1], set())

    def test_sentinel_name_typo_points_at_the_flash_cve(self):
        # 2026-12-13 CVE 레코드 확인 — CVE-2018-4848 은 Siemens SCALANCE 스위치, 룰 설명의 Flash 취약점은 CVE-2018-4878.
        self.assertEqual(bri.sentinel_rule(SENTINEL_FLASH), ("Flash-CVE-2018-4848", {"CVE-2018-4878"}))
        self.assertEqual(bri._fixed("elastic", "Flash-CVE-2018-4848", {"CVE-2018-4848"}), {"CVE-2018-4848"}, "출처 · 룰 이름이 같을 때만")

    def test_elastic(self):
        self.assertEqual(bri.elastic_rule(ELASTIC_RULE),
                         ("Potential Git CVE-2025-48384 Exploitation", {"CVE-2025-48384"}, "2026-09-18"),
                         "설명 · 참고 링크의 CVE 는 아니다, 날짜는 만든 날 · 고친 날 중 늦은 날")
        self.assertEqual(bri.elastic_rule(ELASTIC_GENERIC)[1], set(), "참고 링크에만 CVE 가 있는 일반 룰")
        self.assertIsNone(bri.elastic_rule(ELASTIC_DEPRECATED), "폐기(maturity deprecated)")
        self.assertIsNone(bri.elastic_rule("[rule\nname = "), "읽히지 않는 파일")
        self.assertEqual(bri.elastic_rule(ELASTIC_HUNT), ("Hunting CVE-2026-20316 on Cisco FMC", {"CVE-2026-20316"}, ""),
                         "헌팅 쿼리([hunt])도 이름에서")

    def test_secops(self):
        self.assertEqual(bri.secops_rule(SECOPS_RULE), ("SharePoint CVE-2025-49706 Exploitation", {"CVE-2025-49706"}),
                         "룰 이름(cve_2025_49706) · rule_name 만 — 설명 · 참고의 CVE-2025-49704 · 53770 은 아니다")
        # rule_name 칸이 없는 룰(2026-12-13 _deprecated 포함 948개 중 602개)은 룰 이름이 유일한 이름이다 — 밑줄 꼴(cve_2024_1234)도 읽는다.
        bare = ('rule ttp_example_cve_2024_1234_exploit {\n  meta:\n    author = "x"\n'
                '    description = "Exploitation of CVE-2024-1234, like CVE-2024-9999"\n events:\n    $e.x = 1\n}\n')
        self.assertEqual(bri.secops_rule(bare), ("ttp_example_cve_2024_1234_exploit", {"CVE-2024-1234"}))
        self.assertIsNone(bri.secops_rule("/* no rule here */"))


class SiemCollectTests(unittest.TestCase):
    FILES = {
        "Azure/Azure-Sentinel": [("Detections/AzureDiagnostics/AzureWAFmatching_log4j_vuln.yaml", SENTINEL_STUB),
                                 ("Solutions/Apache Log4j Vulnerability Detection/Analytic Rules/AzureWAFmatching_log4j_vuln.yaml",
                                  SENTINEL_RULE),
                                 ("Hunting Queries/Microsoft 365 Defender/Exploits/Flash-CVE-2018-4848.yaml", SENTINEL_FLASH)],
        "chronicle/detection-rules": [("rules/community/microsoft/sharepoint/ttp_sharepoint_cve_2025_49706_exploitation.yaral",
                                       SECOPS_RULE)],
        "elastic/detection-rules": [("rules/cross-platform/execution_git_exploit_cve_2025_48384.toml", ELASTIC_RULE),
                                    ("rules/network/credential_access_dhcp_multiple_servers_same_transaction.toml", ELASTIC_GENERIC)],
    }

    def test_entries(self):
        index = {}
        done = bri.collect_siem(index, fetch=siem_fetch(self.FILES))
        self.assertEqual(done, {"sentinel", "secops", "elastic"})
        self.assertEqual(sorted(index), ["CVE-2018-4878", "CVE-2021-44228", "CVE-2025-48384", "CVE-2025-49706"])
        [s] = index["CVE-2021-44228"]
        self.assertEqual((s["engine"], s["source"], s["license"], s["ver"]), ("sentinel", "Microsoft Sentinel", "MIT", "1.0.2"))
        self.assertEqual(s["url"], "https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/"
                                   "Apache Log4j Vulnerability Detection/Analytic Rules/AzureWAFmatching_log4j_vuln.yaml",
                         "쿼리 없는 옛 폴더 사본이 아니라 Solutions 의 룰")
        self.assertTrue(s["code"].startswith("id: 2de8abd6"), "본문을 색인에 싣는다(MIT)")
        [g] = index["CVE-2025-49706"]
        self.assertEqual((g["engine"], g["license"], g["ver"]), ("secops", "Apache-2.0", "0.01"))
        self.assertIn("Copyright 2025 Google LLC", g["code"], "파일 머리의 저작권 고지가 본문에 함께 실린다")
        [e] = index["CVE-2025-48384"]
        self.assertEqual({k: e.get(k) for k in ("engine", "license", "link_only", "date", "title", "code", "ver")},
                         {"engine": "elastic", "license": "Elastic License 2.0", "link_only": True, "date": "2026-09-18",
                          "title": "Potential Git CVE-2025-48384 Exploitation", "code": None, "ver": None},
                         "Elastic 은 본문 · 판 없이 링크와 날짜 · 이름만")
        self.assertEqual(e["url"], "https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/"
                                   "execution_git_exploit_cve_2025_48384.toml")

    def test_one_failure_or_empty_layout_is_carried(self):
        index = {}
        done = bri.collect_siem(index, fetch=siem_fetch(dict(self.FILES, **{"elastic/detection-rules": []}),
                                                        fail=("chronicle/detection-rules",)))
        self.assertEqual(done, {"sentinel"}, "받지 못한 SecOps · 룰 파일이 하나도 없는 Elastic 은 직전 색인에서 이월")
        self.assertIn("CVE-2021-44228", index)

    def test_units_and_caps(self):
        self.assertTrue({"sentinel", "secops", "elastic"} <= bri.ALL_UNITS)
        self.assertEqual({bri._limit((e, e)) for e in ("sentinel", "secops", "elastic")}, {None}, "탐지 룰이라 상한이 없다")
        self.assertFalse({"sentinel", "secops", "elastic"} & rr.LEGACY_UNITS, "처음 들어온 색인부터 36시간은 알리지 않는다")

    def test_sparse_files_takes_only_rule_files(self):
        import shutil
        import subprocess
        import tempfile
        if not shutil.which("git"):
            self.skipTest("git 없음")
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "src")
            for rel, text in (("Detections/SecurityEvent/a.yaml", "name: CVE-2021-44228"),
                              ("Solutions/Foo Bar/Analytic Rules/b.yaml", "tags: [CVE-2023-1111]"),
                              ("Solutions/Foo Bar/Data/c.yaml", "sample: CVE-2020-0001"),
                              ("rules/_deprecated/d.yaml", "old"), ("README.md", "x")):
                os.makedirs(os.path.dirname(os.path.join(src, rel)), exist_ok=True)
                with open(os.path.join(src, rel), "w", encoding="utf-8") as f:
                    f.write(text)
            git = ["git", "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "init.defaultBranch=master"]
            subprocess.run(git + ["init", "-q", src], check=True)
            subprocess.run(git + ["-C", src, "add", "-A"], check=True)
            subprocess.run(git + ["-C", src, "commit", "-qm", "x"], check=True)
            subprocess.run(["git", "-C", src, "config", "uploadpack.allowFilter", "true"], check=True)
            got = dict(bri.sparse_files(f"file://{src}", bri._SIEM[0]["patterns"], os.path.join(tmp, "dst")))
        self.assertEqual(sorted(got), ["Detections/SecurityEvent/a.yaml", "Solutions/Foo Bar/Analytic Rules/b.yaml"])


class SiemSnapshotTests(unittest.TestCase):
    """스냅샷 — Sentinel · SecOps 는 색인의 본문을 싣고(원문을 다시 받지 않는다), Elastic 은 링크와 날짜만"""

    def entries(self):
        index = {}
        bri.collect_siem(index, fetch=siem_fetch(SiemCollectTests.FILES))
        return index

    def search(self, index, cve):
        with mock.patch.object(rm, "_index", return_value=index), \
                mock.patch.object(rm.requests, "get", side_effect=AssertionError("본문은 색인에 있다")):
            return rm.RuleManager().search_public_only(cve)

    def test_snapshot(self):
        index = self.entries()
        rules, complete = self.search(index, "CVE-2021-44228")
        self.assertTrue(complete)
        self.assertEqual(set(rules), set(rr.RULE_KEYS))
        self.assertEqual([(r["license"], rm.version(r)) for r in rules["sentinel"]], [("MIT", "1.0.2")])
        self.assertEqual(rr.found_kind(rules), "detection", "SIEM 분석 룰은 탐지 룰이다")
        rules, _ = self.search(index, "CVE-2025-48384")
        [e] = rules["elastic"]
        self.assertEqual((e.get("link_only"), e.get("date"), e.get("title"), "code" in e),
                         (True, "2026-09-18", "Potential Git CVE-2025-48384 Exploitation", False))
        self.assertEqual(rr.found_kind(rules), "detection", "링크만 둬도 탐지 룰이다(T2 detection_rule · 공식 룰 발견)")
        with mock.patch.object(rm, "_index", return_value=index):
            self.assertIn("CVE-2025-48384", rm.detection_ids())

    def test_new_sentinel_version_is_seen_again_but_elastic_dates_are_not(self):
        index = self.entries()
        rules, _ = self.search(index, "CVE-2021-44228")
        bumped = {"CVE-2021-44228": [dict(index["CVE-2021-44228"][0],
                                          code=index["CVE-2021-44228"][0]["code"].replace("version: 1.0.2", "version: 1.0.3"))]}
        with mock.patch.object(rm, "_index", return_value=bumped):
            self.assertTrue(rm.missing("CVE-2021-44228", rules))
        rules, _ = self.search(index, "CVE-2025-48384")
        moved = {"CVE-2025-48384": [dict(index["CVE-2025-48384"][0], date="2026-12-01")]}
        with mock.patch.object(rm, "_index", return_value=moved):
            self.assertFalse(rm.missing("CVE-2025-48384", rules), "Elastic 은 판을 견주지 않는다 — 고친 날을 한꺼번에 바꾼다")
        renamed = {"CVE-2025-48384": [dict(index["CVE-2025-48384"][0], title="Git CVE-2025-48384 Exploitation")]}
        with mock.patch.object(rm, "_index", return_value=renamed):
            self.assertTrue(rm.missing("CVE-2025-48384", rules), "이름이 바뀌면 화면의 이름을 맞추러 다시 만든다")


class SiemChangeTests(unittest.TestCase):
    """'탐지 룰 갱신' — Elastic 은 새 룰만(날짜로 오래된 룰을 거른다), Sentinel · SecOps 는 판 · 탐지 조건을 적는다"""

    BUILT = "2026-12-13T03:40:00+00:00"
    SIGMA = {"engine": "sigma", "url": "https://x/s.yml", "code": "title: a"}
    ELASTIC = {"engine": "elastic", "source": "Elastic", "license": "Elastic License 2.0", "link_only": True,
               "url": "https://github.com/elastic/detection-rules/blob/main/rules/linux/x_cve_2026_3888.toml"}

    def test_new_elastic_rule_is_announced_with_its_link(self):
        found = rr.changes({"sigma": [self.SIGMA]}, {"sigma": [self.SIGMA], "elastic": [dict(self.ELASTIC, date="2026-12-01")]},
                           self.BUILT)
        self.assertEqual([(c["kind"], c["text"]) for c in found], [("added", "Elastic x_cve_2026_3888")])
        named = rr.changes({"sigma": [self.SIGMA]},
                           {"sigma": [self.SIGMA], "elastic": [dict(self.ELASTIC, date="2026-12-01",
                                                                    title="Potential snap-confine Privilege Escalation via CVE-2026-3888")]},
                           self.BUILT)
        self.assertEqual([c["text"] for c in named], ["Elastic Potential snap-confine Privilege Escalation via CVE-2026-3888"],
                         "이름이 있으면 파일 이름 대신 이름")
        old = rr.changes({"sigma": [self.SIGMA]}, {"sigma": [self.SIGMA], "elastic": [dict(self.ELASTIC, date="2026-09-18")]},
                         self.BUILT)
        self.assertEqual(old, [], "만든 날 · 고친 날이 30일보다 앞이면 새 룰로 알리지 않는다")
        yara = {"engine": "yara", "url": "https://x/r.yar", "link_only": True}
        self.assertEqual(rr.changes({"sigma": [self.SIGMA]}, {"sigma": [self.SIGMA], "yara": [yara]}, self.BUILT), [],
                         "본문도 날짜도 없는 링크만 YARA 는 그대로 알리지 않는다")
        quiet = rr.changes({"sigma": [self.SIGMA]}, {"sigma": [self.SIGMA], "elastic": [dict(self.ELASTIC, date="2026-12-01")]},
                           self.BUILT, quiet=frozenset({"elastic"}))
        self.assertEqual(quiet, [], "새로 넣은 출처의 36시간 동안은 알리지 않는다")

    def test_elastic_date_change_is_not_an_update(self):
        old = {"elastic": [dict(self.ELASTIC, date="2026-09-18")]}
        self.assertEqual(rr.changes(old, {"elastic": [dict(self.ELASTIC, date="2026-12-10")]}, self.BUILT), [])

    def test_sentinel_and_secops_updates(self):
        base = {"engine": "sentinel", "source": "Microsoft Sentinel", "url": "https://x/AzureWAFmatching_log4j_vuln.yaml",
                "code": SENTINEL_RULE}
        query = dict(base, code=SENTINEL_RULE.replace("version: 1.0.2", "version: 1.0.3")
                     .replace("ApplicationGatewayFirewallLog", "FrontdoorWebApplicationFirewallLog"))
        meta = dict(base, code=SENTINEL_RULE.replace("version: 1.0.2", "version: 1.0.3").replace("severity: High", "severity: Medium"))
        self.assertEqual([c["text"] for c in rr.changes({"sentinel": [base]}, {"sentinel": [query]}, self.BUILT)],
                         ["Microsoft Sentinel AzureWAFmatching_log4j_vuln version 1.0.2 → 1.0.3 — 탐지 조건 바뀜"])
        self.assertTrue(rr.changes({"sentinel": [base]}, {"sentinel": [meta]}, self.BUILT)[0]["text"].endswith("메타데이터만 바뀜"))
        g = {"engine": "secops", "source": "Google SecOps", "url": "https://x/ttp_sharepoint_cve_2025_49706_exploitation.yaral",
             "code": SECOPS_RULE}
        g_meta = dict(g, code=SECOPS_RULE.replace("Google Cloud Security", "Google SecOps")
                      .replace("Chained with CVE-2025-49704.", "Chained with CVE-2025-49704. events: POST"))
        self.assertTrue(rr.changes({"secops": [g]}, {"secops": [g_meta]}, self.BUILT)[0]["text"].endswith("메타데이터만 바뀜"),
                        "머리 고지 · meta 만 바뀌면 탐지 조건은 그대로 — 설명 글 안의 'events:' 는 탐지 조건의 시작이 아니다")
        g_cond = dict(g, code=SECOPS_RULE.replace('$e.network.http.method = "POST"', '$e.network.http.method = "PUT"'))
        self.assertTrue(rr.changes({"secops": [g]}, {"secops": [g_cond]}, self.BUILT)[0]["text"].endswith("탐지 조건 바뀜"))
        added = rr.changes({"sigma": [self.SIGMA]}, {"sigma": [self.SIGMA], "secops": [g]}, self.BUILT)
        self.assertEqual(added, [], "SecOps meta 의 created 날짜(2025-07-21)가 30일보다 앞이라 새 룰로 알리지 않는다")


class SiemBriefTests(unittest.TestCase):
    """분석 지시문의 룰 요약 — SIEM 분석 룰도 엔진 칸마다 첫 룰이 네트워크 룰보다 먼저"""

    def test_lines(self):
        lines = report.rules_brief({
            "sentinel": [{"engine": "sentinel", "code": SENTINEL_RULE}],
            "secops": [{"engine": "secops", "code": SECOPS_RULE}],
            "elastic": [{"engine": "elastic", "link_only": True, "title": "Potential Git CVE-2025-48384 Exploitation",
                         "url": "https://github.com/elastic/detection-rules/blob/main/rules/x/execution_git_exploit_cve_2025_48384.toml"},
                        {"engine": "elastic", "link_only": True,
                         "url": "https://github.com/elastic/detection-rules/blob/main/rules/x/execution_old.toml"}]})
        self.assertEqual(lines, ["Microsoft Sentinel (KQL): Azure WAF matching for Log4j vuln(CVE-2021-44228)",
                                 "Google SecOps (YARA-L): SharePoint CVE-2025-49706 Exploitation",
                                 "Elastic (link only): Potential Git CVE-2025-48384 Exploitation",
                                 "Elastic (link only): execution_old.toml"], "이름이 없는 옛 스냅샷은 파일 이름")


if __name__ == "__main__":
    unittest.main()
