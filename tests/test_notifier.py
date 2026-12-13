"""Slack 알림 — 길이 한도 · 바깥 글 이스케이프 · 링크 검증 · 거부된 메시지는 다시 보내지 않는다"""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
for _k in ("GH_TOKEN", "SLACK_WEBHOOK_URL", "GEMINI_API_KEY", "TURSO_DATABASE_URL", "TURSO_AUTH_TOKEN"):
    os.environ.setdefault(_k, "test")  # 테스트는 어디에도 접속하지 않는다

import notifier as nt  # noqa: E402
import risk  # noqa: E402


def cve(**over):
    base = {"id": "CVE-2026-0001", "title": "Acme <b>Widget</b> & co RCE", "cvss": 9.8, "is_kev": True,
            "affected": [{"vendor": "Acme", "product": "Widget", "versions": "1.0 이전"}],
            "references": ["not a url", "ftp://x.example/a", "https://acme.example/advisory"]}
    base.update(over)
    return base


class Sent:
    def __init__(self, status=200):
        self.payloads = []
        self.status = status

    def __call__(self, url, json=None, timeout=None):
        self.payloads.append(json)
        resp = mock.Mock(status_code=self.status, text="invalid_blocks")
        resp.raise_for_status = mock.Mock()
        return resp


class ImmediateAlertTests(unittest.TestCase):
    def send(self, data, status=200, tier=risk.T0):
        sent = Sent(status)
        with mock.patch.object(nt.requests, "post", sent), \
                mock.patch.object(nt.package_index, "fixes_for", return_value={}), \
                mock.patch.object(nt.time, "sleep"):
            ok = nt.SlackNotifier()._send_immediate(data, "KEV 등재", tier)
        return ok, sent.payloads

    def test_header_names_the_tier(self):
        _, (t0,) = self.send(cve())
        _, (t1,) = self.send(cve(is_kev=False, has_metasploit_module=True), tier=risk.T1)
        self.assertEqual(t0["blocks"][0]["text"]["text"], "🚨 즉시 대응: CVE-2026-0001")
        self.assertEqual(t1["blocks"][0]["text"]["text"], "⚠️ 악용 임박: CVE-2026-0001", "T1 은 등급 이름으로")

    def test_outside_text_is_escaped(self):
        ok, (payload,) = self.send(cve())
        text = payload["blocks"][1]["text"]["text"]
        self.assertTrue(ok)
        self.assertIn("Acme &lt;b&gt;Widget&lt;/b&gt; &amp; co RCE", text)
        self.assertNotIn("<b>", text)

    def test_section_stays_under_the_slack_limit(self):
        long = cve(affected=[{"vendor": "Acme", "product": "Widget", "versions": "1.0, " * 2000}] * 2,
                   title="T" * 5000)
        _, (payload,) = self.send(long)
        self.assertLessEqual(len(payload["blocks"][1]["text"]["text"]), 3000)
        self.assertLessEqual(len(payload["blocks"][0]["text"]["text"]), 150)

    def test_reference_button_takes_the_first_usable_link(self):
        _, (payload,) = self.send(cve())
        buttons = payload["blocks"][2]["elements"]
        self.assertEqual(buttons[-1]["url"], "https://acme.example/advisory")
        _, (payload,) = self.send(cve(references=["javascript:alert(1)", "https://a.example/x y"]))
        self.assertEqual([b["text"]["text"] for b in payload["blocks"][2]["elements"]], ["CVE 원문"], "쓸 수 있는 주소가 없으면 버튼을 넣지 않는다 (테스트 환경에는 대시보드 주소가 없다)")

    def test_rejected_message_is_not_retried(self):
        ok, payloads = self.send(cve(), status=400)
        self.assertFalse(ok)
        self.assertEqual(len(payloads), 1, "내용이 잘못된 메시지는 다시 보내도 같다")

    def test_rate_limit_is_retried(self):
        calls = []

        def post(url, json=None, timeout=None):
            calls.append(json)
            resp = mock.Mock(status_code=429 if len(calls) == 1 else 200, text="")
            resp.raise_for_status = mock.Mock(
                side_effect=nt.requests.exceptions.HTTPError("429") if len(calls) == 1 else None)
            return resp

        with mock.patch.object(nt.requests, "post", post), mock.patch.object(nt.time, "sleep"):
            self.assertTrue(nt.SlackNotifier()._send_slack_with_retry({"blocks": []}))
        self.assertEqual(len(calls), 2)


class HelperTests(unittest.TestCase):
    def test_http_url(self):
        self.assertEqual(nt.http_url(" https://a.example/x?y=1 "), "https://a.example/x?y=1")
        for bad in ("", None, "ftp://a.example", "https://a.example/x y", "https://a.example/<x>",
                    "https://a.example/a|b", "https://a.example/" + "a" * 3000):
            self.assertEqual(nt.http_url(bad), "", bad)

    def test_clip(self):
        self.assertEqual(nt.clip("abc", 3), "abc")
        self.assertEqual(nt.clip("abcdef", 4), "abc…")

    def test_rule_block_escapes_code_and_keeps_the_fence(self):
        block = nt._rule_block("Sigma", {"source": "SigmaHQ", "code": "a < b && ```x```"})
        self.assertIn("a &lt; b &amp;&amp; ` ` `x` ` `", block)
        self.assertEqual(block.count("```"), 2)
        self.assertNotIn("원문 보기", nt._rule_block("YARA", {"source": "s", "url": "javascript:1"}))


class OfficialRuleTests(unittest.TestCase):
    """'공식 룰 발견' — 탐지 룰만 센다. 함께 찾은 nuclei 는 점검 템플릿으로 이름을 달리해 덧붙인다"""

    def test_nuclei_is_labelled_as_a_check_template_and_not_counted(self):
        sent = Sent()
        rules = {"sigma": {"source": "SigmaHQ", "code": "title: x"},
                 "network": [{"engine": "snort3", "source": "Snort 3 Community", "code": "alert http any any -> any any (sid:1;)"}],
                 "nuclei": {"source": "nuclei-templates", "link_only": True,
                            "url": "https://github.com/projectdiscovery/nuclei-templates/blob/main/x.yaml"}}
        with mock.patch.object(nt.requests, "post", sent):
            self.assertTrue(nt.SlackNotifier().send_official_rule_update("CVE-2026-0001", "제목", rules))
        texts = [b["text"]["text"] for b in sent.payloads[0]["blocks"] if b.get("type") == "section"]
        texts += [e["text"] for b in sent.payloads[0]["blocks"] if b.get("type") == "context" for e in b["elements"]]
        joined = "\n".join(texts)
        self.assertIn("*🟢 Sigma* (SigmaHQ)", joined)
        self.assertIn("*🟢 SNORT3* (Snort 3 Community)", joined)
        self.assertIn("*🟢 nuclei 점검 템플릿 (탐지 룰 아님)* (nuclei-templates)", joined)
        self.assertIn("엔진 2개 · 공식 룰 2개 발견", joined, "nuclei 는 세지 않는다")
        self.assertLess(joined.index("SNORT3"), joined.index("nuclei 점검 템플릿"), "탐지 룰 다음에")


def texts(payload):
    out = []
    for b in payload["blocks"]:
        if b.get("type") in ("section", "header"):
            out.append(b["text"]["text"])
        if b.get("type") == "context":
            out += [e["text"] for e in b["elements"]]
    return "\n".join(out)


def buttons(payload):
    return [(e["text"]["text"], e["url"]) for b in payload["blocks"] if b.get("type") == "actions" for e in b["elements"]]


class DigestTests(unittest.TestCase):
    """회차 끝 묶음 — 하나씩 보내지 않은 알림만 담는다. T2 관찰 등록 · 되풀이 요약은 없다(2026-12 8차)"""

    def test_nothing_held_sends_nothing(self):
        sent = Sent()
        with mock.patch.object(nt.requests, "post", sent):
            self.assertTrue(nt.SlackNotifier().send_digest(dashboard_url="https://example.github.io/Argus/cve.html"))
        self.assertEqual(sent.payloads, [], "하나씩 보낸 알림만 있던 회차 · T2 만 생긴 회차는 아무것도 보내지 않는다")

    def test_digest_lists_sources_tiers_and_the_first_items(self):
        sent = Sent()
        n = nt.SlackNotifier(bundle_over=10)
        for i in range(9):
            n.hold_alert(cve(id=f"CVE-2020-{1000 + i}", cvss=5.0 + i / 10, is_kev=False), "[Exploit-DB] Exploit-DB 공개 익스플로잇 등재",
                         risk.T1, source="Exploit-DB", new_triggers={"exploitdb"})
        n.hold_alert(cve(id="CVE-2026-0009", is_kev=False), "Metasploit 모듈 공개", risk.T1, new_triggers={"metasploit"})
        n.hold_alert(cve(id="CVE-2019-0001", cvss=4.0), "VulnCheck KEV 등재", risk.T0, source="Exploit-DB")
        with mock.patch.object(nt.requests, "post", sent):
            self.assertTrue(n.send_digest(dashboard_url="https://example.github.io/Argus/cve.html"))
        [payload] = sent.payloads
        body = texts(payload)
        self.assertEqual(payload["blocks"][0]["text"]["text"], "📦 Argus 묶음 알림 (11건)")
        self.assertIn("• 출처: Exploit-DB 10건 · CVE 레코드 변경 1건", body, "출처 없이 묶인 것은 레코드 변경")
        self.assertIn("• 🚨 *T0 관측된 악용:* 1건", body)
        self.assertIn("• ⚠️ *T1 악용 임박:* 10건", body)
        items = [line for line in body.split("\n") if line.startswith("• `")]
        self.assertEqual(len(items), 8)
        self.assertTrue(items[0].startswith("• `CVE-2019-0001`"), "T0 먼저, 같은 등급은 CVSS 높은 것부터")
        self.assertIn("… 외 3건", body)
        self.assertIn("KEV 새 등재는 묶지 않고 따로", body)
        self.assertEqual(buttons(payload), [("📊 대시보드", "https://example.github.io/Argus/cve.html")])
        self.assertEqual(n.held_alerts(), [], "보낸 뒤에 비운다")

    def test_failed_digest_keeps_what_was_held(self):
        n = nt.SlackNotifier()
        n.hold_alert(cve(), "이유", risk.T1, new_triggers={"exploitdb"})
        with mock.patch.object(nt.requests, "post", Sent(status=400)), mock.patch.object(nt.time, "sleep"):
            self.assertFalse(n.send_digest())
        self.assertEqual([h["id"] for h in n.held_alerts()], ["CVE-2026-0001"], "실패하면 부른 쪽이 이력을 남기지 않는다")

    def test_same_cve_twice_in_a_run_is_one_line(self):
        n = nt.SlackNotifier()
        n.hold_alert(cve(), "a", risk.T1, source="Exploit-DB", new_triggers={"exploitdb"})
        n.hold_alert(cve(), "b", risk.T1, source="EPSS", new_triggers={"epss_critical"})
        [held] = n.held_alerts()
        self.assertEqual((held["reason"], held["source"], held["new_triggers"]), ("a", "Exploit-DB", ["epss_critical", "exploitdb"]))

    def test_budget_counts_only_sent_non_kev_alerts(self):
        n = nt.SlackNotifier(bundle_over=2)
        with mock.patch.object(nt.requests, "post", Sent()), \
                mock.patch.object(nt.package_index, "fixes_for", return_value={}):
            n.send_alert(cve(), "KEV 등재", risk.T0, kev_new=True)
            n.send_alert(cve(), "KEV 등재", risk.T0, kev_new=True)
            self.assertFalse(n.should_hold(), "KEV 새 등재는 세지 않는다")
            n.send_alert(cve(is_kev=False), "nuclei", risk.T1)
        with mock.patch.object(nt.requests, "post", Sent(status=400)), \
                mock.patch.object(nt.package_index, "fixes_for", return_value={}):
            self.assertFalse(n.send_alert(cve(is_kev=False), "nuclei", risk.T1))
        self.assertFalse(n.should_hold(), "보내지 못한 알림은 세지 않는다")
        with mock.patch.object(nt.requests, "post", Sent()), \
                mock.patch.object(nt.package_index, "fixes_for", return_value={}):
            n.send_alert(cve(is_kev=False), "nuclei", risk.T1)
        self.assertTrue(n.should_hold(), "하나씩 보낸 것이 기준에 닿으면 그다음부터 묶는다")


class RuleUpdateTests(unittest.TestCase):
    """'탐지 룰 갱신' — CVE 하나에 한 통, 한 회차에 많으면 묶음 한 통"""

    CHANGES = [{"kind": "updated", "label": "ET Open SID 2027094 rev 4",
                "text": "ET Open SID 2027094 rev 3 → 4 (Snort 2.9 · Suricata 5 · Suricata 7) — 탐지 조건 바뀜",
                "rule": {"engine": "suricata7", "source": "Suricata 7 ET Open", "code": "alert http any any -> any any (sid:2027094; rev:4;)"}},
               {"kind": "added", "label": "Sigma web_x", "text": "Sigma web_x modified 2026-11-20",
                "rule": {"engine": "sigma", "source": "SigmaHQ", "code": "title: <x>"}}]

    def test_one_message_per_cve(self):
        sent = Sent()
        with mock.patch.object(nt.requests, "post", sent):
            self.assertTrue(nt.SlackNotifier().send_rule_update("CVE-2017-6334", "Netgear <DGN2200> RCE", self.CHANGES,
                                                                dashboard_url="https://example.github.io/Argus/cve.html?cve=CVE-2017-6334"))
        [payload] = sent.payloads
        body = texts(payload)
        self.assertEqual(payload["blocks"][0]["text"]["text"], "🔄 탐지 룰 갱신: CVE-2017-6334")
        self.assertIn("*Netgear &lt;DGN2200&gt; RCE*", body)
        self.assertIn("*갱신* · ET Open SID 2027094 rev 3 → 4 (Snort 2.9 · Suricata 5 · Suricata 7) — 탐지 조건 바뀜", body)
        self.assertIn("*새 룰* · Sigma web_x modified 2026-11-20", body)
        self.assertIn("*🟢 ET Open SID 2027094 rev 4* (Suricata 7 ET Open)", body, "새 본문을 함께 싣는다")
        self.assertIn("title: &lt;x&gt;", body)
        self.assertEqual(buttons(payload), [("상세 리포트", "https://example.github.io/Argus/cve.html?cve=CVE-2017-6334")])

    def test_link_only_new_rule_shows_its_link(self):
        # 14차 — Elastic 은 본문을 싣지 않아(Elastic License 2.0) 새 룰의 원문 링크를 싣는다.
        change = {"kind": "added", "label": "Elastic x_cve_2026_3888", "text": "Elastic x_cve_2026_3888",
                  "rule": {"engine": "elastic", "source": "Elastic", "link_only": True,
                           "url": "https://github.com/elastic/detection-rules/blob/main/rules/linux/x_cve_2026_3888.toml"}}
        sent = Sent()
        with mock.patch.object(nt.requests, "post", sent):
            self.assertTrue(nt.SlackNotifier().send_rule_update("CVE-2026-3888", "snapd LPE", [change]))
        body = texts(sent.payloads[0])
        self.assertIn("*새 룰* · Elastic x_cve_2026_3888", body)
        self.assertIn("*🟢 Elastic x_cve_2026_3888* (Elastic)\n<https://github.com/elastic/detection-rules/blob/main/rules/linux/"
                      "x_cve_2026_3888.toml|원문 보기>", body)

    def test_digest_for_many_cves(self):
        sent = Sent()
        items = [{"id": f"CVE-2026-{1000 + i}", "title": f"제목 {i}", "changes": self.CHANGES if i % 2 else self.CHANGES[:1],
                  "url": f"https://example.github.io/Argus/cve.html?cve=CVE-2026-{1000 + i}"} for i in range(12)]
        with mock.patch.object(nt.requests, "post", sent):
            self.assertTrue(nt.SlackNotifier().send_rule_update_digest(items))
        [payload] = sent.payloads
        body = texts(payload)
        self.assertEqual(payload["blocks"][0]["text"]["text"], "🔄 탐지 룰 갱신 12건 (묶음)")
        self.assertIn("• 룰 갱신 12건 · 새 룰 6건 (CVE 기준)", body)
        self.assertEqual(len([line for line in body.split("\n") if line.startswith("• `")]), 8)
        self.assertIn("외 1건 <https://example.github.io/Argus/cve.html?cve=CVE-2026-1001|상세>", body)
        self.assertIn("… 외 4건", body)
        self.assertEqual(buttons(payload), [], "대시보드 주소가 없으면 버튼을 넣지 않는다")


if __name__ == "__main__":
    unittest.main()
