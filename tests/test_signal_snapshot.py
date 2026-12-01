"""소스측 대조 — PoC-in-GitHub 소스(최초 기록 예외 · 최신순) · PoC 색인 날짜 · 이번 시(時) 캐시 · CWE-288 (INVARIANTS §2 · §3 · §6-3)"""
import datetime
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
for _k in ("SLACK_WEBHOOK_URL", "GEMINI_API_KEY", "TURSO_DATABASE_URL", "TURSO_AUTH_TOKEN"):
    os.environ.setdefault(_k, "test")  # config 가 import 때 확인한다. 테스트는 어디에도 접속하지 않는다

import enrichment_sources as es  # noqa: E402
import risk  # noqa: E402
import signal_snapshot as ss  # noqa: E402

# PoC-in-GitHub README 의 실제 꼴을 줄인 것 — 날짜 없는 제목(공개 직후 · 공개 전), 링크 없는 제목,
# 번호가 틀린 제목(실제 README 에 16개), 연도 제목
README = """# PoC in GitHub

## 2026
### CVE-2026-114938
- [a/CVE-2026-114938](https://github.com/a/CVE-2026-114938)
- [b/BigFix-Java4Shell-CVE-2026-114938-Scanner](https://github.com/b/BigFix-Java4Shell-CVE-2026-114938-Scanner)

### CVE-2026-100001 (2026-11-01)

<code>Some description.
</code>

- [c/x](https://github.com/c/x)

### CVE-2026-0002 (2026-01-05)
- [d/z](https://github.com/d/z)

### CVE-2026-0003 (2026-01-06)
링크가 없는 항목

### CVE-2026-30
- [f/CVE-2026-30](https://github.com/f/CVE-2026-30)

## 2025
### CVE-2025-1234 (2025-03-01)
- [e/w](https://github.com/e/w)
"""


def reset_poc():
    es._poc_index.clear()
    es._poc_dates.clear()
    es._poc_counts.clear()
    es._poc_nicks.clear()
    es._nick_spell.clear()
    es._poc_blocks.clear()
    es._poc_words.clear()
    es._word_cves.clear()
    es._poc_text = ""
    es._poc_loaded = False
    es._poc_ok = False
    es._words_loaded = False


# 별칭 — 서로 다른 주인 3명이 같은 이름(표기는 제각각), 한 주인이 두 번 쓴 이름, 페이로드 이름, 대문자로 이어 붙인 이름
NAMED = """# PoC in GitHub

## 2026
### CVE-2026-109618 (2026-10-21)
- [a/PHP2Shell](https://github.com/a/PHP2Shell)
- [b/php2shell-detect](https://github.com/b/php2shell-detect)
- [c/CVE-2026-109618-PHP2Shell-Scanner](https://github.com/c/CVE-2026-109618-PHP2Shell-Scanner)
- [d/aarch64shell-payload](https://github.com/d/aarch64shell-payload)
- [e/Foo2Shell](https://github.com/e/Foo2Shell)
- [e/foo2shell-v2](https://github.com/e/foo2shell-v2)
- [B/PHP2Shell-copy](https://github.com/B/PHP2Shell-copy)

### CVE-2026-109619 (2026-10-21)
- [x/php2shell](https://github.com/x/php2shell)
- [y/php2shell-2](https://github.com/y/php2shell-2)
- [z/php-2-shell](https://github.com/z/php-2-shell)

### CVE-2021-44228 (2021-12-10)
- [p/Log4ShellScanner](https://github.com/p/Log4ShellScanner)
- [q/log4shell](https://github.com/q/log4shell)
- [r/Log4Shell-poc](https://github.com/r/Log4Shell-poc)
- [s/log4shells-notes](https://github.com/s/log4shells-notes)

### CVE-2026-123007 (2026-11-18)
- [a/nginx2root-check](https://github.com/a/nginx2root-check)
- [b/NGINX2Root-CVE-2026-123007](https://github.com/b/NGINX2Root-CVE-2026-123007)
- [c/Nginx2root-lab](https://github.com/c/Nginx2root-lab)
- [d/nginx2rootkit](https://github.com/d/nginx2rootkit)
- [e/pack2theroot](https://github.com/e/pack2theroot)
- [f/CVE-2026-123007-NGINX2Root-detection-scripts](https://github.com/f/CVE-2026-123007-NGINX2Root-detection-scripts)
"""

# 숫자 없는 별칭 — 실제 저장소 이름 꼴(2026-11-29 색인)을 줄인 것. 주인 5명 · 3개 CVE 이하 · 글에 없는 낱말
WORDS = """# PoC in GitHub

## 2020
### CVE-2020-1472 (2020-08-17)
- [a/ZeroLogon](https://github.com/a/ZeroLogon)
- [b/zerologon-scanner](https://github.com/b/zerologon-scanner)
- [c/CVE-2020-1472-ZeroLogon-Exploit](https://github.com/c/CVE-2020-1472-ZeroLogon-Exploit)
- [d/ZeroLogonPoC](https://github.com/d/ZeroLogonPoC)
- [e/zerologon](https://github.com/e/zerologon)
- [f/netlogon-tester](https://github.com/f/netlogon-tester)

## 2023
### CVE-2023-44487 (2023-10-10)
- [f/CVE-2023-44487-Rapid-Reset](https://github.com/f/CVE-2023-44487-Rapid-Reset)
- [g/rapid_reset](https://github.com/g/rapid_reset)
- [h/RapidReset](https://github.com/h/RapidReset)
- [i/HTTP-2-Rapid-Reset-DDos](https://github.com/i/HTTP-2-Rapid-Reset-DDos)
- [j/rapidreset](https://github.com/j/rapidreset)
- [TAVARDT-Brasil/http2-dos-resilience-br](https://github.com/TAVARDT-Brasil/http2-dos-resilience-br)
- [TAVARDT-Portugal/http2-dos-resilience-pt](https://github.com/TAVARDT-Portugal/http2-dos-resilience-pt)
- [TAVARDT-USA/http2-dos-resilience-us](https://github.com/TAVARDT-USA/http2-dos-resilience-us)
- [TAVARDT-UK/http2-dos-resilience-uk](https://github.com/TAVARDT-UK/http2-dos-resilience-uk)
- [TAVARDT-Canada/http2-dos-resilience-ca](https://github.com/TAVARDT-Canada/http2-dos-resilience-ca)
- [TAVARDT-Mexico/http2-dos-resilience-mx](https://github.com/TAVARDT-Mexico/http2-dos-resilience-mx)

### CVE-2023-4911 (2023-10-03)
- [k/looney-tunables](https://github.com/k/looney-tunables)
- [l/Looney-Tunables-CVE-2023-4911](https://github.com/l/Looney-Tunables-CVE-2023-4911)
- [m/looney_tunables_poc](https://github.com/m/looney_tunables_poc)
- [n/looney](https://github.com/n/looney)
- [o/LooneyPwner](https://github.com/o/LooneyPwner)
- [p/CVE-2023-4911-looney](https://github.com/p/CVE-2023-4911-looney)

## 2025
### CVE-2025-5777 (2025-06-17)
- [q/CitrixBleed-2-CVE-2025-5777-PoC-](https://github.com/q/CitrixBleed-2-CVE-2025-5777-PoC-)
- [r/citrix_bleed_2](https://github.com/r/citrix_bleed_2)
- [s/cve-2025-5777-citrixbleed2_reproduction](https://github.com/s/cve-2025-5777-citrixbleed2_reproduction)
- [t/CVE-2025-5777-CitrixBleed](https://github.com/t/CVE-2025-5777-CitrixBleed)
- [u/CitrixBleed](https://github.com/u/CitrixBleed)

### CVE-2025-21479 (2025-06-03)
- [a/cheese](https://github.com/a/cheese)
- [b/cheese-cake](https://github.com/b/cheese-cake)
- [c/omae-wa-cheese-da](https://github.com/c/omae-wa-cheese-da)
- [d/cheese-app](https://github.com/d/cheese-app)
- [e/cheese-app](https://github.com/e/cheese-app)
- [f/vivo_iqoo_neo_9_root](https://github.com/f/vivo_iqoo_neo_9_root)
- [g/iqooneo8](https://github.com/g/iqooneo8)
- [h/iqooneo7speed](https://github.com/h/iqooneo7speed)
- [i/VIVO-IQOO-Neo9-Root-Tools](https://github.com/i/VIVO-IQOO-Neo9-Root-Tools)
- [j/iqooneo-root](https://github.com/j/iqooneo-root)

### CVE-2025-27038 (2025-06-03)
- [k/iqooneo-gpu](https://github.com/k/iqooneo-gpu)

## 2026
### CVE-2026-24061 (2026-01-21)
- [a/telnet-bypass](https://github.com/a/telnet-bypass)
- [b/Telnet-TestVuln-CVE-2026-24061](https://github.com/b/Telnet-TestVuln-CVE-2026-24061)
- [c/telnet_scan](https://github.com/c/telnet_scan)
- [d/GNU-Inetutils-telnet-CVE-2026-24061-](https://github.com/d/GNU-Inetutils-telnet-CVE-2026-24061-)
- [e/telnet-inetutils-auth-bypass](https://github.com/e/telnet-inetutils-auth-bypass)

### CVE-2018-9995 (2018-04-10)
- [a/CVE-2018-9995_dvr_credentials](https://github.com/a/CVE-2018-9995_dvr_credentials)
- [b/CVE-2018-9995_dvr_credentials](https://github.com/b/CVE-2018-9995_dvr_credentials)
- [c/CVE-2018-9995_dvr_credentials](https://github.com/c/CVE-2018-9995_dvr_credentials)
- [d/CVE-2018-9995_dvr_credentials-dev_tool](https://github.com/d/CVE-2018-9995_dvr_credentials-dev_tool)
- [e/CVE-2018-9995-DVR-Credentials-Extractor](https://github.com/e/CVE-2018-9995-DVR-Credentials-Extractor)

### CVE-2017-5753 (2018-01-04)
- [a/spectre-attack](https://github.com/a/spectre-attack)
- [b/Spectre-PoC](https://github.com/b/Spectre-PoC)
- [c/spectre-attack-example](https://github.com/c/spectre-attack-example)
- [d/spectre-attack-demo](https://github.com/d/spectre-attack-demo)
- [e/Spectre-Vulnerability-CVE-2017-5753-](https://github.com/e/Spectre-Vulnerability-CVE-2017-5753-)

### CVE-2021-34527 (2021-07-02)
- [a/CVE-2021-34527-PrintNightmare](https://github.com/a/CVE-2021-34527-PrintNightmare)
- [b/PrintNightmare](https://github.com/b/PrintNightmare)
- [c/printnightmare-poc](https://github.com/c/printnightmare-poc)
- [d/PrintNightmare-LPE](https://github.com/d/PrintNightmare-LPE)
- [e/printnightmare_scanner](https://github.com/e/printnightmare_scanner)

### CVE-2024-6387 (2024-07-01)
- [a/regreSSHion](https://github.com/a/regreSSHion)
- [b/CVE-2024-6387-regreSSHion-Scanner](https://github.com/b/CVE-2024-6387-regreSSHion-Scanner)
- [c/regresshion-check](https://github.com/c/regresshion-check)
- [d/RegreSSHion](https://github.com/d/RegreSSHion)
- [e/regreSSHion-exploit](https://github.com/e/regreSSHion-exploit)

### CVE-2026-31430 (2026-04-29)
- [a/algif_aead-lpe](https://github.com/a/algif_aead-lpe)
- [b/algif_aead_poc](https://github.com/b/algif_aead_poc)
- [c/algif-aead-check](https://github.com/c/algif-aead-check)
- [d/algif_aead](https://github.com/d/algif_aead)
- [e/algif_aead-exploit](https://github.com/e/algif_aead-exploit)

### CVE-2026-1001 (2026-02-01)
- [a/toolkit-one](https://github.com/a/toolkit-one)
- [b/toolkit-two](https://github.com/b/toolkit-two)
- [c/toolkit-three](https://github.com/c/toolkit-three)
- [d/toolkit-four](https://github.com/d/toolkit-four)
- [e/toolkit-five](https://github.com/e/toolkit-five)

### CVE-2026-1002 (2026-02-01)
- [f/toolkit](https://github.com/f/toolkit)

### CVE-2026-1003 (2026-02-01)
- [g/toolkit](https://github.com/g/toolkit)

### CVE-2026-1004 (2026-02-01)
- [h/toolkit](https://github.com/h/toolkit)
"""


class PocIndexTests(unittest.TestCase):
    def setUp(self):
        reset_poc()
        self.addCleanup(reset_poc)

    def load(self):
        with mock.patch.object(es, "cache_get", return_value=README.encode()) as get, \
                mock.patch.object(es.requests, "get", side_effect=AssertionError("캐시가 있으면 받지 않는다")):
            idx = es.load_poc_index()
        return idx, get

    def test_index_links_and_dates(self):
        idx, _ = self.load()
        self.assertEqual(set(idx), {"CVE-2026-114938", "CVE-2026-100001", "CVE-2026-0002", "CVE-2025-1234"},
                         "링크가 없는 제목 · 번호가 틀린 제목은 넣지 않는다")
        self.assertNotIn("CVE-2026-0003", idx, "번호가 틀린 제목 아래 링크를 바로 앞 CVE 에 붙이지 않는다")
        self.assertEqual(idx["CVE-2026-114938"][1],
                         "https://github.com/b/BigFix-Java4Shell-CVE-2026-114938-Scanner")
        self.assertEqual(idx["CVE-2026-100001"], ["https://github.com/c/x"], "다음 제목 앞까지만 본다")
        self.assertEqual(es.poc_dates(), {"CVE-2026-100001": "2026-11-01", "CVE-2026-0002": "2026-01-05",
                                          "CVE-2025-1234": "2025-03-01"}, "날짜 없는 제목은 날짜를 만들지 않는다")

    def test_index_is_only_reused_within_this_hour(self):
        _, get = self.load()
        self.assertEqual(get.call_args.args[0], "poc-in-github.md")
        self.assertEqual(get.call_args.kwargs.get("since"), es.this_hour_start(),
                         "24시간 수명이 아니라 이번 시(時)에 받은 것만 쓴다")


class NicknameTests(unittest.TestCase):
    """별칭 — 서로 다른 저장소 주인 3명 이상이 쓴 이름, 표기는 색인 전체에서 가장 많이 쓴 것"""

    def setUp(self):
        reset_poc()
        self.addCleanup(reset_poc)
        with mock.patch.object(es, "cache_get", return_value=NAMED.encode()):
            es.load_poc_index()

    def test_three_distinct_owners_make_a_nickname(self):
        self.assertEqual(es.poc_nicknames("CVE-2026-109618"), [("PHP2Shell", 3)],
                         "주인 a · b · c 세 명(대소문자만 다른 B 는 b 와 같은 주인) — Foo2Shell 은 한 주인이라 빠진다")
        self.assertEqual(es.poc_count("CVE-2026-109618"), 7, "저장소는 이름과 상관없이 다 센다")

    def test_spelling_is_shared_across_cves(self):
        self.assertEqual(es.poc_nicknames("CVE-2026-109619"), [("PHP2Shell", 3)],
                         "이 CVE 의 저장소는 모두 소문자지만 표기는 색인 전체에서 대문자가 섞인 'PHP2' 를 쓴다")
        self.assertEqual(es.nickname_display("php2shell"), "PHP2Shell")
        self.assertEqual(es.nickname_display("없는이름"), "")

    def test_camel_case_joined_names_count_but_longer_words_do_not(self):
        self.assertEqual(es.poc_nicknames("CVE-2021-44228"), [("Log4Shell", 3)],
                         "Log4ShellScanner 는 잡고 log4shells-notes 는 다른 낱말로 본다")

    def test_nickname_parts(self):
        self.assertEqual(es.nickname_parts("BigFix-Java4Shell-CVE-2026-114938-Scanner"), [("java4shell", "Java4")])
        self.assertEqual(es.nickname_parts("aarch64shell x64shell"), [], "페이로드 이름은 별칭이 아니다")
        self.assertEqual(es.nickname_parts("WordPress Core - Preauth Reflected XSS (XSS2Shell)"), [("xss2shell", "XSS2")])
        self.assertEqual(es.nickname_parts("log4shells"), [])

    def test_tool_names(self):
        with mock.patch.object(es, "nuclei_template", return_value={"name": "WordPress Core < 7.1.1 - Stored XSS (Comment2Shell)"}), \
                mock.patch.object(es, "metasploit_modules", return_value=[{"fullname": "exploit/multi/http/react2shell_rce"}]):
            self.assertEqual(es.tool_nicknames("CVE-2026-93485"),
                             [("Comment2Shell", "nuclei"), ("React2Shell", "metasploit")])
            self.assertEqual(es.tool_nicknames("CVE-2026-93485", nuclei=False, msf=False), [])

    def test_root_names_follow_the_same_rule(self):
        self.assertEqual(es.poc_nicknames("CVE-2026-123007"), [("NGINX2Root", 4)],
                         "주인 a · b · c · f — 소문자가 이어진 nginx2rootkit · 숫자 뒤가 root 가 아닌 pack2theroot 는 빠진다")
        self.assertEqual(es.nickname_display("nginx2root"), "NGINX2Root", "대문자가 섞인 표기 중 많이 쓴 것(NGINX2 2번 · Nginx2 1번)")
        self.assertEqual(es.nickname_parts("Nfs2Root nfs2root_demo"), [("nfs2root", "Nfs2"), ("nfs2root", "nfs2")])
        with mock.patch.object(es, "nuclei_template", return_value={"name": "NGINX < 1.31.9 - HTTP/2 Heap Overflow (Nginx2Root)"}), \
                mock.patch.object(es, "metasploit_modules", return_value=[{"fullname": "exploit/linux/http/nginx2root_rce"}]):
            self.assertEqual(es.tool_nicknames("CVE-2026-123007"), [("Nginx2Root", "nuclei"), ("Nginx2Root", "metasploit")],
                             "끝말 표기는 key 를 따른다(Shell 로 굳어 있지 않다)")


class WordNicknameTests(unittest.TestCase):
    """숫자 없는 별칭 — 한 CVE 에서 주인 5명 이상 · 색인에서 3개 CVE 이하 · 그 CVE 의 글에 없는 낱말 하나"""

    def setUp(self):
        reset_poc()
        self.addCleanup(reset_poc)
        with mock.patch.object(es, "cache_get", return_value=WORDS.encode()):
            es.load_poc_index()

    def test_name_parts_drop_generic_words(self):
        self.assertEqual(es._name_items("SMBGhostRCEPoC"), [("SMB", "Ghost"), None, None],
                         "대문자로 이어 쓴 이름은 한 덩어리, 흔한 말(RCE · PoC)은 끊김")
        self.assertEqual(es._name_words("CVE-2023-44487-Rapid-Reset"),
                         [("rapid", "Rapid", ("rapid",), ""), ("reset", "Reset", ("reset",), ""),
                          ("rapidreset", "Rapid Reset", ("rapid", "reset"), "")])
        self.assertEqual(es._name_words("citrix_bleed_2")[-1], ("citrixbleed", "citrix bleed", ("citrix", "bleed"), "2"))

    def test_camel_case_name_counts_with_generic_words_removed(self):
        self.assertEqual(es.poc_word_nickname("CVE-2020-1472", "Netlogon Elevation of Privilege Vulnerability"), "ZeroLogon",
                         "ZeroLogonPoC · zerologon-scanner 도 같은 이름 — 표기는 대소문자가 섞인 것 중 많이 쓴 것")
        self.assertEqual(es.poc_word_nickname("CVE-2026-9999"), "", "색인에 없는 CVE")

    def test_two_word_name_and_accounts_of_one_owner(self):
        text = "The HTTP/2 protocol allows a denial of service because request cancellation can reset many streams quickly"
        self.assertEqual(es.poc_word_nickname("CVE-2023-44487", text), "Rapid Reset",
                         "rapid_reset · RapidReset · Rapid-Reset 은 한 이름. TAVARDT-나라 계정 6개는 한 주인이라 dos resilience 는 1명")
        self.assertNotIn("dosresilience", es._poc_words["CVE-2023-44487"])

    def test_neighbor_word_used_by_half_of_the_owners(self):
        text = "A buffer overflow was discovered in the GNU C Library's dynamic loader ld.so while processing GLIBC_TUNABLES"
        self.assertEqual(es.poc_word_nickname("CVE-2023-4911", text), "Looney Tunables",
                         "looney 5명 중 3명이 tunables 를 바로 옆에 붙였다(tunables 는 글에 있어도 이름의 한 조각)")

    def test_sequel_number_is_part_of_the_name(self):
        text = "Insufficient input validation leading to memory overread when the NetScaler is configured as a Gateway"
        self.assertEqual(es.poc_word_nickname("CVE-2025-5777", text), "CitrixBleed 2", "5명 중 3명이 바로 뒤에 2 를 붙였다")

    def test_tie_goes_to_the_rarer_word(self):
        self.assertEqual(es.poc_word_nickname("CVE-2025-21479", "Memory corruption in GPU micronode"), "Cheese",
                         "cheese · iqooneo 모두 5명 — iqooneo 는 다른 CVE 저장소 이름에도 나온다(휴대폰 모델 이름)")

    def test_words_in_the_record_are_not_nicknames(self):
        self.assertEqual(es.poc_word_nickname("CVE-2020-1472", "ZeroLogon (CVE-2020-1472) in Netlogon"), "", "이미 글에 있다")
        self.assertEqual(es.poc_word_nickname("CVE-2026-24061", "telnetd in GNU Inetutils allows remote authentication bypass"),
                         "", "telnet 은 글의 telnetd 안에 있다 — 데몬 이름이지 별칭이 아니다")
        self.assertEqual(es.poc_word_nickname(
            "CVE-2018-9995", "TBK DVR4104 devices allow attackers to bypass authentication and read credentials"), "",
            "dvr · credentials 조각이 모두 글에 있다")

    def test_generic_words_do_not_join_a_name(self):
        self.assertEqual(es.poc_word_nickname("CVE-2017-5753", "speculative execution and branch prediction"), "Spectre",
                         "spectre-attack 이 5명 중 3명이어도 'Spectre Attack' 이 아니다")

    def test_words_in_many_cves_are_not_nicknames(self):
        self.assertEqual(es.poc_word_nickname("CVE-2026-1001"), "", "toolkit 은 4개 CVE 저장소 이름에 나온다")

    def test_name_the_original_calls_a_nickname(self):
        shown = "Windows Print Spooler 원격 코드 실행 취약점 Microsoft Windows"
        title = "Windows Print Spooler Remote Code Execution Vulnerability"
        named = "...exploit in the Windows Print Spooler service known as “PrintNightmare”, documented in CVE-2021-34527."
        self.assertEqual(es.poc_word_nickname("CVE-2021-34527", shown, title, named), "PrintNightmare",
                         "원문에만 있고 원문이 별칭으로 적었다 — 번역한 화면 글에서 빠진 이름")
        self.assertEqual(es.poc_word_nickname("CVE-2021-34527", shown, title, "the PrintNightmare exploit in the spooler"), "",
                         "원문에 있어도 별칭이라고 적지 않았으면 뺀다")
        self.assertEqual(es.poc_word_nickname("CVE-2021-34527", shown + " (PrintNightmare)", title, named), "",
                         "화면 글에 이미 있으면 뺀다(Heartbleed · Dirty COW · Shellshock 처럼)")

    def test_name_in_the_original_title_slot(self):
        shown = "OpenSSH: ssh의 race condition으로 인한 RCE/DoS 취약점 OpenSSH"
        self.assertEqual(es.poc_word_nickname("CVE-2024-6387", shown, "Openssh: regresshion - race condition in ssh allows rce/dos",
                                              "A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd)."),
                         "regreSSHion", "제목 '제품: 이름 - 설명' 의 이름 — 표기는 저장소 이름에서 많이 쓴 것")
        self.assertEqual(es.poc_word_nickname("CVE-2026-31430", "암호 모듈 복구", "crypto: algif_aead - Revert to operating out-of-place"),
                         "", "algif_aead 는 코드 이름이다(글자 · 숫자로만 된 한 낱말이 아니다)")

    def test_named_in_original(self):
        self.assertTrue(es.named_in_original("", 'allows ... memory mapping, aka "Dirty COW."', "dirtycow"), "따옴표 · 두 낱말")
        self.assertTrue(es.named_in_original("", "related to d1_both.c and t1_lib.c, aka the Heartbleed bug.", "heartbleed"))
        self.assertFalse(es.named_in_original("", "The driver (aka RTCore64.sys and RTCore32.sys) allows", "rtcore"),
                         "괄호 안의 aka 는 파일 · 제품의 다른 이름")
        self.assertFalse(es.named_in_original("", "the flaw known as GhostCat", "ghost"), "낱말 단위로만 견준다")
        self.assertFalse(es.named_in_original("", "a helper function called widget", "widget"), "called 는 별칭 표시가 아니다")
        self.assertFalse(es.named_in_original("kernel: net: sched - fix a leak", "", "sched"), "제목의 첫 콜론 뒤 한 낱말만 본다")


class CacheSinceTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        p = mock.patch.object(es, "_CACHE_DIR", self.dir)
        p.start()
        self.addCleanup(p.stop)
        es.cache_put("f.bin", b"data")
        self.path = os.path.join(self.dir, "f.bin")

    def touch(self, when):
        os.utime(self.path, (when, when))

    def test_since_keeps_only_files_from_this_hour(self):
        start = es.this_hour_start()
        self.touch(start - 1)
        self.assertIsNone(es.cache_get("f.bin", since=start), "지난 시(時)에 받은 파일은 다시 받는다")
        self.touch(start + 1)
        self.assertEqual(es.cache_get("f.bin", since=start), b"data")

    def test_ttl_unchanged_without_since(self):
        self.touch(time.time() - 1800)
        self.assertEqual(es.cache_get("f.bin", ttl_hours=1), b"data")
        self.touch(time.time() - 7200)
        self.assertIsNone(es.cache_get("f.bin", ttl_hours=1))

    def test_hour_start(self):
        self.assertEqual(es.this_hour_start(7200 + 59 * 60 + 59), 7200)
        self.assertEqual(es.this_hour_start(7200), 7200)


class FakeStore:
    def __init__(self, rows=None):
        self.rows = rows or {}
        self.snapshots = {}
        self.asked = []

    def get_snapshot_digest(self, key):
        return self.snapshots.get(key, (None, None))[0]

    def get_snapshot_ids(self, key):
        return set(self.snapshots.get(key, (None, set()))[1])

    def save_snapshot(self, key, digest, ids):
        self.snapshots[key] = (digest, set(ids))
        return True

    def get_cves(self, ids):
        ids = list(ids)
        self.asked.append(ids)
        return {i: self.rows[i] for i in ids if i in self.rows}, set(ids)


def days_ago(n):
    return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=n)).date().isoformat()


class PocCatchUpTests(unittest.TestCase):
    """처음 기록할 때 바로 판정할 것 — 공개 90일 이내이거나 날짜가 없고, 아직 추적하지 않는 것"""

    def test_recent_or_undated_and_untracked(self):
        ids = {"CVE-2026-114938", "CVE-2026-100001", "CVE-2026-100002", "CVE-2026-100003", "CVE-2026-0002"}
        dates = {"CVE-2026-100001": days_ago(10), "CVE-2026-100002": days_ago(10),
                 "CVE-2026-100003": days_ago(89), "CVE-2026-0002": days_ago(200)}
        store = FakeStore({"CVE-2026-100002": {"last_alert_state": {"tier": "T2"}},   # 추적 중
                           "CVE-2026-100003": {"last_alert_state": None}})            # 상태 없는 표식 행
        with mock.patch.object(es, "poc_dates", return_value=dates):
            got = ss._poc_catch_up(ids, store)
        self.assertEqual(got, {"CVE-2026-114938", "CVE-2026-100001", "CVE-2026-100003"})
        self.assertNotIn("CVE-2026-0002", store.asked[0], "90일보다 오래된 것은 DB 에 묻지도 않는다")

    def test_nothing_recent_asks_nothing(self):
        store = FakeStore()
        with mock.patch.object(es, "poc_dates", return_value={"CVE-2020-1": days_ago(900)}):
            self.assertEqual(ss._poc_catch_up({"CVE-2020-1"}, store), set())
        self.assertEqual(store.asked, [])


class SweepTests(unittest.TestCase):
    def source(self, ids, catch_up=None, newest_first=False):
        return ss.Source("t", "테스트", False, lambda: set(ids), catch_up=catch_up, newest_first=newest_first)

    def test_default_first_sweep_marks_everything_seen(self):
        store = FakeStore()
        diff = ss._sweep_one(store, self.source({"CVE-2026-1000", "CVE-2026-1001"}), cap=10)
        self.assertEqual(diff.added, [])
        self.assertEqual(store.get_snapshot_ids("t"), {"CVE-2026-1000", "CVE-2026-1001"})

    def test_catch_up_is_judged_newest_first_across_runs(self):
        ids = {"CVE-2026-0002", "CVE-2026-114938", "CVE-2025-99999", "CVE-2026-100001", "CVE-2024-1"}
        pending = {"CVE-2026-0002", "CVE-2026-114938", "CVE-2025-99999", "CVE-2026-100001"}
        src = self.source(ids, catch_up=lambda up, st: pending, newest_first=True)
        store = FakeStore()
        diff = ss._sweep_one(store, src, cap=2)
        self.assertEqual(diff.added, ["CVE-2026-114938", "CVE-2026-100001"], "연도 · 번호가 큰 것부터")
        self.assertEqual(store.get_snapshot_ids("t"), {"CVE-2024-1"}, "바로 판정할 것은 '본 것'에 넣지 않는다")
        ss.commit(store, diff, diff.added)
        diff = ss._sweep_one(store, src, cap=2)
        self.assertEqual(diff.added, ["CVE-2026-0002", "CVE-2025-99999"], "나머지는 다음 실행이 이어받는다")
        ss.commit(store, diff, diff.added)
        self.assertIsNone(ss._sweep_one(store, src, cap=2), "다 처리하면 변화 없음")

    def test_catch_up_of_everything_only_records(self):
        ids = {"CVE-2026-1000", "CVE-2026-1001"}
        store = FakeStore()
        diff = ss._sweep_one(store, self.source(ids, catch_up=lambda up, st: set(up)), cap=10)
        self.assertEqual(diff.added, [], "'본 것'이 비면 다음 회차가 집합을 읽지 못한다 — 이번은 기록만")
        self.assertEqual(store.get_snapshot_ids("t"), ids)

    def test_pending_counts_everything_new_before_the_cap(self):
        # 묶음 기준은 이번에 새로 생긴 전체 건수로 본다 — 2026-11-23 Exploit-DB 는 2,837건이 새로 생겨 회차마다 80건씩 처리했다
        store = FakeStore()
        store.save_snapshot("t", "old", {"CVE-2020-1"})
        ids = {"CVE-2020-1"} | {f"CVE-2026-{1000 + i}" for i in range(15)}
        diff = ss._sweep_one(store, self.source(ids), cap=5)
        self.assertEqual((len(diff.added), diff.pending), (5, 15))
        self.assertTrue(diff.bulk(10))
        self.assertFalse(diff.bulk(15), "기준을 '넘어야' 묶는다")
        ss.commit(store, diff, diff.added)
        diff = ss._sweep_one(store, self.source(ids), cap=5)
        self.assertEqual(diff.pending, 10, "다음 회차는 남은 것으로 센다")
        self.assertFalse(diff.bulk(10))

    def test_first_record_catch_up_counts_what_is_judged(self):
        src = self.source({"CVE-2026-1", "CVE-2026-2", "CVE-2026-3"}, catch_up=lambda up, st: {"CVE-2026-2", "CVE-2026-3"})
        diff = ss._sweep_one(FakeStore(), src, cap=1)
        self.assertEqual((diff.added, diff.pending), (["CVE-2026-2"], 2))

    def test_order_for_other_sources_is_unchanged(self):
        store = FakeStore()
        store.save_snapshot("t", "old", {"CVE-2020-1"})
        diff = ss._sweep_one(store, self.source({"CVE-2020-1", "CVE-2026-0002", "CVE-2026-114938"}), cap=10)
        self.assertEqual(diff.added, ["CVE-2026-0002", "CVE-2026-114938"], "기본은 ID 오름차순")

    def test_poc_source_is_registered_for_the_bulk_lane(self):
        src = ss.SOURCES["poc_in_github"]
        self.assertFalse(src.fast, "T2 근거라 매시 bulk-lane 에서 대조한다")
        self.assertIs(src.catch_up, ss._poc_catch_up)
        self.assertTrue(src.newest_first)
        with mock.patch.object(es, "load_poc_index", return_value={"CVE-2026-114938": ["u"]}):
            self.assertEqual(src.load(), {"CVE-2026-114938"})
        with mock.patch.object(es, "load_poc_index", return_value={}):
            self.assertIsNone(src.load(), "받지 못한 색인을 빈 집합으로 저장하지 않는다")


class SeedSnapshotTests(unittest.TestCase):
    """재시드는 catch_up 이 있는 소스의 스냅샷을 남겨 둔다 — bulk-lane 첫 회차가 최근 것을 판정하며 기록한다"""

    def test_reseed_leaves_poc_to_the_bulk_lane(self):
        import seed_turso
        store = FakeStore()
        store.save_snapshot("cisa_kev_v2", "d", {"CVE-2026-1000"})
        now, later = seed_turso.snapshots_to_seed(store)
        self.assertEqual([k for k, _ in later], ["poc_in_github"])
        self.assertNotIn("cisa_kev_v2", [k for k, _ in now], "이미 기록된 소스는 손대지 않는다")
        self.assertIn("nuclei", [k for k, _ in now])


class WeaponizableCweTests(unittest.TestCase):
    def state(self, cwe, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", cvss=8.6):
        return {"cwe": [cwe], "cvss_vector": vector, "cvss": cvss}

    def test_cwe_288_remote_unauth_is_t2(self):
        v = risk.evaluate(self.state("CWE-288"))
        self.assertEqual(v.tier, risk.T2)
        self.assertIn("weaponizable_cwe", v.triggers)

    def test_cwe_288_needs_remote_unauth(self):
        local = risk.evaluate(self.state("CWE-288", "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
        self.assertEqual(local.tier, risk.T3)

    def test_memory_corruption_stays_out(self):
        for cwe in ("CWE-122", "CWE-787", "CWE-416"):
            self.assertNotIn(cwe, risk.WEAPONIZABLE_CWE)
            self.assertEqual(risk.evaluate(self.state(cwe)).tier, risk.T3, cwe)


if __name__ == "__main__":
    unittest.main()
