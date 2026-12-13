"""AI 분석 검증 — 모델이 낸 JSON 을 저장할 분석으로 만든다(10차, DECISIONS 2026-12-08).

모델은 공격 단계를 칸으로 낸다(전술 · 기법 번호 · 설명 · 추정 여부). 여기서 MITRE ATT&CK 표(data/attack_techniques.json,
src/update_attack.py)와 맞춰 보고 화면이 보여 주던 모양 그대로의 '공격 시나리오' 글로 엮는다.
- 없는 번호 · 대체 없이 폐기된 번호는 지운다. 대체된 번호는 대체 번호로 바꾼다.
- 단계 전술과 기법의 전술이 어긋나면 그 기법 번호만 지운다 — 단계 설명은 남긴다(Q2 가).
- 기법 이름은 표의 공식 이름으로 쓴다(모델이 적은 이름은 쓰지 않는다).
- 대응 방안 · 노출 확인 · 탐지 방법 중 입력 데이터에 없는 버전 숫자가 든 항목은 뺀다(링크 안의 숫자는 보지 않는다).
- 실제 악용 근거(CISA KEV · VulnCheck KEV · SSVC active)가 있을 때만 악용 현황(exploitation)을 둔다 — 13차부터 따로 칸이고,
  그 전 분석은 시나리오 첫 줄('**실제 악용** – …')에 있어 export 때 칸으로 옮긴다(tidy_stored).
- 대응 방안은 화면에서 '지금 할 일'(13차) — 탐지 룰 항목은 탐지 방법 칸으로 옮기고, 근거에 없는 지원 종료(EOL) 주장은 뺀다.

분석에는 만든 규칙 판(rule)과 만들 때 켜져 있던 근거 트리거(basis)를 함께 둔다. 근거 트리거가 새로 켜지면
분석에 stale 표시를 하고 리포트 보강이 다시 만든다(main.refresh_reports). 판이 오르면 예전 판 분석도 차례로 다시 만든다.
"""
import datetime
import json
import os
import re
import threading
from collections import Counter
from typing import Dict, Iterable, List, Optional, Tuple

from logger import logger

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATTACK_PATH = os.path.join(_ROOT, "data", "attack_techniques.json")

# 분석 규칙 판 — 지시문 · 검증이 바뀌면 올린다. 1 은 판을 적지 않던 예전 분석(10차 앞)이다.
# 2: 10차 첫 판. 3: 영향 기법의 뜻 검사 · 대응 방안 3~5개(우회책 · 침해 점검) · 영어 근거 문구를 옮기지 않기(2026-12-08 보완).
# 4: 악용 근거의 이름을 섞지 않기 — VulnCheck KEV 를 미 연방기관 목록 · 대응 기한으로 적지 않는다(2026-12-09 보완).
# 5: 대응 방안 항목을 300자 가운데서 자르지 않기 — 600자까지, 넘으면 낱말 경계에서(2026-12-09 보완).
# 6: 대응 방안의 우회책 — 업데이트 · 권고문 되풀이와 탐지 룰은 우회책이 아니다, CVSS 벡터별 안내(2026-12-09 보완).
# 7: 글에 CVSS 약어(AV:N · UI:R · C:H …)를 쓰지 않기 — 지시문과 검증(2026-12-09 보완).
# 8: 7번 규칙의 한국어 예시를 빼기(모델이 옮겨 씀) · 권고문의 우회 섹션만 가리키는 것은 우회책이 아니다 · KEV 기한은
#    미 연방기관의 기한이라는 사실로 적기(지난 기한을 '까지 조치' 로 적지 않기) · 악용 근거가 있으면 침해 점검 항목을 빼지 않기 ·
#    SSVC 판정 값을 근거 줄에서 한국어로(2026-12-10 보완 6 · 7 — 운영에 함께 반영).
# 9: 13차(AI 분석 2단계) — 악용 현황 · 노출 확인 · 탐지 방법 칸, 대응 방안은 '지금 할 일' 순서(고친 버전 · 권고문 → 우회책 →
#    침해 점검 → 지원 종료면 지원되는 판으로), 탐지 룰 항목은 탐지 방법으로, 제품 수명주기(EOL) 근거(2026-12-12).
ANALYSIS_RULE = 9
# 분석의 근거가 되는 트리거 — 이 가운데 새로 켜진 것이 있으면 분석을 다시 만든다. EPSS 는 오르내려 넣지 않는다.
EXPLOITATION_TRIGGERS = frozenset({"kev_ransomware", "kev", "vulncheck_kev", "ssvc_active"})
EVIDENCE_TRIGGERS = EXPLOITATION_TRIGGERS | frozenset({"metasploit", "nuclei", "exploitdb"})
MAX_STEPS = 4
MAX_MITIGATION = 5
# 대응 방안 한 항목의 상한 — 넘으면 낱말 경계에서 자르고 '…' 를 붙인다(링크 · 버전 가운데서 끊지 않는다). 예전 상한 300 에서는
# 운영 대응 항목 35,196 중 11 이 잘렸다 — 버전 목록 가운데 7(대부분 Windows 빌드 번호) · 링크 가운데 2 · 링크 뒤 문장 1 · KEV 기한 날짜 1
# (실측 2026-12-09, 길이 중앙 46 · 99.9% 244자). 버전 대조는 자르기 전 글 전체로 한다.
MAX_MITIGATION_TEXT = 600
# 노출 확인 · 탐지 방법 칸의 항목 수(13차). 항목 글 상한은 대응 방안과 같다(MAX_MITIGATION_TEXT).
MAX_EXPOSURE = 3
MAX_DETECTION = 4
# 단계 설명의 상한 — 엮은 시나리오가 report.compact 의 상한(2000자) 안에 들게. 악용 현황은 한 문장(13차부터 따로 칸).
_MAX_STEP_TEXT = 300
_MAX_EXPLOITATION = 300

# 전술의 한국어 이름 — Argus 가 붙인 이름이다(MITRE 가 준 것이 아니다). 키는 ATT&CK 전술 shortname.
TACTIC_KO = {
    "reconnaissance": "정찰", "resource-development": "자원 개발", "initial-access": "초기 접근",
    "execution": "실행", "persistence": "지속성", "privilege-escalation": "권한 상승",
    "stealth": "은닉", "defense-impairment": "방어 무력화", "credential-access": "자격 증명 접근",
    "discovery": "탐색", "lateral-movement": "측면 이동", "collection": "수집",
    "command-and-control": "명령 및 제어", "exfiltration": "유출", "impact": "영향",
}
# 표에 없는 이름 → 전술. ATT&CK 20.1 에는 Defense Evasion 이 없다 — Stealth(TA0005) · Defense Impairment(TA0112)로 나뉘었다.
_TACTIC_ALIAS = {
    "defense evasion": ("stealth", "defense-impairment"),
    "방어 회피": ("stealth", "defense-impairment"),
    "방어 우회": ("stealth", "defense-impairment"),
    "c2": ("command-and-control",),
    "command & control": ("command-and-control",),
    "발견": ("discovery",),
    "지속": ("persistence",),
    "최초 접근": ("initial-access",),
    "초기 침투": ("initial-access",),
    "권한 확대": ("privilege-escalation",),
    "자격 증명 탈취": ("credential-access",),
    "데이터 유출": ("exfiltration",),
    "내부 확산": ("lateral-movement",),
    "수평 이동": ("lateral-movement",),
}

_ID = re.compile(r"T\d{4}(?:\.\d{3})?")
_INFERRED = "[추정]"
_SPACES = re.compile(r"\s+")
_URL = re.compile(r"https?://\S+")
# 버전 숫자 — 점이 둘 이상이거나(1.2.3) 'v' · 버전 말과 붙은 점 하나짜리(v2.4, 2.4 버전 · 2.4 이상).
# '3.3.x' 처럼 끝이 .x 인 것은 버전대(3.3 으로 시작하는 판)다.
_VERSION = re.compile(r"(?<![A-Za-z0-9.])[vV]?\d+(?:\.\d+)+(?:[-+~][0-9A-Za-z.+~]*[0-9A-Za-z])?(?:\.[xX*](?![A-Za-z0-9]))?")
_PLAIN_VERSION = re.compile(r"\d+(?:\.\d+)+")
_VERSION_WORDS = re.compile(r"버전|version|이상|이후|이전|미만|업데이트|업그레이드|패치|release|릴리스", re.IGNORECASE)

# 영향(Impact) 기법 ↔ 그 효과를 뜻하는 말 — 단계 설명에 이 말이 없으면 그 기법 번호를 지운다(전술은 맞지만 뜻이 안 맞는 기법).
# 운영 분석에서 '임의 코드를 실행하여 시스템에 영향' 에 T1499(서비스 거부)를 붙인 것 같은 경우다(실측 2026-12-08).
# 'CIA 세 낱말' 묶음(기밀성, 무결성, 가용성)은 효과를 말한 것으로 치지 않는다. 이 말 목록에 없는 영향 기법(T1667 등)은 보지 않는다.
# 'DoS를' 처럼 한글 조사가 붙어도 잡히게 \b 대신 (?![a-z]) 를 쓴다. '다운로드' 는 '다운' 이 아니다. T1489 는 '서비스' 만으로,
# T1531 은 '계정' 만으로 남기지 않는다('계정 탈취' 는 계정 접근 제거가 아니다 — 삭제 · 잠금 · 자격 증명 변경이어야 한다,
# ATT&CK T1531 정의) — 운영 분석에서 찾은 것(실측 2026-12-08).
_CIA_TRIAD = re.compile(r"기밀성\s*[,·/및와과]*\s*무결성\s*[,·/및와과]*\s*(?:및\s*)?가용성"
                        r"|confidentiality,?\s*integrity,?\s*(?:and\s*)?availability", re.IGNORECASE)
_IMPACT_HINTS = {k: re.compile(v, re.IGNORECASE) for k, v in {
    "T1498": r"서비스\s*거부|dos(?![a-z])|중단|마비|장애|다운(?!로드)|응답\s*불가|과부하|고갈|불능|가용성|트래픽|대역폭|flood|denial",
    "T1499": r"서비스\s*거부|dos(?![a-z])|중단|마비|장애|크래시|충돌|다운(?!로드)|응답\s*불가|과부하|고갈|불능|재부팅|무한\s*루프|가용성|crash|denial|hang",
    "T1565": r"변조|조작|위변조|변경|무결성|바꾸|바꿔|덮어쓰|삽입|tamper|manipulat|modif|alter",
    "T1485": r"삭제|파괴|손상|지우|지워|덮어쓰|destroy|delet|wipe|overwrit",
    "T1486": r"암호화|랜섬|encrypt|ransom",
    "T1496": r"채굴|마이닝|암호화폐|봇넷|컴퓨팅\s*자원|자원을?\s*(?:악용|탈취|도용|무단)|리소스를?\s*(?:악용|탈취|도용|무단)|cryptomin|mining|botnet",
    "T1489": r"중단|중지|정지|종료|멈추|멈춰|멈춤|비활성|장애|방해|stop|disabl|kill",
    "T1529": r"재부팅|재시작|종료|셧다운|리부트|reboot|shutdown|reload",
    "T1490": r"복구|백업|섀도|shadow|backup|recover",
    "T1491": r"변조|디페이스|위변조|외관|콘텐츠|페이지|화면|deface",
    "T1495": r"펌웨어|부팅\s*불가|벽돌|firmware|brick",
    "T1531": r"삭제|제거|잠금|잠그|잠가|잠기|비활성|lock|remov|delet|disabl"
             r"|(?:비밀번호|암호|자격\s*증명|password|credential)[^.]{0,30}?(?:변경|바꾸|바꿔|재설정|chang|reset)",
    "T1561": r"디스크|지우|지워|삭제|파티션|wipe|mbr|disk",
    "T1657": r"금전|금융|결제|송금|자금|financial|payment",
}.items()}
# 근거의 영어 문구가 답에 그대로 남은 것 — 한국어로 바꾼다(지시문에도 옮기지 말라고 적었다).
# 'date는 · date(2022-06-22)를' 처럼 붙은 조사는 '기한' 에 맞게 바꾼다(는 → 은 · 가 → 이 · 를 → 을 · 와 → 과 · 로 → 으로).
# 앞에 붙은 '미국 연방기관의' 도 함께 바꾼다 — '미국 연방기관의 미 연방기관 대응 기한' 처럼 겹치지 않게(실측 2026-12-08).
_EN_DUE_DATE = re.compile(r"(?:미국?\s*연방\s*(?:정부\s*)?기관의?\s+)?"
                          r"(?:CISA\s+KEV\s+)?(?:U\.?S\.?\s+)?(?:federal\s+)?remediation\s+due\s+date"
                          r"(\s*\(\s*\d{4}-\d{2}-\d{2}\s*\))?(는|가|를|와|로)?", re.IGNORECASE)
_PARTICLE = {"는": "은", "가": "이", "를": "을", "와": "과", "로": "으로"}
# 미 연방기관 근거는 CISA KEV 뿐이다 — CISA KEV 가 아닌 행에서 '연방' 을 말하면 근거를 섞은 것이다(실측 2026-12-09: VulnCheck KEV 만
# 있는 행에 '미 연방기관 취약점 카탈로그(VulnCheck KEV)에 등재' · '미 연방기관 대응 기한에 등재'). VulnCheck KEV 행의 '미 연방기관
# 목록 · 카탈로그 · 대응 기한' 은 'VulnCheck KEV' 로 바로잡고, 날짜를 달았거나 그래도 '연방' 이 남은 문장은 뺀다.
_FEDERAL = re.compile(r"연방")
_FEDERAL_LIST = re.compile(r"미(?:국)?\s*연방\s*(?:정부\s*)?기관(?:의)?\s*(?:(?:취약점\s*)?(?:카탈로그|목록)|대응\s*기한)"
                           r"(?:\s*\(\s*VulnCheck\s*KEV\s*\))?")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")
# CVSS 지표 약어(AV:N · PR:L · UI:R · C:H/I:H/A:H · CVSS 4.0 의 UI:P 등)는 글에 쓰지 않는다 — 읽는 사람에게는 암호다.
# 2026-12-09 운영: 우회책 안내를 벡터 약어별로 적자 대응 방안에 '사용자 상호작용(UI:R)' 이 나왔고(반영 뒤 18건 중 6, 1건은 실제
# 벡터와 다름), 예전 분석에도 '네트워크(AV:N)를 통해' 꼴이 702건 있었다. 지워도 문장이 깨지지 않는 꼴만 지운다 —
# 괄호 속 약어는 괄호째, '약어(설명)' 은 설명만, 'CVSS 약어 지표' 는 'CVSS 지표'. 조사가 바로 붙은 맨 약어는 그대로 둔다.
# 설명과 섞인 괄호('(CWE-862 및 C:H)' · '(기밀성 높음, CVSS C:H)' · '(PR:L 조건)')는 쉼표 항목마다 본다 — 약어를 지우고 남은 것이
# 이음말 · 'CVSS' · '조건' 같은 빈말뿐이면 항목째 빼고, 끝에 남은 이음말은 떼어 낸다. 지운 자리 밖은 바꾸지 않는다 — 링크(NVD ·
# FIRST 계산기 주소에 벡터가 들어 있다, 운영 근거 링크 15개) · 줄바꿈(줄마다 따로 본다) · 다른 곳의 띄어쓰기('조작된 .m3u').
# 앞뒤 경계는 '영문 · 숫자가 아님' — \b 는 한글 조사 앞을 경계로 보지 않아 'A:H를' 의 A:H 를 놓친다.
_CVSS_ONE = (r"(?<![A-Za-z0-9])(?:(?:[CIA]/){1,2}[CIA]|AV|AC|PR|UI|Au|RL|RC|S|C|I|A|E):[A-Z](?![A-Za-z0-9])")
_CVSS_GROUP = _CVSS_ONE + r"(?:\s*(?:/|,|및)\s*" + _CVSS_ONE + r")*"
_CVSS_NAME = r"CVSS(?:[:\s]*v?\d\.\d)?"
_CVSS_NOUN = r"(?:지표|항목|값|기준|조건|점수|기반)"
_CVSS_ANY = re.compile(_CVSS_GROUP)
_CVSS_PAREN = re.compile(r"\s*\(\s*(?:" + _CVSS_NAME + r"\s*[:/]?\s*)?" + _CVSS_GROUP + r"\s*\)")
_CVSS_EXPLAINED = re.compile(_CVSS_GROUP + r"\s*\((?!\s*T\d{4})([^()]*)\)")
_CVSS_AFTER_NAME = re.compile(_CVSS_NAME + r"(?:\s*[:/]\s*|\s+)" + _CVSS_GROUP)
_CVSS_BEFORE_NOUN = re.compile(_CVSS_GROUP + r"(?=\s*" + _CVSS_NOUN + r")")
_CVSS_LEFTOVER = re.compile(r"\s*(?:(?:" + _CVSS_NAME + r"|및|또는|그리고|and|or|예|등|벡터|지표|항목|값|기준|조건|점수|기반)"
                            r"\s*(?:[:/]\s*)?)*")
_JOINER_AT_EDGE = re.compile(r"^(?:및|또는|그리고|and|or)\s+|\s+(?:및|또는|그리고|and|or)$")
_ITEM_SPLIT = re.compile(r"(?<!\d),|,(?!\d)")
_PARENS = re.compile(r"([ \t]*)\(([^()]*)\)")
_LINK = re.compile(r"https?://[^\s()<>]+")
_LINK_MARK = re.compile(r"\x00(\d+)\x00")
# CISA SSVC 판정 값은 근거 줄에서 한국어로 준다(analyzer.facts_of). 예전 근거 줄('CISA SSVC Exploitation: active',
# 'Exploitation=active, Automatable=yes, Technical Impact=total')의 영어 값을 옮긴 꼴은 한국어로 바꾼다 — 2026-12-10 운영 분석에
# '…진행 중(active)' 79곳 · 'Exploitation: active' 88곳 · 'Exploitation=active' 8곳 · '판정 … active 상태' 41곳이 있었다.
SSVC_KO = {"ssvc_exploitation": ("Exploitation", {"active": "악용 진행 중", "poc": "PoC 공개", "none": "악용 확인 안 됨"}),
           "ssvc_automatable": ("Automatable", {"yes": "자동화 가능", "no": "자동화 어려움"}),
           "ssvc_technical_impact": ("Technical Impact", {"total": "기술적 영향 전면", "partial": "기술적 영향 부분"})}
_SSVC_WORDS = {label.lower(): values for label, values in SSVC_KO.values()}
_SSVC_PAIR = re.compile(r"(?<![A-Za-z])(Exploitation|Automatable|Technical Impact)(?:\s*[:=]\s*|(?:이|은|가|는)?\s+)"
                        r"(active|poc|none|yes|no|total|partial)(?![A-Za-z])(으로|로|가|를|는|와)?", re.I)
_SSVC_BARE = re.compile(r"(SSVC[^.\n]{0,15}?)(?<![A-Za-z])active(?![A-Za-z])(으로|로)?(?=\s*(?:상태|판정))")
_SSVC_ACTIVE_KO = re.compile(r"(?<![A-Za-z])active\s*\(악용\s*진행\s*중\)(으로|로|가|를|는|와)?")
_SSVC_GLOSS = re.compile(r"(?:(?<=[가-힣])|(?<=SSVC)|(?<=Exploitation))\s?\((?:active|total|partial)\)")
_DUE_SET_BY = re.compile(r"\s*까지\s*(?:미\s*연방기관\s*)?(?:대응\s*)?기한\s*(?:내에|안에|에\s*맞춰)\s*(?:즉시\s*)?")
# 이미 지난 CISA KEV 기한을 '기한인 2022-05-03까지 조치' 처럼 앞으로 할 일로 적은 꼴 — KEV 는 대부분 예전 등재라 기한이 지났다
# (2026-12-10 운영: KEV 분석 1,473 중 1,469, 그 꼴 233곳). 날짜에 따라 달라지므로 export 때마다 오늘과 견준다.
# '이내에' 도 '까지' 와 같은 할 일 꼴. '…이전부터 권고된 조치' 의 '이전' 은 기한이 아니다 — 뒤가 '부터' 면 두지 않는다
# (2026-12-10 운영: '기한(2022-04-21) 이전부터' 를 바꿔 '…지났으므로 즉시 부터' 로 깨뜨린 것 1).
_DUE_UNTIL = r"(?:까지|이전까지|전까지|이전에|전에|내에|안에|이내에|이내|이전|전)(?![로가는도의후부])"
_DUE_TAIL = (r"(?:\s*(?:및|또는(?:\s*(?:즉시|가능한\s*(?:한\s*)?(?:가장\s*)?빠른\s*시일\s*(?:내에|안에)|가능한\s*(?:한\s*)?빨리|"
             r"가급적\s*(?:빠르게|빨리|신속히)|최대한\s*(?:빠르게|빨리)))?))?")
# 지난 기한을 지킬 대상 · 서두를 까닭으로 적은 꼴 — '기한(2022-06-22)을 준수하십시오' · '기한인 2022-03-24에 따라 긴급히 대응' ·
# '…에 맞춰' · '…에 유의하여' · '…을 참고하여 신속히 조치' · '기한은 2022-04-18이므로 긴급한 조치가 필요' (2026-12-10 운영 08:07:
# 지난 기한이 나오는 882곳 중 45 — 준수 24 · 참고 6 · 이므로 6 · 따라 3 · 맞춰 3 · 유의 1 · 이내 1 · '즉시 부터' 1. 'A 및 기한을
# 참고하여' 1 은 둔다).
# 사실로 적은 꼴은 둔다 — '기한은 …이다' · '(기한: …)' · '…까지 기한이 지정' · '기한이 …인' · '기한은 …(까지)로 긴급한 대응이 요구된다'.
_DUE_NAME = r"기한(?:인|은|이)?\s*\(?{d}\)?"
_DUE_OBEY = r"\s*(?:[을를]\s*)?준수(?:(?P<so>하여(?!야)\s*,?\s*)|(?P<verb>(?=[하해함할한합했]))|(?P<obj>\s*[를을]\s*))?"
_DUE_FOLLOW = r"\s*에\s*(?:따라|맞춰|맞추어|맞게|유의하여|유의해)\s*"
_DUE_REFER = r"\s*[을를]\s*참고(?:하여|해)\s*"
_DUE_AMONG = re.compile(r"(?:^|\s)및\s+(?:\S+\s+){0,4}$")
# '…지났으므로 즉시 긴급히 …' 처럼 '즉시' 와 서두르는 말이 겹치면 '즉시' 를 뺀다
_DUE_URGENT = re.compile(r"(이미 지났(?:으므로|고)) 즉시 (?=(?:매우\s*)?(?:긴급|신속|즉각|시급|빠르|빠른|조속|서둘러|최대한|가능한\s*(?:한\s*)?빨리))")


def _since(s: str, i: int) -> str:
    """'확인되었으므로, 기한(…)이 이미 지났으므로' 처럼 한 문장에 '므로' 가 겹치면 '지났고' 로 잇는다."""
    start = max(s.rfind(". ", 0, i), s.rfind("\n", 0, i)) + 1
    return "고" if "므로" in s[start:i] else "으므로"
# 악용 근거가 있으면 침해 점검 항목을 둔다 — 모델이 대응 방안 3개를 업데이트 · 우회책으로 채우고 빼는 일이 있다(2026-12-10 운영:
# VulnCheck KEV 새 알림 9건 중 2건). 판별: 침해를 뜻하는 말과 점검을 뜻하는 말이 함께 있는 항목.
_COMPROMISE_WORD = re.compile(r"침해|징후|흔적|IoC|손상\s*여부|이상\s*(?:행위|활동|징후)|"
                              r"비정상적인?\s*(?:로그|계정|프로세스|활동|접근|파일|트래픽|재부팅)|악용\s*(?:여부|시도)", re.I)
_CHECK_WORD = re.compile(r"점검|확인|조사|탐색|검토|모니터링|분석|살펴|감사")
COMPROMISE_CHECK = "노출된 시스템의 로그, 예기치 않은 계정, 파일 또는 프로세스를 점검해 침해 흔적이 있는지 확인한다."
# 탐지 룰을 배포 · 확인하라는 항목 — 13차부터 대응 방안('지금 할 일')이 아니라 탐지 방법 칸에 둔다. 모델이 예전처럼 대응 방안에
# 넣으면 옮긴다. 'WAF · IPS 에서 공격 경로를 막는다' 같은 우회책은 룰 · 엔진 이름이 없어 대응 방안에 남는다.
# SIEM 분석 룰(14차) — Sentinel · SecOps · KQL · EQL 은 이름만으로, Elastic 은 제품(Elastic Stack 업데이트 같은 우회책)과 갈라 룰을
# 뜻하는 말이 뒤따를 때만 본다.
_RULE_ITEM = re.compile(r"탐지\s*(?:룰|규칙)|시그니처|signature|(?<![A-Za-z])(?:Snort|Suricata|Sigma|YARA|Splunk|CrowdSec|SID"
                        r"|Sentinel|SecOps|KQL|EQL)(?![A-Za-z])"
                        r"|(?<![A-Za-z])Elastic\s*(?:Security|SIEM|탐지|룰|규칙|rule)", re.I)
_SID_REF = re.compile(r"(?<![A-Za-z])sid\s*[:#]?\s*(\d{3,})", re.I)
# 분석은 사이트 상세 화면에만 보인다 — AI 분석 칸은 맨 아래, 탐지 룰은 위쪽 위협 신호의 '탐지 룰' 칸(화면 안내 "위 '조치' 칸" 과 같은 꼴).
DETECTION_RULES = "위 '탐지 룰' 칸의 공개 탐지 룰을 보안 장비에 등록하고 탐지되는지 확인한다."
# 지원 종료(EOL) — 근거(제품 수명주기 줄, 설명의 'no longer supported' 같은 말)에 없으면 그렇게 적은 항목을 뺀다(13차). 수명주기 줄이
# 지원 종료라고 하면 대응 방안에 지원되는 판으로 옮기는 항목을 둔다. 수명주기 줄은 lifecycle_facts.format_lines 가 쓰는 꼴이다.
# 2026-12-12 운영 분석(판 8 이하): 대응 항목 44,775 중 지원 종료를 말한 행 50 — 모두 지원 종료 뜻이었다('TLS 지원 중단' 같은 오탐 0).
# 근거 말은 그 50행의 원문 설명에서 모았다 — 'no longer supported' · 'discontinued' · 'made defunct' · 'unsupported by the vendor since' ·
# 'has not been supported since' · 'end of service date' · VulDB 의 '** UNSUPPORTED WHEN ASSIGNED **'. 근거가 없던 9행은 Flash Player ·
# IE 6/7 · Windows XP 처럼 모델이 아는 사실을 적은 것(8)과 '지원 종료 제품이면' 조건문(1)이었다 — 근거 칸에 없으면 뺀다(규칙 1과 같다).
_EOL_WORD = re.compile(r"지원(?:이|이\s*이미)?\s*(?:종료|중단|끝난|끝나)|(?<![A-Za-z])EOL(?![A-Za-z])|end[- ]of[- ](?:life|support|service)"
                       r"|단종|수명\s*종료", re.I)
_EOL_FACT = re.compile(r"지원 종료\(EOL|(?<![A-Za-z])EOL(?![A-Za-z])|end[- ]of[- ](?:life|support|service)"
                       r"|no longer (?:supported|maintained|available|developed|updated)|not (?:been )?supported (?:since|by|anymore)"
                       r"|unsupported (?:by|since|when assigned|versions?|products?|releases?)|discontinued|defunct|out of support", re.I)
_LIFECYCLE_EOL = re.compile(r"^- [^\n]+: 지원 종료\(EOL", re.M)
EOL_MIGRATE = "지원이 끝난 판(EOL)은 보안 업데이트가 더 나오지 않으므로, 아직 지원되는 판으로 옮긴다."
_RULES_SECTION = re.compile(r"^\[Public detection rules found\]\n((?:- [^\n]*\n?)+)", re.M)

_table: Optional[Dict] = None
_lock = threading.Lock()


class AttackTable:
    """data/attack_techniques.json — 번호 · 이름 · 전술."""

    def __init__(self, data: Dict):
        self.version = str(data.get("version") or "")
        self.tactics: Dict[str, str] = dict(data.get("tactics") or {})
        self.techniques: Dict[str, Dict] = dict(data.get("techniques") or {})
        self.replaced: Dict[str, str] = dict(data.get("replaced") or {})
        self.retired = frozenset(data.get("retired") or [])
        self._by_name = {name.lower(): short for short, name in self.tactics.items()}

    def display_name(self, tid: str) -> str:
        """하위 기법은 'Command and Scripting Interpreter: PowerShell' 처럼 상위 기법 이름을 붙인다(attack.mitre.org 표기)."""
        name = self.techniques[tid]["name"]
        parent = tid.split(".")[0]
        if parent != tid and parent in self.techniques:
            return f"{self.techniques[parent]['name']}: {name}"
        return name

    def tactic_of(self, label: str) -> Tuple[str, ...]:
        """전술 이름(영문 공식 이름 · shortname · 한국어 · 예전 이름) → 전술 shortname. 모르면 ()."""
        text = _SPACES.sub(" ", str(label or "").replace("*", "").replace("_", " ")).strip()
        if not text:
            return ()
        found = self._one(text)
        if found:
            return found
        inner = re.findall(r"\(([^()]+)\)", text)
        outer = re.sub(r"\([^()]*\)", " ", text).strip()
        for part in inner + [outer]:
            found = self._one(part.strip())
            if found:
                return found
        return ()

    def _one(self, text: str) -> Tuple[str, ...]:
        low = text.lower().strip(" .:-–")
        if low in self._by_name:
            return (self._by_name[low],)
        if low.replace(" ", "-") in self.tactics:
            return (low.replace(" ", "-"),)
        if low in _TACTIC_ALIAS:
            return tuple(t for t in _TACTIC_ALIAS[low] if t in self.tactics)
        flat = low.replace(" ", "")
        for short, ko in TACTIC_KO.items():
            if ko.replace(" ", "") == flat and short in self.tactics:
                return (short,)
        for alias, shorts in _TACTIC_ALIAS.items():
            if alias.replace(" ", "") == flat:
                return tuple(t for t in shorts if t in self.tactics)
        return ()


def table() -> Optional[AttackTable]:
    """ATT&CK 표 — 읽지 못하면 None(검증 없이 저장하지 않도록 부르는 쪽이 분석을 만들지 않는다)."""
    global _table
    if _table is not None:
        return _table
    with _lock:
        if _table is None:
            try:
                with open(ATTACK_PATH, encoding="utf-8") as f:
                    data = json.load(f)
                t = AttackTable(data)
                if not t.techniques or not t.tactics:
                    raise ValueError("기법 · 전술이 비었다")
                _table = t
            except (OSError, ValueError) as e:
                logger.error(f"ATT&CK 표를 읽지 못했다({ATTACK_PATH}): {e}")
                return None
    return _table


def tactic_label(t: AttackTable, shorts: Iterable[str]) -> str:
    shorts = [s for s in shorts if s in t.tactics]
    return " · ".join(f"{TACTIC_KO.get(s, s)}({t.tactics[s]})" for s in shorts)


def _clean(value, cap: int = 600) -> str:
    text = _SPACES.sub(" ", str(value or "")).strip()
    return text[:cap].rstrip() if len(text) > cap else text


def check_steps(steps, t: AttackTable, stats: Counter) -> List[Dict]:
    """모델이 낸 공격 단계 → [{label, text, technique, inferred}] (최대 MAX_STEPS)."""
    out: List[Dict] = []
    for step in steps if isinstance(steps, list) else []:
        if len(out) >= MAX_STEPS:
            stats["단계 넘침"] += 1
            continue
        if not isinstance(step, dict):
            stats["단계 깨짐"] += 1
            continue
        text = _clean(step.get("description"), _MAX_STEP_TEXT)
        fixed = korean_terms(text)
        if fixed != text:
            stats["영어 문구 바꿈"] += 1
            text = fixed
        inferred = bool(step.get("inferred")) or _INFERRED in text
        text = _clean(text.replace(_INFERRED, " ")).rstrip(" .")
        if not text:
            stats["단계 깨짐"] += 1
            continue
        raw_tactic = _clean(step.get("tactic"), 60)
        tactics = t.tactic_of(raw_tactic)
        tid = _resolve(step.get("technique"), t, stats)
        if tid and not tactics:
            stats["지움: 모르는 전술"] += 1
            tid = ""
        elif tid and not set(t.techniques[tid]["tactics"]) & set(tactics):
            stats["지움: 전술 어긋남"] += 1
            tid = ""
        elif tid and "impact" in tactics and "impact" in t.techniques[tid]["tactics"] and not impact_fits(tid, text):
            stats["지움: 설명과 안 맞는 영향 기법"] += 1
            tid = ""
        if tid:
            stats["기법"] += 1
            given = _clean(step.get("technique_name"), 120).lower()
            if given and given not in (t.techniques[tid]["name"].lower(), t.display_name(tid).lower()):
                stats["이름 고침"] += 1
            tactics = tuple(s for s in tactics if s in t.techniques[tid]["tactics"])
        label = tactic_label(t, tactics) or raw_tactic
        if not label:
            stats["단계 깨짐"] += 1
            continue
        out.append({"label": label, "text": text, "technique": tid, "inferred": inferred})
    stats["단계"] += len(out)
    return out


def impact_fits(tid: str, text: str) -> bool:
    """영향 기법이면 단계 설명이 그 효과를 말하는가 — 'CIA 세 낱말' 묶음은 빼고 본다. 말 목록에 없는 기법은 True."""
    hint = _IMPACT_HINTS.get(tid.split(".")[0])
    return hint is None or bool(hint.search(_CIA_TRIAD.sub(" ", text)))


def no_federal(text: str, state: Dict) -> str:
    """CISA KEV 가 아닌 행 — 미 연방기관 목록 · 대응 기한이라고 적은 것을 바로잡는다(VulnCheck KEV 면 그 이름으로, 아니면 문장을 뺀다)."""
    if state.get("is_kev") or not _FEDERAL.search(text):
        return text
    kept = []
    for sentence in _SENTENCE_END.split(text):
        if _FEDERAL.search(sentence):
            if state.get("is_vulncheck_kev") and not _DATE.search(sentence):
                sentence = _FEDERAL_LIST.sub("VulnCheck KEV", sentence)
            if _FEDERAL.search(sentence):
                continue
        kept.append(sentence)
    return " ".join(kept).strip()


def no_cvss_codes(text: str) -> str:
    """CVSS 지표 약어를 지운다 — 문장이 깨지지 않는 꼴만(괄호 속 · '약어(설명)' · 'CVSS 약어 지표' · '약어 지표'). 링크 · 줄바꿈은 그대로."""
    if not _CVSS_ANY.search(text):
        return text
    if "\n" in text:
        return "\n".join(no_cvss_codes(line) for line in text.split("\n"))
    links: List[str] = []

    def hold(m):
        link = m.group(0).rstrip(".,;:!?")
        links.append(link)
        return f"\x00{len(links) - 1}\x00" + m.group(0)[len(link):]

    held = _LINK.sub(hold, text)
    if not _CVSS_ANY.search(held):
        return text
    held = _CVSS_PAREN.sub("", held)
    held = _CVSS_EXPLAINED.sub(lambda m: m.group(1), held)

    def inside(m):
        body = m.group(2)
        if not _CVSS_ANY.search(body):
            return m.group(0)
        kept = []
        for item in _ITEM_SPLIT.split(body):
            if _CVSS_ANY.search(item):
                item = _CVSS_BEFORE_NOUN.sub("CVSS", _CVSS_AFTER_NAME.sub("CVSS", item))
                item = re.sub(r"\s{2,}", " ", _CVSS_ANY.sub("", item)).strip(" ,/:;")
                item = _JOINER_AT_EDGE.sub("", item)
                if _CVSS_LEFTOVER.fullmatch(item):
                    continue
            if item.strip():
                kept.append(item.strip())
        return f"{m.group(1)}({', '.join(kept)})" if kept else ""

    held = _PARENS.sub(inside, held)
    held = _CVSS_AFTER_NAME.sub("CVSS", held)
    held = _CVSS_BEFORE_NOUN.sub("CVSS", held)
    held = re.sub(r"CVSS\s+CVSS", "CVSS", held)
    held = re.sub(r"[ \t]{2,}", " ", held)
    out = _LINK_MARK.sub(lambda m: links[int(m.group(1))], held)
    return out.strip(" \t") if out != text else text


def korean_terms(text: str) -> str:
    """근거의 영어 문구가 남았으면 한국어로 — 'U.S. federal remediation due date' → '미 연방기관 대응 기한'."""
    return _EN_DUE_DATE.sub(lambda m: "미 연방기관 대응 기한" + (m.group(1) or "") + _PARTICLE.get(m.group(2) or "", ""), text)


def _josa(word: str, particle: str) -> str:
    """앞말의 받침에 맞춘 조사 — 로/으로 · 가/이 · 를/을 · 는/은 · 와/과."""
    if not particle:
        return ""
    last = word[-1:]
    if not ("가" <= last <= "힣"):
        return particle
    jong = (ord(last) - 0xAC00) % 28
    if particle in ("로", "으로"):
        return "로" if jong in (0, 8) else "으로"
    no, yes = {"가": ("가", "이"), "를": ("를", "을"), "는": ("는", "은"), "와": ("와", "과")}.get(particle, (particle, particle))
    return yes if jong else no


def no_ssvc_english(text: str) -> str:
    """예전 근거 줄의 SSVC 영어 값을 옮긴 꼴을 한국어로 — 'CISA SSVC Exploitation: active 판정' → 'CISA SSVC 악용 진행 중 판정',
    'Exploitation=active로' → '악용 진행 중으로', '판정에서 active 상태로' → '판정에서 악용 진행 중 상태로', '진행 중(active)' → '진행 중'."""
    if not re.search(r"active|Exploitation|Automatable|Technical Impact|\((?:total|partial)\)", text, re.I):
        return text

    def pair(m):
        word = _SSVC_WORDS[re.sub(r"\s+", " ", m.group(1)).lower()].get(m.group(2).lower())
        return word + _josa(word, m.group(3) or "") if word else m.group(0)

    text = _SSVC_ACTIVE_KO.sub(lambda m: "악용 진행 중" + _josa("악용 진행 중", m.group(1) or ""), text)
    text = _SSVC_PAIR.sub(pair, text)
    text = re.sub(r"SSVC\s+Exploitation\s+판정", "SSVC 판정", text)
    text = _SSVC_BARE.sub(lambda m: m.group(1) + "악용 진행 중" + _josa("악용 진행 중", m.group(2) or ""), text)
    text = text.replace("악용 진행 중 (악용 진행 중)", "악용 진행 중")
    text = _SSVC_GLOSS.sub("", text)
    return re.sub(r"SSVC\s+Exploitation(?![A-Za-z]|\s*[:=(])", "SSVC", text)


def past_due(text: str, due, today) -> str:
    """이미 지난 CISA KEV 기한을 앞으로 할 일 · 지킬 대상으로 적은 꼴 — '기한인 2022-05-03까지 조치' → '기한(2022-05-03)이 이미
    지났으므로 즉시 조치', '기한(2022-06-22)을 준수하십시오' → '…이 이미 지났으므로 즉시 조치하십시오', '…에 따라 긴급히 대응' →
    '…이 이미 지났으므로 긴급히 대응'. '…까지 미 연방기관 대응 기한이 지정되었다' · '기한은 …까지로' 처럼 기한을 사실로 적은
    문장은 그대로 둔다."""
    due = str(due or "").strip()
    if not due or not today or due >= str(today) or due not in text:
        return text
    d = re.escape(due)
    name = _DUE_NAME.format(d=d)

    def as_past(label):
        def sub(m):
            nxt = m.string[m.end():m.end() + 1]
            if not nxt or nxt in ".,)]·;":
                return f"{label}({due})이 이미 지났다"
            return f"{label}({due})이 이미 지났{_since(m.string, m.start())} 즉시 "
        return sub

    def obey(m):
        since = f"기한({due})이 이미 지났{_since(m.string, m.start())} 즉시 "
        if m.group("so") is not None:
            return since
        if m.group("verb") is not None:
            return since + "조치"
        if m.group("obj") is not None:
            return since + "조치를 "
        nxt = m.string[m.end():m.end() + 1]
        return f"기한({due})이 이미 지났다" if not nxt or nxt in ".,)]·;" else m.group(0)

    def refer(m):
        # '제조사 권고문 및 CISA KEV 대응 기한(…)을 참고하여' — 기한이 여럿 가운데 하나면 둔다
        if _DUE_AMONG.search(m.string[max(0, m.start() - 40):m.start()]):
            return m.group(0)
        return as_past("기한")(m)

    text = re.sub(name + r"\s*" + _DUE_UNTIL + _DUE_TAIL + r"\s*(?:즉시\s*)?", as_past("기한"), text)
    # '2026-03-26까지 미 연방기관 대응 기한 내에 조치' · '…기한에 맞춰 조치' — 날짜 뒤에 '기한' 이 오지만 할 일로 적은 꼴
    text = re.sub(r"(?<![(\d-])" + d + _DUE_SET_BY.pattern, as_past("미 연방기관 대응 기한"), text)
    text = re.sub(r"(?<![(\d-])" + d + r"\s*" + _DUE_UNTIL + r"(?![^.\n]{0,15}기한)" + _DUE_TAIL + r"\s*(?:즉시\s*)?",
                  as_past("미 연방기관 대응 기한"), text)
    text = re.sub(name + _DUE_OBEY, obey, text)
    text = re.sub(name + _DUE_FOLLOW, as_past("기한"), text)
    text = re.sub(name + _DUE_REFER, refer, text)
    text = re.sub(r"(?<![(\d-])" + d + r"의\s*(?:미\s*연방기관\s*)?(?:대응\s*)?기한\s*[을를]\s*참고(?:하여|해)\s*",
                  as_past("미 연방기관 대응 기한"), text)
    text = re.sub(r"기한(?:은|이)\s*\(?" + d + r"\)?\s*이므로\s*", as_past("기한"), text)
    # 앞 판이 '…이전부터' 를 바꿔 저장한 '…지났으므로 즉시 부터' 를 되돌린다
    text = text.replace("이미 지났으므로 즉시 부터 ", "이미 지났으므로 즉시 ")
    return _DUE_URGENT.sub(r"\1 ", text)


def is_compromise_check(item: str) -> bool:
    """침해 점검 항목인가 — 침해를 뜻하는 말(침해 · 징후 · 흔적 · IoC …)과 점검을 뜻하는 말(점검 · 확인 · 조사 …)이 함께 있다."""
    return bool(_COMPROMISE_WORD.search(item) and _CHECK_WORD.search(item))


def tidy_text(text: str, state: Dict, today, stats: Counter) -> str:
    """글 하나에 지금 정리 규칙을 차례로 건다 — 새 분석(finalize)과 저장된 분석(tidy_stored, export)이 같이 쓴다.
    바뀐 규칙은 stats 에 센다. 여러 번 걸어도 결과가 같다."""
    rules = (("영어 문구 바꿈", korean_terms),
             ("미 연방기관 표현 고침(CISA KEV 아님)", lambda x: no_federal(x, state)),
             ("CVSS 약어 지움", no_cvss_codes),
             ("SSVC 영어 값 바꿈", no_ssvc_english),
             ("지난 KEV 기한 고침", lambda x: past_due(x, state.get("kev_due_date"), today)))
    for name, rule in rules:
        fixed = rule(text)
        if fixed != text:
            stats[name] += 1
            text = fixed
    return text


_LINE_HEAD = re.compile(r"^(\*\*[^*\n]+\*\*\s*[–-]\s*)(.*)$")
_LINE_TAIL = re.compile(r"^(.*?)((?: \(T\d{4}(?:\.\d{3})?: [^()\n]*\))?\.?(?: \[추정\])?)$")
_EXPLOITATION_HEAD = "**실제 악용**"


def _as_sentence(text: str) -> str:
    """악용 현황 글 끝을 마침표 하나로 — 예전 시나리오 악용 줄(compose)과 같은 꼴. 글이 없으면 ''."""
    text = text.strip().rstrip(" .")
    return f"{text}." if text else ""


def _exploitation_out_of_scenario(out: Dict, stats: Counter) -> None:
    """13차 앞 분석(판 2~8) — 시나리오의 '**실제 악용** – …' 줄을 악용 현황 칸(exploitation)으로 옮긴다. 모델을 다시 부르지 않는다.
    화면은 이 칸을 AI 분석 칸의 맨 위에 보인다. 이미 칸이 있으면(판 9) 그대로 둔다."""
    scenario = out.get("scenario")
    if out.get("exploitation") or not isinstance(scenario, str) or _EXPLOITATION_HEAD not in scenario:
        return
    lines = scenario.split("\n")
    for i, line in enumerate(lines):
        m = _LINE_HEAD.match(line)
        if m and m.group(1).startswith(_EXPLOITATION_HEAD):
            del lines[i]
            out["scenario"] = "\n".join(lines)
            out["exploitation"] = m.group(2).strip()
            stats["악용 줄 칸으로 옮김"] += 1
            return


def tidy_stored(analysis: Dict, state: Dict, today) -> Tuple[Dict, Counter]:
    """저장된 분석(export 할 칸)에 지금 정리 규칙을 건다 — 모델 호출 없이, export 때마다. 13차 앞 분석은 시나리오의 악용 줄을
    악용 현황 칸으로 먼저 옮긴다. 시나리오는 줄마다 보고 '**전술** – ' 머리와 '(기법 번호: 이름). [추정]' 꼬리는 그대로 둔다.
    글이 다 빠진 단계 줄 · 항목(대응 방안 · 노출 확인 · 탐지 방법)은 빼고, 악용 현황이 비면 근거로 채운다.
    바뀐 것이 없으면 받은 dict 를 그대로 돌려준다."""
    stats: Counter = Counter()
    out = dict(analysis)
    _exploitation_out_of_scenario(out, stats)
    for key in ("root_cause", "impact"):
        if isinstance(out.get(key), str) and out[key]:
            out[key] = tidy_text(out[key], state, today, stats)
    if isinstance(out.get("exploitation"), str):
        fixed = tidy_text(out["exploitation"], state, today, stats) if out["exploitation"] else ""
        if not fixed.strip(" ."):
            # 글이 다 빠진 악용 현황은 근거로 채운다(근거가 없으면 칸을 뺀다) — 예전 시나리오 악용 줄과 같은 규칙
            fixed = _as_sentence(exploitation_fallback(state)) if exploitation_evidence(state) else ""
        if fixed:
            out["exploitation"] = fixed
        else:
            del out["exploitation"]
    for key in ("mitigation", "exposure", "detection"):
        if isinstance(out.get(key), list):
            items = [tidy_text(m, state, today, stats) if isinstance(m, str) else m for m in out[key]]
            out[key] = [m for m in items if m]
    if isinstance(out.get("scenario"), str) and out["scenario"]:
        lines = []
        for line in out["scenario"].split("\n"):
            head_m = _LINE_HEAD.match(line)
            if not head_m:
                fixed = tidy_text(line, state, today, stats) if line.strip() else line
                if fixed.strip() or not line.strip():
                    lines.append(fixed)
                continue
            head, rest = head_m.groups()
            body, tail = _LINE_TAIL.match(rest).groups()
            fixed = tidy_text(body, state, today, stats)
            if fixed != body:
                # 지운 자리 밖의 문장부호는 그대로 — 지금 꼴은 글 끝에 마침표가 없고('설명 (T1190: 이름).'), 예전 꼴에는 있다
                # ('설명. (T1190: 이름). [추정]'). 정리하다 생긴 끝 마침표만 떼고, 원래 있던 것은 남긴다.
                fixed = fixed.rstrip(" .")
                if fixed and body.rstrip().endswith("."):
                    fixed += "."
            if not fixed:
                continue
            lines.append(f"{head}{fixed}{tail}")
        out["scenario"] = "\n".join(lines)
    return (out if stats else analysis), stats


def _resolve(raw, t: AttackTable, stats: Counter) -> str:
    """모델이 적은 기법 번호 → 표에 살아 있는 번호(대체된 번호는 대체 번호). 쓸 수 없으면 ''."""
    m = _ID.search(str(raw or "").upper())
    if not m:
        return ""
    tid = m.group(0)
    if tid in t.techniques:
        return tid
    if tid in t.replaced and t.replaced[tid] in t.techniques:
        stats["대체 번호로"] += 1
        return t.replaced[tid]
    stats["지움: 폐기 번호" if tid in t.retired else "지움: 없는 번호"] += 1
    return ""


def compose_scenario(steps: List[Dict], t: AttackTable) -> str:
    """화면이 보여 주던 모양 그대로 — 머리줄, 단계마다 '**전술** – 설명 (번호: 공식 이름). [추정]'.
    악용 현황은 13차부터 시나리오 줄이 아니라 따로 칸이다(exploitation)."""
    lines = ["MITRE ATT&CK 기반 공격 흐름:"]
    for s in steps:
        tail = f" ({s['technique']}: {t.display_name(s['technique'])})" if s["technique"] else ""
        mark = f" {_INFERRED}" if s["inferred"] else ""
        lines.append(f"**{s['label']}** – {s['text']}{tail}.{mark}")
    return "\n".join(lines)


def _versions(text: str) -> List[str]:
    """글 안의 버전 숫자(링크 안 · 퍼센트 · 점수는 빼고)."""
    plain = _URL.sub(" ", text)
    found = []
    for m in _VERSION.finditer(plain):
        token = m.group(0)
        after = plain[m.end():m.end() + 1]
        if after == "%":
            continue
        core = token.lstrip("vV")
        dotted = core.split("-")[0].split("+")[0].split("~")[0]
        if dotted.count(".") >= 2 or token[:1] in "vV":
            found.append(core)
            continue
        near = plain[max(0, m.start() - 12):m.end() + 12]
        if _VERSION_WORDS.search(near) and not re.search(r"CVSS|EPSS", near, re.IGNORECASE):
            found.append(core)
    return found


def _mentions(known: str, version: str) -> bool:
    """입력 글에 그 버전이 온전히 있는가 — '8.1' 은 '8.1.3' 의 앞부분이라 있는 것으로 치지 않는다('2.4.62' 는 '2.4.62-1' 에 있다).
    버전대 '3.3.x' 는 3.3 으로 시작하는 판이 있으면, 범위 '1.0~1.5' · '1.0-1.5' 는 양 끝이 모두 있으면 있는 것으로 본다."""
    if version[-2:] in (".x", ".*"):
        return re.search(rf"(?<![0-9.]){re.escape(version[:-2])}\.(?:[0-9]|x|\*)", known) is not None
    if re.search(rf"(?<![0-9.]){re.escape(version)}(?![0-9]|\.[0-9])", known):
        return True
    ends = [p for p in re.split(r"[~-]", version) if _PLAIN_VERSION.fullmatch(p)]
    return len(ends) >= 2 and all(_mentions(known, p) for p in ends)


def shorten(text: str, cap: int) -> str:
    """cap 보다 길면 cap 안의 마지막 빈칸에서 자르고 '…' 를 붙인다 — 링크 · 버전 같은 낱말 가운데서 끊지 않는다.
    빈칸이 너무 앞에만 있으면(한 낱말이 거의 다를 차지하면) 글자로 자른다."""
    if len(text) <= cap:
        return text
    head = text[:cap - 1]
    space = head.rfind(" ")
    if space > cap // 2:
        head = head[:space]
    return head.rstrip(" ,·;:(/") + "…"


def check_items(items, facts: str, stats: Counter, name: str = "대응 방안", limit: int = MAX_MITIGATION) -> List[str]:
    """항목 목록 칸(대응 방안 · 노출 확인 · 탐지 방법) — 입력 데이터에 없는 버전 숫자가 든 항목은 뺀다(글 전체로 본다). 항목은
    MAX_MITIGATION_TEXT 자까지, 같은 항목은 한 번, 최대 limit 개. 목록이 아니면 빈 목록이다."""
    known = facts.lower()
    out: List[str] = []
    for item in items if isinstance(items, list) else []:
        full = _SPACES.sub(" ", str(item or "")).strip()
        if not full:
            continue
        text = shorten(full, MAX_MITIGATION_TEXT)
        if text in out:
            continue
        missing = [v for v in _versions(full) if not _mentions(known, v.lower())]
        if missing:
            stats[f"{name} 지움(없는 버전)"] += 1
            logger.debug(f"  {name}에서 뺌 — 입력에 없는 버전 {missing}: {full[:80]}")
            continue
        if text != full:
            stats[f"{name} 줄임"] += 1
        out.append(text)
    if len(out) > limit:
        stats[f"{name} 넘침"] += len(out) - limit
        out = out[:limit]
    return out


def check_mitigation(items, facts: str, stats: Counter) -> List[str]:
    """대응 방안(화면 '지금 할 일') — check_items 의 대응 방안 꼴."""
    return check_items(items, facts, stats, "대응 방안", MAX_MITIGATION)


def is_rule_item(item: str) -> bool:
    """탐지 룰을 배포 · 확인하라는 항목인가 — '탐지 룰' · 시그니처 · 엔진 이름(Snort · Sigma …) · SID."""
    return bool(_RULE_ITEM.search(item))


def has_rules(facts: str) -> bool:
    """근거에 찾은 공개 탐지 룰이 있는가 — nuclei 점검 템플릿 줄만 있으면 아니다(탐지 룰이 아니다)."""
    m = _RULES_SECTION.search(facts)
    return bool(m) and any(not line[2:].lower().startswith("nuclei") for line in m.group(1).splitlines() if line.strip())


def eol_supported(facts: str) -> bool:
    """근거가 지원 종료를 말하는가 — 제품 수명주기 줄의 지원 종료, 설명의 'no longer supported' · 'end of life' 같은 말."""
    return bool(_EOL_FACT.search(facts))


def lifecycle_eol(facts: str) -> bool:
    """제품 수명주기 줄에 지원 종료(EOL)인 판이 있는가."""
    return bool(_LIFECYCLE_EOL.search(facts))


def _without_unfounded_eol(items: List[str], facts: str, stats: Counter, name: str) -> List[str]:
    """근거가 지원 종료를 말하지 않는데 지원 종료 · EOL 을 적은 항목은 뺀다."""
    if eol_supported(facts):
        return items
    kept = [i for i in items if not _EOL_WORD.search(i)]
    if len(kept) != len(items):
        stats[f"{name} 지움(근거 없는 지원 종료)"] += len(items) - len(kept)
    return kept


def _without_unknown_sids(items: List[str], facts: str, stats: Counter) -> List[str]:
    """근거에 없는 SID 번호를 적은 탐지 항목은 뺀다 — 룰 번호를 지어내면 장비에 없는 룰을 찾게 된다."""
    kept = []
    for item in items:
        if any(sid not in facts for sid in _SID_REF.findall(item)):
            stats["탐지 방법 지움(없는 SID)"] += 1
            continue
        kept.append(item)
    return kept


def _as_items(value) -> list:
    """모델이 목록 대신 글 하나로 낸 칸도 항목 하나로 읽는다."""
    if isinstance(value, list):
        return value
    return [value] if isinstance(value, str) and value.strip() else []


def exploitation_evidence(state: Dict) -> bool:
    return bool(state.get("is_kev") or state.get("is_vulncheck_kev") or state.get("ssvc_exploitation") == "active")


def exploitation_fallback(state: Dict) -> str:
    """모델이 악용 현황을 비워 냈을 때 — 근거만으로 쓴 한 줄."""
    parts = []
    if state.get("is_kev"):
        due = str(state.get("kev_due_date") or "").strip()
        part = "CISA KEV 등재" + (f"(미 연방기관 대응 기한 {due})" if due else "")
        if state.get("is_kev_ransomware"):
            part += " · 랜섬웨어 캠페인 사용 확인"
        parts.append(part)
    if state.get("is_vulncheck_kev"):
        parts.append("VulnCheck KEV 등재")
    if state.get("ssvc_exploitation") == "active":
        parts.append("CISA SSVC 악용 진행 중 판정")
    return " · ".join(parts)


def _today() -> str:
    return datetime.datetime.now(datetime.timezone.utc).date().isoformat()


def finalize(raw: Dict, state: Dict, facts: str, t: AttackTable,
             today: Optional[str] = None) -> Tuple[Optional[Dict], Counter]:
    """모델 답(JSON) → 저장할 분석 {root_cause, scenario, impact, mitigation, (exploitation · exposure · detection)}.
    쓸 만한 단계가 없으면 None. 빈 칸(악용 근거 없음 · 노출 확인 · 탐지 방법을 못 쓴 것)은 두지 않는다."""
    stats: Counter = Counter()
    today = today or _today()

    def tidy(text: str) -> str:
        return tidy_text(text, state, today, stats)

    steps = check_steps(raw.get("attack_steps"), t, stats)
    for s in steps:
        s["text"] = tidy(s["text"]).rstrip(" .")
    steps = [s for s in steps if s["text"]]
    if not steps:
        stats["단계 없음"] += 1
        return None, stats

    exploitation = ""
    if exploitation_evidence(state):
        exploitation = _as_sentence(tidy(_clean(_clean(raw.get("exploitation"), _MAX_EXPLOITATION).replace(_INFERRED, " "))))
        if not exploitation:
            stats["악용 현황 채움"] += 1
            exploitation = _as_sentence(exploitation_fallback(state))
    elif _clean(raw.get("exploitation")):
        stats["악용 현황 뺌(근거 없음)"] += 1
    mitigation = [m for m in (tidy(m) for m in check_mitigation(raw.get("mitigation"), facts, stats)) if m]
    detection = [d for d in (tidy(d) for d in check_items(_as_items(raw.get("detection")), facts, stats,
                                                         "탐지 방법", MAX_DETECTION)) if d]
    exposure = [e for e in (tidy(e) for e in check_items(_as_items(raw.get("exposure")), facts, stats,
                                                        "노출 확인", MAX_EXPOSURE)) if e]
    moved = [m for m in mitigation if is_rule_item(m)]
    if moved:
        stats["탐지 룰 항목 옮김"] += len(moved)
        mitigation = [m for m in mitigation if not is_rule_item(m)]
        detection += [m for m in moved if m not in detection]
    detection = _without_unknown_sids(detection, facts, stats)
    mitigation = _without_unfounded_eol(mitigation, facts, stats, "대응 방안")
    exposure = _without_unfounded_eol(exposure, facts, stats, "노출 확인")
    detection = _without_unfounded_eol(detection, facts, stats, "탐지 방법")
    if exploitation_evidence(state) and not any(is_compromise_check(m) for m in mitigation) \
            and len(mitigation) < MAX_MITIGATION:
        stats["침해 점검 항목 채움"] += 1
        mitigation.append(COMPROMISE_CHECK)
    if lifecycle_eol(facts) and not any(_EOL_WORD.search(m) for m in mitigation) and len(mitigation) < MAX_MITIGATION:
        stats["EOL 항목 채움"] += 1
        mitigation.append(EOL_MIGRATE)
    if has_rules(facts) and not any(is_rule_item(d) for d in detection):
        stats["탐지 룰 항목 채움"] += 1
        detection.insert(0, DETECTION_RULES)
    if len(detection) > MAX_DETECTION:
        stats["탐지 방법 넘침"] += len(detection) - MAX_DETECTION
        detection = detection[:MAX_DETECTION]
    analysis = {
        "root_cause": tidy(_clean(raw.get("root_cause"), 1200)),
        "scenario": compose_scenario(steps, t),
        "impact": tidy(_clean(raw.get("impact"), 1200)),
        "mitigation": [m for m in mitigation if m],
    }
    # 13차 — 악용 현황은 시나리오 첫 줄이 아니라 따로 칸이다(화면 AI 분석 칸의 맨 위). 근거가 없으면 칸을 두지 않는다.
    for key, value in (("exploitation", exploitation), ("exposure", exposure), ("detection", detection)):
        if value:
            analysis[key] = value
    return analysis, stats


def basis_of(triggers: Iterable[str]) -> List[str]:
    return sorted(set(triggers) & EVIDENCE_TRIGGERS)


def is_outdated(analysis, triggers: Iterable[str], new_triggers: Iterable[str]) -> bool:
    """분석을 만든 뒤 근거 트리거가 새로 켜졌는가. 근거를 적어 둔 분석은 그 근거와, 예전 분석은 새로 켜진 트리거로 본다."""
    if not isinstance(analysis, dict):
        return False
    basis = analysis.get("basis")
    if isinstance(basis, list):
        return bool((set(triggers) & EVIDENCE_TRIGGERS) - set(basis))
    return bool(set(new_triggers) & EVIDENCE_TRIGGERS)


def summary(stats: Counter) -> str:
    keys = [k for k in stats if k not in ("단계", "기법")]
    head = f"단계 {stats['단계']} · 기법 {stats['기법']}"
    return head + (" · " + " · ".join(f"{k} {stats[k]}" for k in sorted(keys)) if keys else "")
