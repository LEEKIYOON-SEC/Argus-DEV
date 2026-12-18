"""번역 대상 고르기 · 제목 규칙 · 번역 결과 판정 — main.translate_tracked 가 쓴다.

모델을 부르지 않는 함수만 둔다. 그래서 테스트가 그대로 부른다.

· 보이는 제목에 한글이 없으면(영어 제목 · CVE 번호뿐인 제목) 번역 대상이다.
· 번역이 실패하면(서버 오류 · 한도 · 시간 초과) 아무 표시도 남기지 않는다 — 다음 회차가 다시 보낸다.
  모델이 답했는데도 쓸 수 없을 때만 '시도함'(ko_tried · ko_rule)을 적는다.
· '제품 이름 + 취약점'뿐인 제목(유형이 없는 제목)은 남는 한도로 조금씩 다시 만든다 — 제품 이름은 지금 제목 그대로 두고
  모델에게는 유형만 받아 붙인다(asks_type · compose_title).
"""
import json
import os
import re
from typing import Dict, Optional, Tuple

from fields import meaningful

# 제목 규칙 판. 규칙을 바꾸면 올린다 — 그 전 판으로 답을 받은 행(ko_rule < 이 값)을 한 번씩 다시 본다.
TITLE_RULE = 1

_HANGUL = re.compile(r"[가-힣]")
_LATIN = re.compile(r"[A-Za-z]")
_CVE_ONLY = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def has_hangul(text) -> bool:
    return bool(_HANGUL.search(str(text or "")))


def looks_english(text) -> bool:
    t = str(text or "").strip()
    if not t or t in ("N/A", "-") or has_hangul(t):
        return False
    return len(_LATIN.findall(t)) >= 8


def is_cve_id_only(text) -> bool:
    return bool(_CVE_ONLY.match(str(text or "").strip()))


def shown_title(state: Dict) -> str:
    return str(state.get("title_ko") or state.get("title") or "").strip()


def shown_desc(state: Dict) -> str:
    return str(state.get("desc_ko") or state.get("description") or "").strip()


def title_key(state: Dict) -> str:
    """'시도함' 표시가 가리키는 제목 — 출처 제목이 바뀌면 표시가 풀린다."""
    return str(state.get("title") or shown_title(state))


def rule_of(state: Dict) -> int:
    try:
        return int(state.get("ko_rule") or 0)
    except (TypeError, ValueError):
        return 0


def needs_title(state: Dict) -> bool:
    """보이는 제목에 한글이 없다. CVE 번호뿐이거나 비어 있으면 설명이 있어야 제목을 지을 수 있다."""
    t = shown_title(state)
    if has_hangul(t):
        return False
    if is_cve_id_only(t) or not meaningful(t):
        return bool(meaningful(state.get("description")) or meaningful(state.get("desc_ko")))
    return True


def needs_desc(state: Dict) -> bool:
    return looks_english(shown_desc(state))


def wants(state: Dict) -> bool:
    return needs_title(state) or needs_desc(state)


def tried(state: Dict) -> bool:
    """지금 규칙으로 이 제목을 보내 답을 받았지만 쓸 수 없었다 — 다시 보내지 않는다."""
    mark = state.get("ko_tried")
    return bool(mark) and rule_of(state) >= TITLE_RULE and mark == title_key(state)


# '제품 이름 + 취약점' — 끝의 '취약점'을 떼고 제품을 꾸미는 낱말을 지운 뒤에도 한글이 남지 않고,
# 영어로 적힌 유형(XSS · Injection · Use-After-Free …)도 없으면 유형이 없는 제목이다.
# 저장소 쿼리(TursoStore.get_title_regen_candidates)는 끝이 '취약점'인 제목만 꺼내고 판정은 여기서 한다.
GENERIC_SUFFIX = "취약점"
PRODUCT_WORDS = (
    "확장 프로그램", "구성 요소", "플러그인", "테마", "모듈", "커널", "드라이버", "서버", "클라이언트",
    "라이브러리", "펌웨어", "확장", "애플리케이션", "소프트웨어", "제품", "시스템", "장치", "라우터", "카메라",
    "컴포넌트", "패키지", "서비스", "프레임워크", "버전", "이전", "보안", "다수", "여러", "관련", "에서", "및", "의",
)
_EN_TYPE = re.compile(
    r"(?i)(?<![a-z])("
    r"xss|csrf|xsrf|ssrf|xxe|sqli|rce|lfi|rfi|idor|dos|ddos|redos|uaf|oob|crlf|ssti|toctou|mitm|"
    r"injection|overflow|underflow|over-?read|traversal|bypass|disclosure|leak|leakage|escalation|elevation|"
    r"execution|deseriali[sz]ation|redirect|redirection|use[- ]after[- ]free|null pointer|dereference|"
    r"race condition|spoofing|clickjacking|smuggling|forgery|cross[- ]site|scripting|denial|"
    r"out[- ]of[- ]bounds|double[- ]free|format string|hard-?coded|cleartext|plaintext|memory corruption|"
    r"type confusion|buffer|uninitiali[sz]ed|insecure|improper|incorrect|unauthenticated|unauthori[sz]ed|"
    r"arbitrary|privileges?|takeover|hijack|hijacking|poisoning|tampering|enumeration|brute[- ]force|"
    r"side[- ]channel|infinite loop|exhaustion|uncontrolled|prototype pollution|zip slip|file inclusion|"
    r"mass assignment|exposure|crash|deadlock|access control|weak|misconfiguration|fixation|symlink|"
    r"external entity|padding oracle|sandbox escape|container escape|"
    # 2026-11-29 운영 데이터에서 놓친 것 — 낱말 하나(Authentication · Directory · Upload)는 제품 이름에도 흔해 표현째로 본다
    r"unquoted|broken authentication|missing authori[sz]ation|missing authentication|assertion failure|"
    r"reachable assertion|write[- ]what[- ]where|file read|file write|shell upload|invalid pointer|"
    r"backdoor|credential reflection"
    r")(?![a-z])")


def _title_core(title) -> Optional[str]:
    t = str(title or "").strip()
    if not t.endswith(GENERIC_SUFFIX):
        return None
    core = t[:-len(GENERIC_SUFFIX)]
    for word in PRODUCT_WORDS:
        core = core.replace(word, "")
    return core


def is_generic_title(title) -> bool:
    core = _title_core(title)
    return core is not None and not has_hangul(core) and not _EN_TYPE.search(core)


def title_work(state: Dict) -> str:
    """'translate' — 한국어 제목이 없다 · 'regen' — 유형 없는 한국어 제목을 지금 규칙으로 아직 안 만들었다 · ''."""
    if needs_title(state):
        return "translate"
    if rule_of(state) < TITLE_RULE and is_generic_title(state.get("title_ko")):
        return "regen"
    return ""


# CWE 이름 — 화면이 쓰는 표(docs/js/cwe.js)와 MITRE 공식 이름(docs/js/cwe-data.js)을 그대로 읽는다.
# 제목의 유형 이름이 목록 칩 · 상세 '취약점 유형' 칸과 같은 말이 되게 한다. 못 읽으면 번호만 넣는다.
_JS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "js")
_RANK = {"V": 0, "B": 1, "M": 2, "C": 3, "P": 4}
_WORST = 5
_cwe_cache: Optional[Tuple[Dict[str, str], Dict[str, str], Dict[str, int]]] = None


def _cwe_tables() -> Tuple[Dict[str, str], Dict[str, str], Dict[str, int]]:
    global _cwe_cache
    if _cwe_cache is not None:
        return _cwe_cache
    gloss: Dict[str, str] = {}
    official: Dict[str, str] = {}
    rank: Dict[str, int] = {}
    try:
        with open(os.path.join(_JS_DIR, "cwe.js"), encoding="utf-8") as f:
            for m in re.finditer(r"'(CWE-\d+)':\s*\['((?:[^'\\]|\\.)*)'", f.read()):
                gloss[m.group(1)] = m.group(2).replace("\\'", "'")
    except OSError:
        pass
    try:
        with open(os.path.join(_JS_DIR, "cwe-data.js"), encoding="utf-8") as f:
            m = re.search(r"^\s*const data = (\{.*\});\s*$", f.read(), re.MULTILINE)
        data = json.loads(m.group(1)) if m else {}
        for num, value in (data.get("w") or {}).items():
            level, _, name = str(value).partition("|")
            official[f"CWE-{num}"] = name
            rank[f"CWE-{num}"] = _RANK.get(level, _WORST)
        for num, name in (data.get("c") or {}).items():
            official.setdefault(f"CWE-{num}", str(name))
    except (OSError, ValueError, AttributeError):
        pass
    _cwe_cache = (gloss, official, rank)
    return _cwe_cache


def cwe_official(cwe_id: str) -> str:
    """MITRE 공식 영문 이름(docs/js/cwe-data.js) — 목록에 없으면 ''. AI 분석 지시문이 쓴다."""
    return _cwe_tables()[1].get(cwe_id, "")


def cwe_label(cwe_id: str) -> str:
    """번역 힌트의 유형 이름 — Argus 표(분류 번호의 한국어 이름 포함) → 공식 이름 따옴표 안 별칭 → 짧은 공식 이름 → ''.
    화면(cwe.js typeOf)은 표에 없는 번호를 번호로만 보이지만, 힌트에는 모델이 유형을 알 수 있게 공식 이름을 준다."""
    gloss, official, _ = _cwe_tables()
    if cwe_id in gloss:
        return gloss[cwe_id]
    en = official.get(cwe_id, "")
    if not en or en.upper().startswith("DEPRECATED:"):
        return ""
    alias = re.search(r"\('([^']+)'\)\s*$", en)
    if alias:
        return alias.group(1)
    if en.startswith("Path Traversal:"):
        return "Path Traversal"
    return en if len(en) <= 80 else ""


def cwe_hint(cwes, limit: int = 2) -> str:
    """'CWE-89 SQL 인젝션, CWE-200 정보 노출' — 구체적인 약점(Variant › Base › …)부터."""
    ids = []
    for value in cwes if isinstance(cwes, list) else []:
        m = re.match(r"^CWE-(\d+)$", str(value or "").strip(), re.IGNORECASE)
        # 번호 앞의 0 은 뗀다('CWE-020' → CWE-20) — cwe.js listOf 와 같다.
        if m and f"CWE-{int(m.group(1))}" not in ids:
            ids.append(f"CWE-{int(m.group(1))}")
    _, _, rank = _cwe_tables()
    ids.sort(key=lambda i: rank.get(i, _WORST))
    parts = []
    for cwe_id in ids[:limit]:
        label = cwe_label(cwe_id)
        parts.append(f"{cwe_id} {label}" if label else cwe_id)
    return ", ".join(parts)


def product_of(state: Dict) -> str:
    """첫 번째 영향 제품 — collector 가 출처에 제목이 없을 때 짓는 규칙과 같다(벤더가 제품 이름에 있으면 뺀다)."""
    for a in state.get("affected") or []:
        if not isinstance(a, dict):
            continue
        product = meaningful(a.get("product"))
        if not product:
            continue
        vendor = meaningful(a.get("vendor"))
        if vendor and vendor.split()[0].lower() not in product.lower():
            return f"{vendor} {product}"
        return product
    return ""


# 유형 없는 제목('<제품 이름> 취약점')에서 제품 이름만 남길 때 끝에서 떼는 말 — '보안 취약점' · '다수 취약점'의 '보안' · '다수'와
# '버전의 취약점'의 '의'. 제품 이름이 아니다(2026-12-01 운영의 유형 없는 제목 2,894건: …의 23 · 보안 14 · 다수/여러 9 · 관련 2).
_TRAILING_WORDS = ("보안", "다수", "여러", "관련")


def product_part(title) -> str:
    """'<제품 이름> 취약점' 꼴 제목의 제품 이름 — 다시 만들 때 이 말을 그대로 앞에 두고 유형만 붙인다.

    모델에게 제목을 통째로 다시 쓰게 하면 영향 제품 칸(CNA 가 적은 소문자 이름 · 첫 제품)을 옮겨 제품 이름이 바뀌었다
    (2026-12-01 운영 144건 중 14건 — 'Ivanti Sentry' → 'ivanti Sentry', 'NGINX …' → 'F5 NGINX Plus …').
    """
    t = _one_line(title)
    if not t.endswith(GENERIC_SUFFIX):
        return ""
    core = t[:-len(GENERIC_SUFFIX)].strip()
    while core:
        if core.endswith("의"):
            core = core[:-1].rstrip()
            continue
        head, _, last = core.rpartition(" ")
        if head and last in _TRAILING_WORDS:
            core = head.rstrip()
            continue
        break
    return core


def lead_names(state: Dict, base: str) -> list:
    """모델이 유형 앞에 제품 이름을 붙여 답했을 때 떼어 낼 이름 — 제목의 제품 이름과 영향 제품(벤더 + 제품 · 제품).
    이름 전체가 맞을 때만 뗀다. 낱말 하나씩 떼면 'Microsoft SQL Server' 의 'SQL' 이 'SQL 인젝션' 을 깎는다."""
    names = {base}
    for a in (state.get("affected") or [])[:3]:
        if not isinstance(a, dict):
            continue
        product = meaningful(a.get("product"))
        vendor = meaningful(a.get("vendor"))
        if product:
            names.add(product)
            if vendor:
                names.add(f"{vendor} {product}")
    names.add(product_of(state))
    return sorted((_one_line(n) for n in names if _one_line(n)), key=lambda n: (-len(n), n))


def make_item(cve_id: str, state: Dict) -> Dict:
    work = title_work(state)
    title = str(state.get("title") or "").strip()
    item = {
        "id": cve_id,
        "key": title_key(state),
        "title": title if meaningful(title) and not is_cve_id_only(title) else "",
        "description": str(state.get("description") or state.get("desc_ko") or "").strip(),
        "product": product_of(state),
        "cwe": cwe_hint(state.get("cwe")),
        "need_title": bool(work),
        "regen": work == "regen",
        "need_desc": needs_desc(state),
    }
    if work == "regen":
        base = product_part(state.get("title_ko"))
        if base:
            item.update(base=base, title_ko=_one_line(state.get("title_ko")), names=lead_names(state, base))
    return item


def asks_type(item: Dict) -> bool:
    """유형 없는 제목을 다시 만드는 항목 — 모델에게 제목이 아니라 유형만 묻고, 제목은 '<지금 제품 이름> <유형> 취약점'."""
    return bool(item.get("regen") and item.get("base"))


TYPE_MAX = 40
_TYPE_TRIM = " \t\"'`“”‘’.,:;·-–—"
_NAME_END = ":·,의–—"
_IDENT = re.compile(r"[\d_./-]")


def _strip_lead(text: str, phrase: str) -> Optional[str]:
    """text 가 phrase 로 시작하고 바로 뒤가 띄어쓰기 · 문장부호 · '의'면 뒤쪽만. 아니면 None.
    'Server-Side …' 처럼 하이픈으로 이어진 말은 떼지 않는다."""
    if not phrase or not text.lower().startswith(phrase.lower()):
        return None
    rest = text[len(phrase):]
    if rest and not rest[0].isspace() and rest[0] not in _NAME_END:
        return None
    return rest.lstrip(_TYPE_TRIM + "의").strip()


def _base_tails(base: str):
    """제품 이름의 뒤쪽 낱말들 — 모델이 부품 이름('ngx_http_rewrite_module')을 유형 앞에 다시 붙인 답을 다듬는다.
    낱말 하나는 'GS1900-24E' · 'ngx_http_v2_module' 처럼 숫자 · 기호가 섞인 이름만 — 'Server' 같은 낱말은 유형에도 쓰인다."""
    words = base.split()
    for k in range(len(words) - 1, 0, -1):
        tail = " ".join(words[-k:])
        if k >= 2 or (len(tail) >= 4 and _IDENT.search(tail)):
            yield tail


def compose_title(item: Dict, answer) -> str:
    """모델이 준 유형 → '<지금 제품 이름> <유형> 취약점'. 쓸 수 없으면 ''.

    모델이 제목을 통째로 답해도 끝의 '취약점'과 앞의 제품 이름(lead_names, 이름 전체가 맞을 때만)을 떼고 유형만 쓴다.
    그 뒤에 제품 이름의 뒤쪽(부품 이름 등, _base_tails)이 다시 오면 그것도 뗀다.
    40자를 넘으면 유형이 아니라 문장으로 본다. 유형이 비었거나 '보안'처럼 유형이 아니면 붙인 제목이 '유형 없는 제목'이
    되어 review 가 쓰지 않는다.
    """
    base = str(item.get("base") or "")
    t = _one_line(answer).strip(_TYPE_TRIM)
    if t.endswith(GENERIC_SUFFIX):
        t = t[:-len(GENERIC_SUFFIX)].strip(_TYPE_TRIM)
    for name in item.get("names") or ():
        rest = _strip_lead(t, name)
        if rest is not None:
            t = rest
            break
    for tail in _base_tails(base):
        rest = _strip_lead(t, tail)
        if rest is not None:
            t = rest
            break
    if not base or not t or len(t) > TYPE_MAX:
        return ""
    return f"{base} {t} {GENERIC_SUFFIX}"


TITLE_RULES = (
    "Title rules (title_ko):\n"
    "- Name the vulnerability type in the title (e.g., 원격 코드 실행, SQL 인젝션, 인증 우회, XSS, 서비스 거부).\n"
    "- If the Title does not state the type (it is missing, only a CVE ID, or only a product name), "
    "take the type from the Desc and CWE and write \"<product> <type> 취약점\".\n"
    "- Keep product, vendor and component names as written."
)


def _one_line(text) -> str:
    """줄바꿈이 섞이면 번호 목록이 흐트러진다 — 공백을 한 칸으로."""
    return re.sub(r"\s+", " ", str(text or "")).strip()


def _fields(it: Dict, desc_limit: int) -> str:
    parts = [f"Title: {_one_line(it.get('title')) or '(none)'}"]
    if it.get("product"):
        parts.append(f"Product: {_one_line(it['product'])}")
    if it.get("cwe"):
        parts.append(f"CWE: {it['cwe']}")
    parts.append(f"Desc: {_one_line(it.get('description'))[:desc_limit]}")
    return " / ".join(parts)


def batch_prompt(chunk) -> str:
    numbered = "\n".join(f"{n}. {_fields(it, 500)}" for n, it in enumerate(chunk, 1))
    return f"""You are a translator that outputs ONLY valid JSON. No markdown, no code fences, no commentary.
For EACH numbered CVE below, translate its Title into Korean following the title rules, and summarize its Description into Korean (each max 2 short lines).
{TITLE_RULES}
Keep technical terms in English or Korean transliteration (e.g., "버퍼 오버플로우", "SQL 인젝션") — do NOT translate them literally.
Output EXACTLY one JSON array with {len(chunk)} objects in the same order, and nothing else:
[{{"n":1,"title_ko":"...","desc_ko":"..."}}{',...' if len(chunk) > 1 else ''}]

CVEs:
{numbered}"""


TYPE_RULES = (
    "Type rules (type_ko):\n"
    "- Give only the vulnerability type in Korean (e.g., 원격 코드 실행, SQL 인젝션, 인증 우회, XSS, 서비스 거부, 경로 탐색).\n"
    "- Take it from the Desc and CWE. Do not write product, vendor, component or version names, "
    "and do not add \"취약점\"."
)


def _type_fields(it: Dict, desc_limit: int) -> str:
    parts = [f"Title: {_one_line(it.get('title_ko'))}"]
    if it.get("title"):
        parts.append(f"Original: {_one_line(it['title'])}")
    if it.get("cwe"):
        parts.append(f"CWE: {it['cwe']}")
    parts.append(f"Desc: {_one_line(it.get('description'))[:desc_limit]}")
    if it.get("need_desc"):
        parts.append("Desc needed")
    return " / ".join(parts)


def type_prompt(chunk) -> str:
    """유형 없는 제목을 다시 만들 때 — 제목은 묻지 않고 유형만 묻는다. 제품 이름은 지금 제목의 것을 그대로 쓴다."""
    numbered = "\n".join(f"{n}. {_type_fields(it, 500)}" for n, it in enumerate(chunk, 1))
    desc_rule = ("- desc_ko: only where the line ends with \"Desc needed\", summarize the Description into Korean "
                 "(max 2 short lines); otherwise \"\".\n" if any(it.get("need_desc") for it in chunk) else "")
    return f"""You are a translator that outputs ONLY valid JSON. No markdown, no code fences, no commentary.
Each numbered CVE below has a Korean title that names the product but not the kind of vulnerability.
For EACH, give the vulnerability type in Korean.
{TYPE_RULES}
{desc_rule}Keep technical terms in English or Korean transliteration (e.g., "버퍼 오버플로우", "SQL 인젝션") — do NOT translate them literally.
Output EXACTLY one JSON array with {len(chunk)} objects in the same order, and nothing else:
[{{"n":1,"type_ko":"...","desc_ko":"..."}}{',...' if len(chunk) > 1 else ''}]

CVEs:
{numbered}"""


def prompt_for(chunk) -> Tuple[str, str]:
    """묶음 하나의 지시문과 답에서 읽을 키 — 유형만 묻는 항목과 번역할 항목은 한 묶음에 섞지 않는다(부르는 쪽이 나눈다)."""
    if chunk and all(asks_type(it) for it in chunk):
        return type_prompt(chunk), "type_ko"
    return batch_prompt(chunk), "title_ko"


_FENCE = re.compile(r"```(?:json)?")
_NUM = re.compile(r"\s*(\d+)")


def _answer_objects(text: str, keys=("title_ko", "desc_ko")) -> list:
    """응답에서 답 객체를 꺼낸다 — 통째로 읽히면 그대로, 아니면 '{'마다 하나씩 읽어 온전한 것만."""
    text = _FENCE.sub("", text or "").strip()
    try:
        whole = json.loads(text)
    except ValueError:
        whole = None
    if isinstance(whole, dict):
        whole = next((v for v in whole.values() if isinstance(v, list)), [whole])
    if isinstance(whole, list):
        return [o for o in whole if isinstance(o, dict)]
    found, decoder = [], json.JSONDecoder()
    i = text.find("{")
    while i != -1:
        try:
            obj, end = decoder.raw_decode(text, i)
        except ValueError:
            i = text.find("{", i + 1)
            continue
        if isinstance(obj, dict) and any(k in obj for k in keys):
            found.append(obj)
            i = text.find("{", end)
        else:
            i = text.find("{", i + 1)
    return found


def parse_batch_answer(text: str, size: int, key: str = "title_ko") -> Dict[int, Tuple[str, str]]:
    """일괄 번역 응답 → {번호(1부터): (제목, 설명)}. 깨진 응답에서도 온전한 항목은 건진다.

    잘린 응답 · 한 항목만 깨진 응답 · 배열 없이 객체만 늘어놓은 응답에서 읽히는 객체를 모두 쓴다.
    번호(n)로 맞추고, 0부터 센 번호면 1을 더한다. 번호가 하나도 없으면 항목 수가 같을 때만 순서로 맞춘다
    (몇 개가 빠졌으면 어느 답이 어느 CVE 것인지 알 수 없다). 제목 · 설명이 둘 다 비면 답이 아니다.
    key='type_ko'(유형만 물은 묶음)면 첫 값이 유형이다 — 모델이 title_ko 로 답하면 그것을 읽는다(compose_title 이 유형만 남긴다).
    """
    keys = tuple(dict.fromkeys((key, "title_ko", "desc_ko")))
    objs = _answer_objects(text, keys)
    nums = []
    for o in objs:
        m = _NUM.match(str(o.get("n", "")))
        nums.append(int(m.group(1)) if m else None)
    valid = [n for n in nums if n is not None]
    if valid and min(valid) == 0 and max(valid) < size and len(set(valid)) == len(valid):
        nums = [n + 1 if n is not None else None for n in nums]
    if not any(n is not None and 1 <= n <= size for n in nums):
        if len(objs) != size:
            return {}
        nums = list(range(1, size + 1))
    out: Dict[int, Tuple[str, str]] = {}
    for n, o in zip(nums, objs):
        if n is None or not 1 <= n <= size or n in out:
            continue
        title = str(o.get(key) or o.get("title_ko") or "").strip()
        desc = str(o.get("desc_ko") or "").strip()
        if title or desc:
            out[n] = (title, desc)
    return out


def review(item: Dict, answer: Tuple[str, str]) -> Dict:
    """모델의 답 → 저장할 키. 쓸 수 있는 것만 쓰고, 하나라도 못 쓰면 '시도함'을 적는다.

    제목: 한글이 있고 CVE 번호뿐이 아니어야 한다. 유형 없는 제목을 다시 만드는 중이면 답도 유형이 있어야 한다.
          유형만 물은 항목(asks_type)은 '<지금 제품 이름> <유형> 취약점'으로 붙여 같은 검사를 한다.
    설명: 한글이 있어야 한다. 이미 한국어인 칸은 답으로 바꾸지 않는다.
    """
    title_new = str(answer[0] or "").strip()
    if asks_type(item):
        title_new = compose_title(item, title_new)
    desc_new = str(answer[1] or "").strip()
    patch: Dict = {"ko_rule": TITLE_RULE}
    unusable = False
    if item["need_title"]:
        if (has_hangul(title_new) and not is_cve_id_only(title_new)
                and not (item["regen"] and is_generic_title(title_new))):
            patch["title_ko"] = title_new
        else:
            unusable = True
    if item["need_desc"]:
        if has_hangul(desc_new):
            patch["desc_ko"] = desc_new
        else:
            unusable = True
    if unusable:
        patch["ko_tried"] = item["key"]
    return patch
