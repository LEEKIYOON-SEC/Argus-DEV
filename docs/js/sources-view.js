/* 데이터 출처 — 출처마다 주는 정보, 추적 중인 CVE 가운데 그 출처에 기록이 있는 건수, 예약 주기, 이용 조건.
   출처별 이용 · 재배포 · 표기 조건은 이 화면 한 곳에만 둔다(INVARIANTS §9-1). 하단에는 늘 보여야 하는 고지만 둔다. */

function renderSources() {
  const src = typeof dashSource === 'function' ? dashSource() : null;
  renderSourceMeta(src);
  renderRegistry(src);
}

// 하단 고지 · 상세 각주의 '데이터 출처' 링크 — 이 화면을 열고, anchor 가 있으면 그 칸으로 옮긴다.
function openSources(e, anchor) {
  if (e && e.preventDefault) e.preventDefault();
  switchView('sources', { push: true });
  const el = anchor ? document.getElementById(anchor) : null;
  if (el && el.scrollIntoView) el.scrollIntoView({ block: 'start' });
  else jumpTo(0);
}

function renderSourceMeta(src) {
  const el = document.getElementById('src-meta');
  if (!el) return;
  const when = dataTime();
  const total = src ? src.stats.total : (statsData && statsData.cve && statsData.cve.total) || 0;
  el.textContent = when ? `${when} 기준 · 추적 중 CVE ${fmt(total)}건` : '집계를 준비하는 중';
}

// 룰 저장소별 건수 — 집계에는 엔진별 수만 있어, 전체 목록을 받은 뒤 룰이 온 곳(ET Open · Snort Community …)으로 센다.
// 표의 룰 출처를 모두 센다(23차 — 11차 · 14차에 넣은 VulnCheck · CrowdSec · Sentinel · SecOps · Elastic 은 세지 않아 '-'였다).
// nuclei 는 집계(엔진 수)에서 온다.
function ruleSourceCounts() {
  if (!dataReady || !CTX || !CTX.ruleSource) return {};
  const out = { sigma: 0, 'et-open': 0, 'snort-community': 0, 'vulncheck-community': 0, crowdsec: 0, splunk: 0,
                sentinel: 0, secops: 0, elastic: 0, yara: 0 };
  for (const c of allCves) {
    // 목록 파일(cves-list.json)은 룰 본문 대신 온 곳만 싣는다(rule_sources) — 전체 파일이면 룰에서 센다. 규칙은 context.js 하나.
    const seen = new Set(c.rule_sources || (CTX.ruleSourcesOf ? CTX.ruleSourcesOf(c) : []));
    for (const sid of seen) if (sid in out) out[sid] += 1;
  }
  return out;
}

// CWE — CWE 번호가 MITRE 목록(약점 · 분류)에 있는 CVE. 번호 자체는 CVE 레코드에 있어, 전체 목록을 받은 뒤 센다.
function cweSourceCount() {
  if (!dataReady || !CWE) return {};
  let n = 0;
  for (const c of allCves) if (CWE.listOf(c.cwe).some(id => CWE.officialName(id))) n += 1;
  return { cwe: n };
}

function renderRegistry(src) {
  const box = document.getElementById('src-registry');
  if (!box) return;
  if (!EN || !VM) { box.innerHTML = '<tbody><tr><td class="dash-wait">출처 정보를 불러오지 못했습니다.</td></tr></tbody>'; return; }
  const groups = VM.sources(EN, src ? src.stats : null, Object.assign(ruleSourceCounts(), cweSourceCount()));
  // 화살표는 마지막 낱말에 붙인다 — 'Emerging Threats Open' 처럼 긴 이름에서 '↗'만 다음 줄로 떨어졌다(23차)
  const named = (url, text) => (isSafeUrl(url) ? linkHtml(url, text).replace(/ ↗<\/a>$/, '\u00a0↗</a>') : escapeHtml(text));
  // 세지 않는 출처는 '-'에 까닭을 단다(ATT&CK — AI 분석의 기법 확인에만 쓴다)
  const count = r => (r.count != null ? `<b>${fmt(r.count)}</b>`
    : `<span class="lc-na"${r.uncounted ? ` title="${escapeHtml(r.uncounted)}"` : ''}>-</span>`);
  box.innerHTML = `<thead><tr><th>출처</th><th>주는 정보</th>
      <th class="num" title="추적 중인 CVE 가운데 이 출처에 기록이 있는 건수입니다.">기록 있는 CVE</th><th title="Argus가 출처를 다시 확인하는 주기입니다. 실제 실행은 늦어질 수 있습니다.">예약 주기</th><th>이용 조건</th></tr></thead>
    ${groups.map(g => `<tbody>
      <tr class="src-group"><th colspan="5" scope="colgroup">${escapeHtml(g.label)}</th></tr>
      ${g.rows.map(r => `<tr id="src-${escapeHtml(r.id)}">
        <td class="src-name"><b>${named(r.url, r.name)}</b>${r.provider ? `<small>${escapeHtml(r.provider)}</small>` : ''}</td>
        <td class="src-role" data-label="주는 정보">${escapeHtml(r.role)}</td>
        <td class="num" data-label="기록 있는 CVE">${count(r)}</td>
        <td class="src-cad" data-label="예약 주기">${escapeHtml(r.cadence)}</td>
        <td class="src-terms" data-label="이용 조건">${r.terms.map(t => `<div><b>${named(t.url, t.label)}</b>${t.note ? `<small>${escapeHtml(t.note)}</small>` : ''}</div>`).join('')}</td>
      </tr>`).join('')}
    </tbody>`).join('')}`;
}
