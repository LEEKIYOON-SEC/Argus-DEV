'use strict';
process.env.TZ = 'UTC';
const test = require('node:test');
const assert = require('node:assert/strict');
const { loadDashboard, withFixture, readJson, filterIds, RESET } = require('./helpers/dashboard_vm');
const { collect, rowIds } = require('./helpers/dashboard_scenarios');
const { build } = require('../src/build_context.js');

const TODAY = '2026-09-27';
const ALIASES = require('../data/lifecycle_aliases.json');
// 화면 핵심(뷰 모델 · 목록 · 상세 · 대시보드) — 파생 모듈(lifecycle.js · context.js · entities.js)이 없어도 동작해야 한다.
const CORE = [{ file: 'docs/js/viewmodel.js' }, { file: 'docs/js/cve-dashboard.js' }, { file: 'docs/js/cve-detail.js' },
              { file: 'docs/js/dashboard-view.js' }, { file: 'docs/js/sources-view.js' }];
const FULL = [{ file: 'docs/js/lifecycle.js' }, { file: 'docs/js/context.js' }, { file: 'docs/js/entities.js' },
              { file: 'docs/js/cwe-data.js' }, { file: 'docs/js/cwe.js' }, ...CORE, { file: 'docs/js/lifecycle-view.js' }];

function dashboard({ files = FULL, lifecycle = true } = {}) {
  const d = withFixture(loadDashboard(files));
  if (lifecycle) {
    d.ctx.__lc = [readJson('lifecycle_sample.json'), ALIASES];
    d.run(`setLifecycle(__lc[0], __lc[1]); lcToday = ${JSON.stringify(TODAY)};`);
  }
  d.run('dataReady = true;');
  return d;
}

const BASELINE = readJson('dashboard_baseline.json').result;
const ids = arr => [...arr].sort();
const search = (d, q) => ids(filterIds(d, `activeFilters.search = ${JSON.stringify(q)};`));
const ALL = ids(BASELINE.searches['']);
const cve = n => `CVE-2026-${String(n).padStart(4, '0')}`;
const unesc = t => String(t).replace(/&gt;/g, '>').replace(/&lt;/g, '<').replace(/&quot;/g, '"').replace(/&amp;/g, '&');

// 변경 전(0f68020) 기준과 의미로 비교한다 — 목록·상세는 새 화면이라 HTML 대신 행 ID 순서·ID·제목만.
// has:nuclei · has:edb · has:ransom · has:foo 는 기존 버그(전부 통과)를 고쳤으므로 아래에서 따로 확인한다.
const FIXED_BUGS = ['has:nuclei', 'has:edb', 'has:ransom', 'has:foo'];
// 의도한 변경 — 대시보드 KPI 정의(INVARIANTS §6-5): CISA KEV 는 is_kev 만, 무기화 = Metasploit ∪ Exploit-DB(nuclei 제외),
// 24시간 칸 설명은 '신규'가 아니라 '알림·갱신'. 새 값은 아래 'KPI' 테스트가 확인한다. 예전 묶음(KPI_TILES)은 그대로 비교한다.
const CHANGED_KPI = ['stat-kev', 'stat-weapon', 'stat-24h-sub'];
// 2026-11-23 필터 정리(DECISIONS)에서 지운 것 — 예전 has: 값(msf · rules · patched)과 예전 KPI 신호 버튼(activeFilters.signals ·
// KPI_TILES). 같은 뜻의 새 검색어가 있는 것은 아래 '필터 정리' 테스트가 변경 전 값과 대조한다. 조건 줄(ui.chips)은 신호 버튼 대신
// 검색어 has:kev 로 걸어 칩 구성이 달라졌다 — 같은 테스트가 새 칩을 확인한다.
const REMOVED = {
  searches: ['has:msf', 'has:rules', 'has:patched', 'has:kev has:rules'],
  filters: ['signalKev', 'signalWeaponPoc', 'signalRules', 'signalAuto', 'signalAi', 'signalPatched'],
  ui: ['chips', 'filterCount', 'afterClearSignal'],
  stats: ['kpi'],
};
// 영향 제품 순위의 툴팁 문구만 바꿨다(말투 정리). 칸 구성 · 숫자 · 누르면 거는 필터는 그대로 비교한다.
// 제품 이름은 코드가 아니라 data-product 에 싣고, 누르면 data-action="filter-product" 가 그 값으로 필터를 건다(이름의 따옴표 ·
// 역슬래시가 코드로 읽히지 않게). 걸리는 필터는 같다.
// 의도한 변경(2026-11) — 알림 등급순에서 같은 등급 안의 순서를 알림 시각 최신순 → CISA KEV · 공개일 · EPSS 순으로 바꿨다.
// 변경 전 기준과 대조할 때만 그 한 단계(withinTier)를 꺼서 예전처럼 알림 시각 최신순으로 두고 나머지 동작을 그대로 비교한다.
// 새 순서는 '알림 등급순 — 같은 등급 안은 …' 테스트가 확인한다.
const legacyOrder = d => { d.run('withinTier = () => 0;'); return d; };
const noTitles = html => String(html).replace(/ title="[^"]*"/g, '')
  .replace(/data-product="([^"]*)" data-action="filter-product"/g, "onclick=\"filterByProduct('$1')\"");
function semantic(out) {
  const o = JSON.parse(JSON.stringify(out));
  o.ui.rows = rowIds(o.ui.rows);
  o.ui.emptyRows = /empty-state/.test(o.ui.emptyRows);
  for (const k of Object.keys(o.detail)) o.detail[k] = { id: o.detail[k].id, title: o.detail[k].title };
  for (const q of FIXED_BUGS) delete o.searches[q];
  for (const k of CHANGED_KPI) delete o.stats[k];
  for (const [section, keys] of Object.entries(REMOVED)) for (const k of keys) delete o[section][k];
  o.stats.products = noTitles(o.stats.products);
  // 의도한 변경(21차) — 날짜 고르기 첫 칸 이름을 '알림 · 갱신 일 전체'로(공개일이 아님을 이름에). 고를 수 있는 값은 그대로 비교한다.
  if (typeof o.stats['day-filter'] === 'string') o.stats['day-filter'] = o.stats['day-filter'].replace('알림 · 갱신 일 전체', '전체 일자');
  // 의도한 변경(22차) — 영향 제품 순위의 이름을 한 겹 더 싸서(.dist-label) 긴 이름 끝에 '…'가 붙게. 이름 · 순서 · 건수는 그대로 비교한다.
  if (typeof o.stats.products === 'string') o.stats.products = o.stats.products.replace(/<span class="dist-label">([^<]*)<\/span>/g, '$1');
  return o;
}

// 의도한 변경(2026-11, 5차 휴대폰 속도) — JSON 내보내기 버튼은 목록 칸만 담는다: 상세 전용 필드를 빼고, 룰은 온 곳만
// rule_sources 로(목록 파일 cves-list.json 과 같은 꼴). 전체 필드는 data/cves.json 을 안내한다. 변경 전 기준에서 그 필드를 뺀 것과 같아야 한다.
const DETAIL_FIELDS = ['analysis', 'rules', 'references', 'poc_urls', 'metasploit_modules', '_nuclei_url', '_exploit_db_url',
                       'cvss_vector', 'ai_detail', 'ai_url', 'triggers', 'alerted', 'updated', 'nuclei_severity'];
function listJson(exp) {
  const rows = JSON.parse(exp.content).map(r => {
    const out = {};
    for (const [k, v] of Object.entries(r)) if (!DETAIL_FIELDS.includes(k)) out[k] = v;
    const rules = r.rules || {};
    const src = ['sigma', 'splunk', 'yara'].filter(k => rules[k])
      .concat((rules.network || []).map(n => (/community/i.test(n.source || '') ? 'snort-community' : 'et-open')));
    if (src.length) out.rule_sources = [...new Set(src)];
    return out;
  });
  return Object.assign({}, exp, { content: JSON.stringify(rows, null, 2) });
}
const baselineNow = () => {
  const base = semantic(BASELINE);
  base.exports.btnJson = listJson(base.exports.btnJson);
  return base;
};

test('회귀: 검색·필터·정렬·페이지·통계·필터 목록·CSV/JSON/STIX 가 변경 전과 같다', () => {
  const now = semantic(collect(legacyOrder(dashboard())));
  const base = baselineNow();
  for (const section of Object.keys(base)) {
    for (const key of Object.keys(base[section])) {
      assert.deepEqual(now[section][key], base[section][key], `${section}.${key}`);
    }
  }
});

test('회귀: 수명주기 데이터를 못 받아도 기존 동작이 같다', () => {
  assert.deepEqual(semantic(collect(legacyOrder(dashboard({ lifecycle: false })))), baselineNow());
});

test('회귀: 수명주기·파생 모듈이 없어도 목록·검색·내보내기가 동작한다', () => {
  assert.deepEqual(semantic(collect(legacyOrder(dashboard({ files: CORE, lifecycle: false })))), semantic(BASELINE));
});

test('기존 has:* 는 뜻 그대로, 전부 통과하던 has:nuclei · edb · ransom · 잘못된 값은 고쳤다', () => {
  const d = dashboard();
  assert.deepEqual(search(d, 'has:kev'), [cve(1), cve(4), cve(10)]);
  assert.deepEqual(search(d, 'has:poc'), [cve(3), cve(14)]);
  assert.deepEqual(search(d, 'has:ai'), [cve(5)]);
  assert.deepEqual(search(d, 'has:auto'), [cve(6)]);
  for (const q of ['has:kev', 'has:poc', 'has:ai', 'has:auto']) {
    assert.deepEqual(search(d, q), ids(BASELINE.searches[q]), `${q} 는 변경 전과 같다`);
  }
  // 판단 모듈(context.js) 없이도 행 값만으로 — 예전 경로(cveHasSignal)를 지운 뒤에도 같다
  const core = dashboard({ files: CORE, lifecycle: false });
  for (const q of ['has:kev', 'has:poc', 'has:ai', 'has:auto']) {
    assert.deepEqual(search(core, q), ids(BASELINE.searches[q]), `${q} (판단 모듈 없이)`);
  }
  assert.deepEqual(BASELINE.searches['has:nuclei'].length, ALL.length, '변경 전: 전부 통과(버그)');
  assert.deepEqual(search(d, 'has:nuclei'), [cve(2), cve(7)]);
  assert.deepEqual(search(d, 'has:edb'), [cve(2), cve(11)]);
  assert.deepEqual(search(d, 'has:ransom'), [cve(1)]);
  assert.deepEqual(search(d, 'has:foo'), [], '모르는 값은 아무것도 통과시키지 않는다');
});

test('새 검색어 — 출처별 · 파생 신호 · 없음(no:) · 모름(unknown:)', () => {
  const d = dashboard();
  assert.deepEqual(search(d, 'has:cisa-kev'), [cve(1), cve(10)]);
  assert.deepEqual(search(d, 'has:vulncheck-kev'), [cve(4)]);
  assert.deepEqual(search(d, 'has:ssvc-active'), [cve(4)]);
  assert.deepEqual(search(d, 'has:exploit'), [cve(1), cve(2), cve(3), cve(11), cve(14)], 'EDB · MSF · PoC (nuclei 제외)');
  assert.deepEqual(search(d, 'has:metasploit'), [cve(1)]);
  assert.deepEqual(search(d, 'has:detection'), [cve(1)], '탐지 룰(Sigma)만 — nuclei 점검 템플릿만 있는 CVE-2 · 7 은 넣지 않는다');
  assert.deepEqual(search(d, 'unknown:detection'), [cve(9)], '룰이 있다고만 적히고 어떤 룰인지 없으면 미확인');
  assert.deepEqual(search(d, 'no:detection'), ALL.filter(x => ![cve(1), cve(9)].includes(x)));
  assert.deepEqual(search(d, 'has:nuclei no:detection'), [cve(2), cve(7)], 'nuclei 만 있고 탐지 룰은 없음');
  assert.deepEqual(search(d, 'has:patch'), ids(BASELINE.searches['has:patched']), '예전 has:patched 와 같은 뜻');
  assert.deepEqual(search(d, 'no:patch'), [cve(3)], 'OSV 에 패키지는 있는데 수정 버전 기록이 없음');
  assert.deepEqual(search(d, 'unknown:patch'), ALL.filter(x => ![cve(3), cve(8)].includes(x)), 'OSV 기록 없음은 모름');
  assert.deepEqual(search(d, 'has:high-epss'), [cve(1), cve(2), cve(6), cve(10), cve(14)]);
  assert.deepEqual(search(d, 'unknown:high-epss'), [cve(16)], 'EPSS 0 은 미채점');
  assert.deepEqual(search(d, 'has:critical'), search(d, 'cvss:>=9'));
  assert.deepEqual(search(d, 'unknown:critical'), [cve(5)], 'CVSS 0 은 점수 없음');
  assert.deepEqual(search(d, 'has:eol'), search(d, 'lifecycle:eol'));
  assert.deepEqual(search(d, 'unknown:ransom'), ALL.filter(x => x !== cve(1)), '랜섬웨어는 Known 이 아니면 모름');
  assert.deepEqual(search(d, 'no:ransom'), [], 'KEV 는 "아님"을 주지 않는다');
  assert.deepEqual(search(d, 'unknown:auto'), ALL.filter(x => x !== cve(6)));
  assert.deepEqual(search(d, 'lifecycle:security-support'), search(d, 'lifecycle:security'));
  assert.deepEqual(search(d, 'release:windows/7-sp1'), [cve(10)]);
  assert.deepEqual(search(d, 'release:nginx/1.25'), [cve(2)]);
  assert.deepEqual(search(d, 'release:windows'), [], '제품/사이클 형식이 아니면 통과시키지 않는다');
  assert.deepEqual(search(d, 'no:bogus'), []);
  assert.deepEqual(search(d, 'corr:bogus'), []);
});

test('필터 정리 — 지운 예전 값은 안내하고, 같은 뜻의 새 검색어는 변경 전 결과와 같다', () => {
  const d = legacyOrder(dashboard());
  // 예전 신호 버튼 → 같은 뜻의 검색어 (변경 전 기준 파일과 대조)
  for (const [name, q] of [['signalKev', 'has:kev'], ['signalAuto', 'has:auto'], ['signalAi', 'has:ai'], ['signalPatched', 'has:patch']]) {
    assert.deepEqual(filterIds(d, `activeFilters.search = ${JSON.stringify(q)};`), BASELINE.filters[name], `${name} = ${q}`);
  }
  assert.equal(d.run("'signals' in activeFilters"), false, '예전 신호 버튼 상태는 없다');
  for (const gone of ['KPI_TILES', 'cveHasSignal', 'cveHasRules', 'HAS_LEGACY']) {
    assert.equal(d.run(`typeof ${gone}`), 'undefined', `${gone} 는 지웠다`);
  }
  // 지운 예전 값 — 아무것도 고르지 않고, 조건 줄에 '지원하지 않는 조건'으로 알린다(조건 수에는 넣지 않는다)
  for (const q of ['has:msf', 'has:rules', 'has:patched', 'no:rules', 'unknown:patched']) {
    assert.deepEqual(search(d, q), [], `${q} 는 지웠다`);
  }
  filterIds(d, "activeFilters.search = 'cvss:>=7 HAS:MSF windows'; activeFilters.vendor = 'microsoft';");
  const chips = d.el('active-chips').innerHTML;
  assert.match(chips, /<button type="button" class="chip chip-warn" data-drop-term="HAS:MSF" title="없는 조건이라[^"]*">지원하지 않는 조건 HAS:MSF<span>×<\/span><\/button>/,
               '입력한 그대로 보여 주고, 누르면 그 조각만 뺀다');
  assert.equal(d.el('filter-count').textContent, '1', '안내 칩은 필터 숫자에 넣지 않는다 (벤더 하나)');
  d.run("toggleQueryTerm('HAS:MSF')");
  assert.equal(d.run('activeFilters.search'), 'cvss:>=7 windows');
  assert.doesNotMatch(d.el('active-chips').innerHTML, /chip-warn/);
  // 이름이 아닌 값 — 객체 속성 이름(constructor · __proto__)도 조건으로 읽지 않고, 멈추지 않는다
  const unknown = (dash, q) => [...dash.run(`unknownTerms(${JSON.stringify(q)})`)];
  for (const q of ['has:constructor', 'has:__proto__', 'has:tostring', 'no:poc', 'unknown:nuclei']) {
    assert.deepEqual(search(d, q), [], q);
    assert.deepEqual(unknown(d, q), [q], `${q} 는 지원하지 않는 조건`);
  }
  assert.deepEqual(unknown(d, 'has:snort no:detection unknown:eol has:kev cvss:>=9 windows'), [], '아는 조건은 안내하지 않는다');
  // 조건 줄 — 예전 신호 버튼 대신 검색어로 건 상태
  filterIds(d, "activeFilters.cvssMin = 7; activeFilters.search = 'windows has:kev'; activeFilters.vendor = 'microsoft';");
  assert.match(d.el('active-chips').innerHTML, /검색 &quot;windows has:kev&quot;[\s\S]*CVSS ≥ 7[\s\S]*제조사 microsoft/);
  assert.equal(d.el('filter-count').textContent, '1');
  // 판단 모듈이 없으면 신호 키를 몰라 안내하지 않는다
  const core = dashboard({ files: CORE, lifecycle: false });
  assert.deepEqual(unknown(core, 'has:msf'), []);
});

test('엔진별 탐지 룰 — has:snort · suricata · sigma · yara · splunk, nuclei 는 점검 템플릿으로 따로', () => {
  const d = dashboard();
  d.run(`(() => {
    const set = (n, o) => Object.assign(allCves.find(c => c.id === 'CVE-2026-' + String(n).padStart(4, '0')), o);
    set(3, { rule_engines: ['snort2', 'suricata5', 'suricata7'] });
    set(4, { rule_engines: ['snort3', 'nuclei'], has_official_rules: true });
    set(6, { rule_engines: ['yara', 'splunk', 'sigma', 'snort2', 'suricata7'] });
    set(10, { rule_engines: ['nuclei'], has_official_rules: true });
    ctxCache.clear();
  })()`);
  assert.deepEqual(search(d, 'has:snort'), [cve(3), cve(4), cve(6)], 'Snort 2 · 3 을 하나로');
  assert.deepEqual(search(d, 'has:suricata'), [cve(3), cve(6)], 'Suricata 5 · 7 을 하나로');
  assert.deepEqual(search(d, 'has:sigma'), [cve(1), cve(6)]);
  assert.deepEqual(search(d, 'has:yara'), [cve(6)]);
  assert.deepEqual(search(d, 'has:splunk'), [cve(6)]);
  assert.deepEqual(search(d, 'has:snort has:sigma'), [cve(6)], '여럿이면 모두 있는 것');
  assert.deepEqual(search(d, 'has:detection'), [cve(1), cve(3), cve(4), cve(6)]);
  assert.deepEqual(search(d, 'has:nuclei'), [cve(2), cve(4), cve(7), cve(10)], '룰 색인에만 있는 nuclei(CVE-4 · 10)도');
  assert.deepEqual(search(d, 'has:nuclei no:detection'), [cve(2), cve(7), cve(10)]);
  // 대시보드 출처 화면의 nuclei 건수 = has:nuclei
  assert.equal(d.run('liveAggregate()').sources.nuclei, 4);
  // 목록 칸 — 엔진 계열 이름(정한 순서), 넷 이상이면 셋 + '외 N', nuclei 는 따로
  filterIds(d, '');
  const html = d.el('cve-table-body').innerHTML;
  const cell = id => (html.split('<tr ').find(r => r.includes(`data-id="${id}"`)).match(/<td class="c-def"[^>]*>([\s\S]*?)<\/td>/) || [])[1];
  const tags = id => [...cell(id).matchAll(/class="df (df-\w+)"[^>]*>([^<]+)</g)].map(m => `${m[1]}:${m[2]}`);
  assert.deepEqual(tags(cve(3)), ['df-det:Snort', 'df-det:Suricata']);
  assert.match(cell(cve(3)), /title="Suricata 5 · Suricata 7 탐지 룰이 있습니다\./, '판은 설명에');
  assert.deepEqual(tags(cve(4)), ['df-det:Snort', 'df-chk:nuclei']);
  assert.deepEqual(tags(cve(6)), ['df-det:Snort', 'df-det:Suricata', 'df-det:Sigma', 'df-more:외 2']);
  assert.match(cell(cve(6)), /class="df df-more" title="다른 탐지 룰: YARA · Splunk">외 2</);
  assert.deepEqual(tags(cve(10)), ['df-chk:nuclei'], 'nuclei 만 — 탐지 룰 태그 없이 점검 템플릿만');
  // 조건 칩의 건수(설명)도 검색어와 같다
  d.run('renderQuickChips()');
  assert.match(d.el('engine-chips').innerHTML, /data-term="has:snort"[^>]*전체 3건\)/);
  assert.match(d.el('source-chips').innerHTML, /data-term="has:nuclei"[^>]*전체 4건\)/);
});

test('상관 — corr:<코드> · 카드 검색어 · 집계 숫자가 모두 같다 (대시보드 숫자 = 누른 뒤 목록)', () => {
  const d = dashboard();
  const agg = d.run('liveAggregate()');
  for (const c of d.run('ArgusContext.CORRELATIONS')) {
    const byCode = search(d, `corr:${c.code.toLowerCase()}`);
    const byQuery = search(d, c.query);
    assert.deepEqual(byQuery, byCode, `${c.code}: ${c.query}`);
    assert.equal(agg.correlations[c.code], byCode.length, `${c.code} 집계`);
  }
  assert.deepEqual(search(d, 'corr:kev_eol'), [cve(10)]);
  assert.deepEqual(search(d, 'corr:exploit_no_fix'), [cve(3)], '공개 exploit + OSV 수정 기록 없음');
  assert.deepEqual(search(d, 'corr:kev_ransomware'), [cve(1)]);
});

test('KPI — 6칸, 정의가 바뀐 칸(CISA KEV · 무기화 · 24시간)과 숫자 = 누른 뒤 목록 건수', () => {
  const d = dashboard();
  d.run('renderStats(); renderDashboard();');
  const kpis = d.el('dash-kpis').innerHTML;
  const tiles = [...kpis.matchAll(/data-query="([^"]*)"[\s\S]*?kpi-label">([^<]+)<\/span>\s*<span class="kpi-value" id="([^"]+)">([\d,-]+)</g)]
    .map(m => ({ query: m[1], label: m[2], id: m[3], value: Number(m[4].replace(/,/g, '')) }));
  assert.deepEqual(tiles.map(t => t.label), ['추적 중 CVE', '24시간 알림 · 갱신', 'CISA KEV', '무기화', '공개 PoC', 'AI 발견']);
  assert.deepEqual(tiles.map(t => t.value), [16, 5, 2, 3, 2, 1]);
  assert.deepEqual(tiles.map(t => t.query), ['', 'recent:24h', 'has:cisa-kev', 'has:weaponized', 'has:poc', 'has:ai']);
  for (const t of tiles) assert.equal(search(d, t.query).length, t.value, `${t.label}: ${t.query || '(전체)'}`);
  assert.deepEqual(search(d, 'has:cisa-kev'), [cve(1), cve(10)], 'CISA KEV 만 — VulnCheck · SSVC active 는 악용 근거(has:kev)에만');
  assert.deepEqual(search(d, 'has:weaponized'), [cve(1), cve(2), cve(11)], 'Metasploit ∪ Exploit-DB — nuclei 점검 템플릿(CVE-7)은 넣지 않는다');
  assert.deepEqual(search(d, 'recent:24h'), [cve(12), cve(13), cve(14), cve(15), cve(16)], 'export 시각 기준 24시간 안의 Argus 시각');
  // 숫자 아래 줄 — 변화를 셀 수 없으면(KEV 등재일 파일 전) 출처별 건수를 적는다
  assert.match(kpis, /id="stat-kev">2<\/span>\s*<span class="kpi-sub"><span class="nw">악용 근거 전체 3건<\/span><\/span>/, 'CVE-1 · 4(VulnCheck + SSVC active) · 10');
  // 아래 줄은 '·' 마디(.nw)에서만 줄을 바꾼다 — 좁은 칸에서 잘려 '…'가 되지 않게(22차)
  assert.match(kpis, /<span class="kpi-sub"><span class="nw">MSF 1<\/span> · <span class="nw">EDB 2<\/span><\/span>/);
  assert.match(kpis, /VulnCheck KEV와 CISA SSVC\(악용 진행 중\)까지 합친 악용 근거는 3건입니다/, "영어 'SSVC active' 대신 한국어(22차)");
  assert.doesNotMatch(kpis, /SSVC active/);
  assert.doesNotMatch(kpis, /\.\. 누르면/, '설명 끝 마침표가 두 번 찍히지 않는다(22차)');
  assert.match(kpis, /title="Metasploit\(MSF\) 모듈이나 Exploit-DB\(EDB\) 항목이 있는 CVE입니다\. Metasploit 1건 · Exploit-DB 2건/, '약칭은 설명에 풀어 쓴다');
  assert.match(kpis, /id="stat-24h">5<\/span>\s*<span class="kpi-sub"><span class="nw">Critical 0<\/span> · <span class="nw">KEV 0<\/span><\/span>/, '24시간 알림·갱신 중 Critical · CISA KEV');
  assert.match(kpis, /id="stat-total">16<\/span>\s*<span class="kpi-sub">최근 7일 공개 없음</);
  assert.doesNotMatch(kpis, /—/, '칸 안의 설명에 줄표를 쓰지 않는다');
  // renderStats 가 쓰는 칸(예전 id)도 같은 값
  assert.deepEqual(['stat-total', 'stat-24h', 'stat-kev', 'stat-weapon', 'stat-poc', 'stat-ai'].map(id => d.el(id).textContent), ['16', '5', '2', '3', '2', '1']);
  assert.equal(d.el('stat-24h-sub').textContent, '새 공개와 레코드 갱신 포함');
  // 예전 KPI 네 칸(악용 근거 · 예전 무기화 묶음 · PoC · AI 발견)의 숫자 — 남은 세 칸은 같은 뜻의 검색어로 그대로 센다.
  // 예전 무기화 묶음(MSF · EDB · nuclei, has:msf)은 2026-11 필터 정리에서 지웠다.
  const [kev, , poc, ai] = BASELINE.stats.kpi;
  assert.deepEqual(['has:kev', 'has:poc', 'has:ai'].map(q => search(d, q).length), [kev, poc, ai]);
});

test('대시보드 — 추이 · 상관 · 최근 CVE · 동시 발생 행렬 · 관련 검색어 (숫자 = 목록)', () => {
  const d = dashboard();
  d.run('renderDashboard();');
  assert.match(d.el('dash-meta').innerHTML, /수명주기 기준일 <b>2026-09-27<\/b>/);
  // 머리에는 기준 시각만 — 추적 중 CVE 수는 첫 지표 칸과 같아서 뺐고 마우스 설명에 둔다(22차)
  assert.match(d.el('dash-asof').textContent, / 기준$/);
  assert.doesNotMatch(d.el('dash-asof').textContent, /추적 중/);
  assert.equal(d.el('dash-asof').title, '추적 중 CVE 16건');
  // 추이 — 최근 30일(2026-08-29 ~ 09-27) CVE 공개일별. 공개일 09-19 인 13건만 창 안에 있다. 선 하나 + 날짜마다 마우스 칸.
  const ov = d.el('dash-overview').innerHTML;
  assert.equal((ov.match(/class="ov-col/g) || []).length, 30);
  assert.equal((ov.match(/class="ov-line"/g) || []).length, 1, '한 계열 선');
  // 마디마다 줄을 바꾸지 않는다 · 날짜는 카드 줄과 같은 '09-19'(22차)
  assert.match(ov, /<span class="nw">합계 <b>13<\/b>건<\/span> · <span class="nw">하루 최대 <b>13<\/b>건\(09-19\)<\/span> · <span class="nw">최근 7일 <b>0<\/b>건<\/span>/);
  assert.match(ov, /<td>2026-09-19<\/td><td><b>13<\/b><\/td><td>3<\/td>/, '표로 보기 — 날짜 · 합계 · 심각도별');
  // 상관 — 10개, 건수순, 누르면 같은 조건
  const corr = d.el('dash-corr').innerHTML;
  assert.equal((corr.match(/class="corr-card/g) || []).length, 10);
  assert.match(corr, /data-query="has:cisa-kev lifecycle:eol"[\s\S]*?corr-n">1</);
  assert.match(corr, /data-query="has:cisa-kev has:ransom"[\s\S]*?corr-scope">나머지는 미확인</, '랜섬웨어처럼 "없음"이 없는 신호는 비율을 쓰지 않는다');
  assert.match(corr, /data-query="has:cisa-kev has:exploit"[\s\S]*?corr-scope">CISA KEV 중 50%</, '분모가 첫 신호 전체면 그 이름으로');
  assert.match(corr, /data-query="has:cisa-kev lifecycle:eol"[\s\S]*?corr-scope">확인된 1건 중 100%</, 'EOL 여부를 아는 CVE 만 분모 — "판정된"이 아니라 "확인된"(22차)');
  assert.doesNotMatch(corr, /판정된/);
  const nums = [...corr.matchAll(/corr-n">([\d,]+)</g)].map(m => Number(m[1]));
  assert.deepEqual(nums, [...nums].sort((a, b) => b - a), '건수 많은 순');
  // 최근 CVE — 공개일 순, 같은 날이면 Argus 시각 순
  const recent = [...d.el('dash-recent').innerHTML.matchAll(/data-cve="([^"]+)"/g)].map(m => m[1]);
  assert.deepEqual(recent, [16, 15, 14, 13, 12, 10, 9, 8].map(cve));
  // 행렬 — 칸마다 두 신호 모두 있음 건수 = 그 검색어의 목록 건수
  const mx = d.el('dash-matrix').innerHTML;
  const cells = [...mx.matchAll(/class="mx-cell mx-(\d)" data-query="([^"]+)"[^>]*>([\d,]+)</g)];
  assert.ok(cells.length > 0);
  for (const [, , q, n] of cells) assert.equal(search(d, unesc(q)).length, Number(n.replace(/,/g, '')), q);
  const zeros = (mx.match(/class="mx-cell mx-0"/g) || []).length;
  assert.equal(cells.length + zeros, 36, '9개 신호의 두 개씩 조합');
  assert.match(mx, /class="mx-row" data-query="has:cisa-kev"/, '줄 이름 = 그 신호 전체');
  const axes = [...mx.matchAll(/class="mx-row" data-query="([^"]+)"[\s\S]*?<small>([\d,]+)<\/small>/g)];
  assert.equal(new Set(axes.map(m => m[1])).size, 9, '신호 9개 모두 줄 또는 칸 머리에 전체 건수');
  for (const [, q, n] of axes) assert.equal(search(d, unesc(q)).length, Number(n.replace(/,/g, '')), `전체 ${q}`);
  // 칩에 검색어(<code>)를 적지 않는다 — 마우스 설명과 누른 뒤 검색 칸에 보인다(22차)
  assert.doesNotMatch(d.el('dash-rel-chips').innerHTML, /<code>/);
  const chips = [...d.el('dash-rel-chips').innerHTML.matchAll(/data-query="([^"]+)" title="[^"]*\(([^)"]+)\)"><span class="rel-name">[^<]+<\/span><b>([\d,]+)</g)]
    .map(m => { assert.equal(unesc(m[2]), unesc(m[1]), '설명 끝 괄호 = 검색어'); return [m[0], m[1], m[3]]; });
  assert.ok(chips.length > 0 && chips.length <= 6);
  for (const [, q, n] of chips) assert.equal(search(d, unesc(q)).length, Number(n), q);
});

test('Data Sources — 외부 출처 한 표에 건수 · 갱신 · 이용 조건(라이선스 전문 링크), 이용 조건은 이 표 한 곳에만', () => {
  const d = dashboard();
  d.run('renderSources();');
  const reg = d.el('src-registry').innerHTML;
  const ids = d.run('ArgusEntities.SOURCE_GROUPS').flatMap(g => g.ids);
  for (const id of ids) assert.equal((reg.match(new RegExp(`id="src-${id}"`, 'g')) || []).length, 1, id);
  assert.equal((reg.match(/<tr id="src-/g) || []).length, ids.length);
  for (const hidden of ['gemma', 'gemini', 'argus', 'rule-index', 'nvd']) assert.doesNotMatch(reg, new RegExp(`id="src-${hidden}"`), hidden);
  assert.doesNotMatch(reg, /Gemma|Gemini|Google AI Studio|무료 티어/, 'AI 도구 · 요금제는 출처 표에 싣지 않는다');
  assert.doesNotMatch(reg, /\.json|캐시/, '파일 이름 · 캐시 설명은 싣지 않는다');
  assert.match(reg, /id="src-cisa-kev"[\s\S]*?<b>2<\/b>/, 'CISA KEV 에 기록이 있는 추적 CVE 2건');
  assert.match(reg, /id="src-sigma"[\s\S]*?<b>1<\/b>/, 'Sigma 룰이 있는 CVE 1건 — 전체 목록에서 룰이 온 곳으로 센다');
  assert.match(reg, /id="src-et-open"[\s\S]*?href="https:\/\/rules\.emergingthreats\.net\/open\/suricata-7\.0\/LICENSE"[^>]*>BSD/);
  assert.match(reg, /id="src-snort-community"[\s\S]*?href="https:\/\/www\.gnu\.org\/licenses\/old-licenses\/gpl-2\.0\.html"[^>]*>GPLv2/);
  assert.match(reg, /id="src-sigma"[\s\S]*?href="https:\/\/github\.com\/SigmaHQ\/Detection-Rule-License"[^>]*>DRL 1\.1/);
  assert.match(reg, /id="src-splunk"[\s\S]*?href="https:\/\/github\.com\/splunk\/security_content\/blob\/develop\/LICENSE"[^>]*>Apache-2\.0/);
  assert.match(reg, /id="src-cve-record"[\s\S]*?Legal\/TermsOfUse"[^>]*>CVE 이용약관[\s\S]*?terms-of-use"[^>]*>NVD 이용약관/, 'NVD 는 CVE 레코드 행에 합친다');
  assert.match(d.el('src-meta').textContent, /기준 · 추적 중 CVE 16건/);
  // 예약 주기 — yml 예약 · 캐시 수명 그대로. CVE 레코드는 5분 수집(변경분), SSVC 는 CVE 레코드 안에 함께 온다
  assert.match(reg, /<th[^>]*>예약 주기<\/th>/);
  assert.doesNotMatch(reg, /<th>갱신<\/th>/);
  assert.match(reg, /id="src-cve-record"[\s\S]*?data-label="예약 주기">5분마다 \(변경분\)</);
  assert.match(reg, /id="src-cisa-adp"[\s\S]*?data-label="예약 주기">5분마다 \(CVE 레코드와 함께\)</);
  assert.match(reg, /id="src-cisa-kev"[\s\S]*?data-label="예약 주기">매시</);
  // 23차 — 표의 룰 출처는 모두 센다(VulnCheck · CrowdSec · Sentinel · SecOps · Elastic 은 '-'였다). 세지 않는 출처(ATT&CK)의 '-'에는 까닭
  const cell = id => (new RegExp(`id="src-${id}"[\\s\\S]*?data-label="기록 있는 CVE">([\\s\\S]*?)</td>`).exec(reg) || [])[1] || '';
  for (const id of ['vulncheck-community', 'crowdsec', 'sentinel', 'secops', 'elastic']) assert.match(cell(id), /^<b>\d+<\/b>$/, id);
  assert.match(cell('attack'), /^<span class="lc-na" title="[^"]*CVE마다 세지 않습니다[^"]*">-<\/span>$/);
  assert.equal(d.run('Object.keys(ruleSourceCounts()).sort().join()'),
               ['crowdsec', 'elastic', 'et-open', 'secops', 'sentinel', 'sigma', 'snort-community', 'splunk', 'vulncheck-community', 'yara'].join());
  // 링크 화살표는 마지막 낱말에 붙인다(줄 바꿈 없는 띄어쓰기) — 'Emerging Threats Open' 의 '↗'만 다음 줄로 떨어졌다
  assert.match(reg, />Emerging Threats Open\u00a0↗<\/a>/);
  assert.doesNotMatch(reg, / ↗<\/a>/, '표 안 링크는 모두');
  assert.match(reg, /<td class="src-role" data-label="주는 정보">/);
});

test('탐지 룰 목록 — 룰마다 한 줄에 라이선스 전문 · 저작권 · 작성자 · 원문 링크, 라이선스가 없는 YARA 는 본문 없이 링크만', () => {
  const d = dashboard();
  const html = d.run(`renderRuleList({ id: 'CVE-X', rules: {
    sigma: { code: 'title: s', source: 'SigmaHQ', license: 'DRL 1.1', author: 'A', url: 'https://github.com/SigmaHQ/sigma/blob/master/r.yml' },
    network: [{ engine: 'suricata7', source: 'Suricata 7 ET Open', license: 'MIT', code: 'alert x' }],
    yara: { engine: 'yara', source: 'YARA Forge', license: '룰별 상이', license_url: 'N/A', author: 'B',
            url: 'https://github.com/fboldewin/YARA-rules/blob/x/r.yar', code: 'rule leak {}' } } })`);
  const items = html.split('<div class="rule-item">').slice(1);
  assert.deepEqual(items.map(x => /class="rule-eng">([^<]+)/.exec(x)[1]), ['Sigma', 'Suricata 7', 'YARA'], '근거 표와 같은 엔진 순서');
  assert.match(items[0], /라이선스 <a href="https:\/\/github\.com\/SigmaHQ\/Detection-Rule-License"[^>]*>DRL 1\.1 ↗<\/a> · 작성자 A</);
  assert.match(items[0], /class="rule-open" href="https:\/\/github\.com\/SigmaHQ\/sigma\/blob\/master\/r\.yml"[^>]*>원문 ↗/, 'DRL 1.1 은 룰 링크를 요구한다');
  assert.match(items[0], /<span class="rule-name">s<\/span><span class="rule-license">SigmaHQ · 라이선스 /, '룰 이름은 본문의 title, 출처는 둘째 줄(20차)');
  assert.match(items[1], /<span class="rule-name">ET Open<\/span><span class="rule-license">라이선스 <a href="https:\/\/rules\.emergingthreats\.net\/open\/suricata-7\.0\/LICENSE"[^>]*>BSD ↗<\/a> · © 2003-2026 Emerging Threats/,
               '본문에서 이름을 찾지 못하면 출처 이름을 첫 줄에 — 둘째 줄에 되풀이하지 않는다');
  assert.doesNotMatch(html, /License: |MIT/, '옛 표기(ET Open MIT)를 그대로 싣지 않는다');
  assert.doesNotMatch(items[1], /class="rule-open"/, 'msg 에 분류가 없는 ET 룰은 원문 파일을 알 수 없어 링크를 달지 않는다');
  assert.doesNotMatch(html, /rule leak/, '라이선스가 없는 저장소의 YARA 본문은 싣지 않는다');
  assert.match(items[2], /원 저장소에 라이선스 파일이 없어 본문은 싣지 않습니다/);
  assert.match(items[2], /href="https:\/\/github\.com\/fboldewin\/YARA-rules\/blob\/x\/r\.yar"[^>]*>원문 ↗/);
  assert.doesNotMatch(items[2], /rule-body-btn|copy-btn/, '본문이 없으면 본문 · 복사 버튼도 없다');
  // 본문은 처음에 닫혀 있고 '본문'으로 펼친다. 한 줄짜리 룰도 줄을 바꿔 끝까지 보이게(CSS).
  assert.match(items[0], /<button type="button" class="rule-body-btn" data-action="rule-body" aria-expanded="false" aria-controls="d-rule-0">본문<\/button>/);
  assert.match(items[0], /<pre class="rule-preview" id="d-rule-0" hidden>title: s<\/pre>/);
  // BSD · MIT 저장소의 YARA 룰은 저작권 문구를 함께 적는다 (문구는 export 가 원 저장소 LICENSE 에서 옮김)
  const bsd = d.run(`renderRuleList({ id: 'CVE-Y', rules: { yara: { engine: 'yara', source: 'YARA Forge', license: 'BSD-2-Clause',
    holder: 'Copyright 2022 by Volexity, Inc.', license_url: 'https://github.com/volexity/threat-intel/blob/x/LICENSE.txt',
    author: 'threatintel@volexity.com', url: 'https://github.com/volexity/threat-intel/blob/x/y.yar', code: 'rule v {}' } } })`);
  assert.match(bsd, /라이선스 <a href="https:\/\/github\.com\/volexity\/threat-intel\/blob\/x\/LICENSE\.txt"[^>]*>BSD-2-Clause[^<]*<\/a> · Copyright 2022 by Volexity, Inc\. · 작성자 threatintel@volexity\.com/);
  assert.match(bsd, /rule v \{\}/);
  assert.equal(d.run("renderRuleList({ id: 'CVE-Z', rules: {} })"), '', '룰이 없으면 목록도 없다');
});

test('탐지 룰 목록 — ET Open 은 분류 파일 + SID 위치, Snort Community 는 snort.org 룰 설명, nuclei 는 템플릿 원문', () => {
  const d = dashboard();
  const et = 'alert http any any -> $HOME_NET any (msg:"ET WEB_SPECIFIC_APPS Acme RCE (CVE-2026-0001)"; sid:2071774; rev:1;)';
  const html = d.run(`renderRuleList({ id: 'CVE-X', _nuclei_url: 'https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/x.yaml', rules: {
    nuclei: { source: 'nuclei-templates', author: 'pd', url: '' },
    network: [
      { engine: 'suricata7', source: 'Suricata 7 ET Open', code: ${JSON.stringify(et)}, url: '' },
      { engine: 'snort2', source: 'Snort 2.9 ET Open', code: ${JSON.stringify(et.replace('ET WEB_SPECIFIC_APPS', 'ET TROJAN'))}, url: '' },
      { engine: 'snort3', source: 'Snort 3 Community', code: 'alert http (msg:"SERVER-WEBAPP x"; sid:62506; rev:1;)', url: '' },
      { engine: 'suricata5', source: 'Suricata 5 ET Open', code: ${JSON.stringify(et.replace('ET WEB_SPECIFIC_APPS', 'ET NEWCAT'))}, url: '' }] } })`);
  const items = html.split('<div class="rule-item">').slice(1);
  assert.deepEqual(items.map(x => /class="rule-eng">([^<]+)/.exec(x)[1]), ['Suricata 7', 'Suricata 5', 'Snort 3', 'Snort 2', 'nuclei']);
  assert.match(items[0], /<span class="rule-name">ET WEB_SPECIFIC_APPS Acme RCE \(CVE-2026-0001\)<\/span><span class="rule-license">ET Open · SID 2071774 · 라이선스 /,
               '네트워크 룰은 msg 가 이름(20차)');
  assert.match(items[0], /href="https:\/\/rules\.emergingthreats\.net\/open\/suricata-7\.0\/rules\/emerging-web_specific_apps\.rules#:~:text=sid:2071774;"[^>]*>원문 파일 ↗ <small>5\.7MB<\/small>/);
  assert.doesNotMatch(items[1], /class="rule-open"/, '분류 표에 없는 분류(새 분류)는 없는 파일로 보내지 않는다');
  assert.match(items[2], /<span class="rule-name">SERVER-WEBAPP x<\/span><span class="rule-license">Snort Community · SID 1:62506 · [\s\S]*?href="https:\/\/www\.snort\.org\/rule-docs\/1-62506"[^>]*>룰 설명 ↗/);
  assert.match(items[2], /라이선스 <a href="https:\/\/www\.gnu\.org\/licenses\/old-licenses\/gpl-2\.0\.html"[^>]*>GPLv2 ↗<\/a> · © 2001-2026 Sourcefire, Inc\. 및 각 작성자/);
  assert.match(items[3], /href="https:\/\/rules\.emergingthreats\.net\/open\/snort-2\.9\.0\/rules\/emerging-trojan\.rules#:~:text=sid:2071774;"[^>]*>원문 파일 ↗ <small>19\.1MB<\/small>/, 'Snort 2.9 판에만 있는 분류');
  assert.match(items[4], /class="rule-eng">nuclei<small>점검 <span class="tip-nw">템플릿<button type="button" class="info-tip"[^>]*><svg [^]*?<\/svg><\/button><\/span><\/small>/);
  assert.match(items[4], /href="https:\/\/github\.com\/projectdiscovery\/nuclei-templates\/blob\/main\/http\/cves\/x\.yaml"[^>]*>원문 ↗/);
  assert.match(items[4], /탐지 룰이 아니며 공격에도 쓰일 수 있어 본문은 싣지 않습니다/, 'nuclei 는 탐지 룰이 아님을 적는다(§13)');
  assert.doesNotMatch(items[4], /rule-body-btn|<pre/, '점검 템플릿은 본문을 싣지 않는다');
  // rule_engines 에만 있고 룰 본문이 없는 네트워크 엔진 — 룰이 온 곳(ET Open · Snort Community)을 몰라 라이선스를 짐작해 적지 않는다
  const bare = d.run(`renderRuleList({ id: 'CVE-B', rule_engines: ['snort2'], rules: {} })`);
  assert.match(bare, /class="rule-eng">Snort 2<\/span>[\s\S]*?<span class="rule-name">ET Open · Snort Community · VulnCheck<\/span><\/span>/);
  assert.doesNotMatch(bare, /라이선스|class="rule-open"|rule-body-btn/);
});

test('탐지 룰 목록 — SIEM 분석 룰(14차): Sentinel MIT · 본문, Elastic 은 이름 · 링크만(본문이 와도 싣지 않는다)', () => {
  const d = dashboard();
  const elUrl = 'https://github.com/elastic/detection-rules/blob/main/rules/linux/execution_cupsd_foomatic_rip_shell_execution.toml';
  const html = d.run(`renderRuleList({ id: 'CVE-2024-47076', rule_engines: ['elastic', 'sentinel'], rules: {
    elastic: [{ engine: 'elastic', source: 'Elastic', license: 'Elastic License 2.0', link_only: true, date: '2026-09-18',
                title: 'Cupsd or <Foomatic-rip> Shell Execution', url: ${JSON.stringify(elUrl)} },
              { engine: 'elastic', source: 'Elastic', license: 'Elastic License 2.0', title: 'Leaked body',
                url: ${JSON.stringify(elUrl + '2')}, code: '[rule]\\nname = "x"' }],
    sentinel: [{ engine: 'sentinel', source: 'Microsoft Sentinel', license: 'MIT',
                 url: 'https://github.com/Azure/Azure-Sentinel/blob/master/Detections/x.yaml', code: 'name: CUPS\\nquery: |\\n  x' }] } })`);
  const items = html.split('<div class="rule-item">').slice(1);
  assert.deepEqual(items.map(x => /class="rule-eng">([^<]+)/.exec(x)[1]), ['Microsoft Sentinel', 'Elastic', 'Elastic'],
                   'Sentinel 이 Elastic 보다 앞(ENGINE_ORDER)');
  assert.match(items[0], /라이선스 <a href="https:\/\/github\.com\/Azure\/Azure-Sentinel\/blob\/master\/LICENSE"[^>]*>MIT ↗<\/a> · © Microsoft Corporation/);
  assert.match(items[0], /rule-body-btn/, 'Sentinel(MIT)은 본문을 싣는다');
  assert.match(items[0], /<span class="rule-name">CUPS<\/span>/, '본문이 있는 룰은 본문의 이름 줄(Sentinel name)에서 이름을 뽑는다(20차)');
  assert.match(items[1], /<span class="rule-name">Cupsd or &lt;Foomatic-rip&gt; Shell Execution<\/span>/, '본문 없는 룰은 export 가 준 제목(escape)');
  assert.match(items[1], /<span class="rule-license">라이선스 /, "출처 이름이 엔진 이름과 같으면(Elastic) 둘째 줄에 되풀이하지 않는다");
  assert.match(items[1], /라이선스 <a href="https:\/\/github\.com\/elastic\/detection-rules\/blob\/main\/LICENSE\.txt"[^>]*>Elastic License 2\.0 ↗/);
  assert.match(items[1], /Elastic License 2\.0 룰이라 본문은 싣지 않습니다/);
  assert.match(items[1], new RegExp(`href="${elUrl.replace(/[.]/g, '\\.')}"[^>]*>원문 ↗`));
  assert.doesNotMatch(items[2], /rule-body-btn|<pre|copy-btn/, 'Elastic 은 export 가 본문을 빼지 못한 옛 행이어도 본문을 싣지 않는다');
});

test('탐지 룰 목록 — VulnCheck 는 Apache-2.0(Snort Community 아님) · 그 룰의 줄 링크, CrowdSec 은 MIT · 본문', () => {
  const d = dashboard();
  const vc = 'alert tcp any any -> any any ( \\\nmsg:"VULNCHECK CVE-2026-0769 Langflow - Attempt"; \\\nsid:12900067; rev:1;)';
  const vcUrl = 'https://github.com/vulncheck-oss/initial-access-community/blob/main/feed/cve-2026-0769/cve-2026-0769.snort.rule#L1-L3';
  const csUrl = 'https://github.com/crowdsecurity/hub/blob/master/appsec-rules/crowdsecurity/vpatch-CVE-2026-0769.yaml';
  const html = d.run(`renderRuleList({ id: 'CVE-2026-0769', rules: {
    crowdsec_appsec: { engine: 'crowdsec_appsec', source: 'CrowdSec', license: 'MIT', ver: '0.2', author: 'crowdsecurity',
                       url: ${JSON.stringify(csUrl)}, code: 'name: crowdsecurity/vpatch-CVE-2026-0769\\nrules:\\n  - zones: [URI]' },
    yara: { engine: 'yara', source: 'VulnCheck Community', license: 'Apache-2.0', author: 'VulnCheck',
            url: 'https://github.com/vulncheck-oss/initial-access-community/blob/main/feed/cve-2026-0769/cve-2026-0769.yara',
            code: 'rule CVE_2026_0769 { condition: true }' },
    network: [{ engine: 'snort2', source: 'VulnCheck Community', license: 'Apache-2.0', url: ${JSON.stringify(vcUrl)},
                code: ${JSON.stringify(vc)} }] } })`);
  const items = html.split('<div class="rule-item">').slice(1);
  assert.deepEqual(items.map(x => /class="rule-eng">([^<]+)/.exec(x)[1]), ['Snort 2', 'CrowdSec AppSec', 'YARA']);
  assert.match(items[0], /<span class="rule-name">VULNCHECK CVE-2026-0769 Langflow - Attempt<\/span><span class="rule-license">VulnCheck Community · SID 12900067 · /);
  assert.match(items[0], /라이선스 <a href="https:\/\/github\.com\/vulncheck-oss\/initial-access-community\/blob\/main\/LICENSE"[^>]*>Apache-2\.0 ↗<\/a> · © 2026 VulnCheck Inc\./);
  assert.doesNotMatch(items[0], /GPLv2|snort\.org/, "'Community' 가 이름에 있어도 Snort Community 가 아니다");
  assert.ok(items[0].includes(`href="${vcUrl}"`), '원문 링크는 그 룰의 줄 범위');
  assert.match(items[1], /<span class="rule-name">crowdsecurity\/vpatch-CVE-2026-0769<\/span><span class="rule-license">CrowdSec · 라이선스 /, 'description 이 없으면 name');
  assert.match(items[2], /<span class="rule-name">CVE_2026_0769<\/span>/, 'YARA 는 rule 이름');
  assert.match(items[1], /라이선스 <a href="https:\/\/github\.com\/crowdsecurity\/hub\/blob\/master\/LICENSE"[^>]*>MIT ↗<\/a> · © 2025 CrowdSecurity/);
  assert.match(items[1], /rule-body-btn/, 'CrowdSec 룰은 본문을 싣는다');
  assert.match(items[2], /라이선스 <a href="https:\/\/github\.com\/vulncheck-oss\/initial-access-community\/blob\/main\/LICENSE"[^>]*>Apache-2\.0 ↗<\/a>/,
               'VulnCheck YARA 는 YARA Forge 처럼 원 저장소 라이선스를 따로 찾지 않는다');
  assert.match(items[2], /rule-body-btn/);
});

test('탐지 룰 목록 — 엔진 · 출처마다 5개만 펼치고 나머지는 접는다, 본문이 같은 Suricata 5 · 7 은 한 줄(11차 보완 2)', () => {
  const d = dashboard();
  const net = [];
  for (let i = 1; i <= 8; i++) {
    net.push({ engine: 'suricata7', source: 'Suricata 7 ET Open', also: ['suricata5'],
               code: `alert http any any -> any any (msg:"ET EXPLOIT NemesIIS M${i}"; sid:${2072930 + i}; rev:1;)` });
  }
  for (let i = 1; i <= 3; i++) {
    net.push({ engine: 'snort2', source: 'Snort 2.9 Community', code: `alert tcp any any -> any any (msg:"SERVER-IIS ${i}"; sid:${67592 + i}; rev:1;)` });
  }
  const html = d.run(`renderRuleList({ id: 'CVE-2026-142748', rule_engines: ['suricata7', 'suricata5', 'snort2'],
    rules: { network: ${JSON.stringify(net)} } })`);
  const shown = html.split('<div class="rule-item">').slice(1);
  assert.doesNotMatch(html, /class="rule-eng">Suricata 5</, 'Suricata 5 는 합친 줄에 적혀 있어 본문 없는 줄을 따로 만들지 않는다');
  assert.equal(shown.length, 5 + 3, '묶음마다 처음 5개는 펼쳐 둔다');
  assert.equal((html.match(/<div class="rule-item rule-extra" data-group="g0" hidden>/g) || []).length, 3, 'ET Open 의 나머지 3개는 접어 둔다');
  assert.match(html, /<button type="button" class="rule-more" data-action="rule-more" data-group="g0" data-more="3" aria-expanded="false">나머지 3개 보기<\/button>/);
  assert.doesNotMatch(html, /data-group="g1"/, '5개 이하인 묶음(Snort Community 3개)은 접지 않는다');
  assert.match(shown[0], /class="rule-eng">Suricata 5 · 7</, '본문이 같아 하나로 실린 룰은 두 판을 함께 적는다');
  assert.match(shown[5], /class="rule-eng">Snort 2</);
  const ids = [...html.matchAll(/id="(d-rule-\d+)"/g)].map(m => m[1]);
  assert.equal(ids.length, 11, '접힌 룰도 본문 칸이 있다');
  assert.equal(new Set(ids).size, ids.length, '본문 칸 id 는 겹치지 않는다');
  assert.ok(html.indexOf('data-more="3"') > html.lastIndexOf('data-group="g0" hidden'), '버튼은 묶음 끝에 — 펼치면 접기 버튼이 마지막 룰 아래');
});

test('탐지 룰 목록 — Sigma · Splunk · YARA 도 엔진마다 다 싣고(12차) 5개 넘으면 접음, Splunk 가 뺀 룰은 그렇게 적음, 옛 dict 도 그림', () => {
  const d = dashboard();
  const sigma = Array.from({ length: 7 }, (_, i) => ({ source: 'SigmaHQ', license: 'DRL 1.1',
    url: `https://github.com/SigmaHQ/sigma/blob/master/rules/r${i}.yml`, code: `title: r${i}` }));
  const gone = { engine: 'splunk', source: 'Splunk ESCU', url: 'https://github.com/splunk/security_content/blob/develop/removed/detections/endpoint/old.yml',
                 code: 'name: old\nstatus: removed' };
  const html = d.run(`renderRuleList({ id: 'CVE-2025-59287', rule_engines: ['sigma', 'splunk', 'yara'], rules: {
    sigma: ${JSON.stringify(sigma)}, splunk: [${JSON.stringify(gone)}],
    yara: { source: 'YARA Forge', license: 'DRL 1.1', license_url: 'https://github.com/Neo23x0/signature-base/blob/x/LICENSE',
            url: 'https://github.com/Neo23x0/signature-base/blob/x/y.yar#L1-L3', code: 'rule y {}' } } })`);
  const shown = html.split('<div class="rule-item">').slice(1);
  assert.deepEqual(shown.map(x => /class="rule-eng">([^<]+)/.exec(x)[1]), ['Sigma', 'Sigma', 'Sigma', 'Sigma', 'Sigma', 'Splunk ESCU', 'YARA'],
                   '근거 표와 같은 엔진 순서 · Sigma 는 5개만 펼침');
  assert.match(html, /data-action="rule-more" data-group="g0" data-more="2"[^>]*>나머지 2개 보기</);
  assert.match(shown[5], /class="rule-eng">Splunk ESCU<small>Splunk가 뺀 <span class="tip-nw">룰<button type="button" class="info-tip"[^>]*><svg [^]*?<\/svg><\/button><\/span><\/small>/);
  assert.match(shown[5], /Splunk가 ESCU에서 뺀 탐지입니다\. 지금 배포되는 ESCU에는 없어 참고용으로 싣습니다/);
  assert.doesNotMatch(shown[0], /Splunk 가 뺀/, '다른 룰에는 적지 않는다');
  assert.match(shown[6], /rule y \{\}/, '엔진마다 하나 싣던 때의 dict 도 그린다');
});

test('대시보드 — 전체 데이터 전에 CI 사전 계산으로 먼저 그리고, 숫자는 같다', () => {
  const live = dashboard();
  live.run('renderDashboard();');
  const liveCorr = live.el('dash-corr').innerHTML;
  const fx = { cves: readJson('dashboard_cves.json'), stats: readJson('dashboard_stats.json'),
               products: readJson('dashboard_products.json'), packages: readJson('dashboard_packages.json') };
  const ctx = build(Object.assign({ lifecycle: readJson('lifecycle_sample.json'), aliases: ALIASES }, fx),
                    new Date(`${TODAY}T12:00:00Z`));
  const early = withFixture(loadDashboard(FULL));
  early.ctx.__ctx = ctx;
  early.run('allCves = []; dataReady = false; setContext(__ctx); renderDashboard();');
  assert.equal(early.el('dash-meta').title, '미리 계산한 값');
  const earlyCorr = early.el('dash-corr').innerHTML;
  const nums = html => [...html.matchAll(/corr-n">([\d,]+)</g)].map(m => m[1]);
  assert.deepEqual(nums(earlyCorr), nums(liveCorr));
  early.run("statsData = Object.assign({}, statsData, { generated_at: 'other' }); renderDashboard();");
  assert.match(early.el('dash-corr').innerHTML, /불러오는 중/, '다른 판의 사전 계산은 쓰지 않는다');
});

test('사전 계산 매핑 — 지문이 맞으면 쓰고, 결과는 직접 매칭과 같다', () => {
  const fx = { cves: readJson('dashboard_cves.json'), stats: readJson('dashboard_stats.json'),
               products: readJson('dashboard_products.json'), packages: readJson('dashboard_packages.json') };
  const lcData = readJson('lifecycle_sample.json');
  const ctx = build(Object.assign({ lifecycle: lcData, aliases: ALIASES }, fx), new Date(`${TODAY}T12:00:00Z`));
  const plain = dashboard();
  const pre = withFixture(loadDashboard(FULL));
  Object.assign(pre.ctx, { __ctx: ctx, __raw: fx, __lc: [lcData, ALIASES] });
  pre.run(`rawFiles.products = __raw.products; rawFiles.packages = __raw.packages; setContext(__ctx);
           setLifecycle(__lc[0], __lc[1]); lcToday = ${JSON.stringify(TODAY)}; dataReady = true;`);
  assert.equal(pre.run('contextValid'), true);
  for (const c of fx.cves) {
    const q = `JSON.stringify((r => ({ e: r.entries.map(e => [e.slug, e.rel.cycle, e.via]), u: r.unresolved, n: r.untracked, p: r.partial }))(cveLifecycle(allCves.find(x => x.id === ${JSON.stringify(c.id)}))))`;
    assert.equal(pre.run(q), plain.run(q), c.id);
  }
  pre.run("rawFiles.products = Object.assign({}, rawFiles.products, { generated_at: 'changed' }); validateContext();");
  assert.equal(pre.run('contextValid'), false, '영향 제품 파일이 바뀌면 사전 계산 매핑을 버린다');
});

test('목록 — 5칸, 출처가 확인한 것만 칩, 없음 · 미확인은 빈칸', () => {
  const d = dashboard();
  filterIds(d, '');
  const html = d.el('cve-table-body').innerHTML;
  const row = id => html.split('<tr ').find(r => r.includes(`data-id="${id}"`));
  assert.equal(rowIds(html).length, 16);
  assert.equal((row(cve(1)).match(/<td /g) || []).length, 5, 'CVE · 요약·영향 제품 · CVSS·EPSS · 위협 신호 · 탐지·수정');
  assert.doesNotMatch(html, /c-lc/, '지원 상태 칸은 없다');
  assert.match(row(cve(1)), /ev-chip ev-exploit[^>]*><i><\/i>KEV<\/span>/, '악용 근거는 출처 이름으로 짧게');
  assert.match(row(cve(1)), /class="badge badge-sev sev-Critical"[^>]*>Critical</, 'CVSS 등급 이름은 표준 이름 그대로');
  assert.match(row(cve(1)), /ev-chip ev-exploit[^>]*><i><\/i>랜섬웨어<\/span>/, '랜섬웨어는 따로 한 칩');
  assert.match(row(cve(1)), /ev-chip ev-weapon[^>]*><i><\/i>MSF<\/span>/);
  assert.match(row(cve(2)), /ev-chip ev-weapon[^>]*><i><\/i>EDB<\/span>/);
  assert.doesNotMatch(row(cve(2)), /ev-exploit/, 'nuclei · EDB 만으로 악용 근거가 되지 않는다');
  assert.match(row(cve(6)), /ev-chip ev-auto/);
  assert.match(row(cve(12)), /<span class="c-none" aria-label="확인된 위협 신호 없음"><\/span>/, '신호가 없으면 빈칸');
  // 없는 점수는 '—'(사유는 마우스 설명 · 읽어 주기), 휴대폰 카드에서만 보이는 점수 이름(sc-k) — 21차
  assert.match(row(cve(5)), /<span class="sc-num sc-none" title="CVSS 점수가 없습니다\. 0점이 아니라 미확인입니다\." aria-label="CVSS 점수 없음"><span class="sc-k">CVSS <\/span>—<\/span>/, 'CVSS 0 은 미확인');
  assert.match(row(cve(5)), /class="badge badge-sev sev-None"[^>]*>점수 없음</, "점수가 없으면 배지는 'None' 이 아니라 '점수 없음'");
  assert.match(row(cve(16)), /class="sc-sub sc-none"[^>]*aria-label="EPSS 미채점"><span class="sc-k">EPSS <\/span>—</, 'EPSS 0 은 미확인');
  assert.match(row(cve(5)), /class="sc-sub"[^>]*><span class="sc-k">EPSS <\/span>0\.04%</, '0.1% 미만은 0.0% 로 적지 않는다');
  assert.deepEqual(['epssPct(0.99999, 1)', 'epssPct(0.99999, 2)', 'epssPct(1, 1)', 'epssPct(0.1234, 2)'].map(x => d.run(x)),
                   ['99.9', '99.99', '100.0', '12.34'], '1 미만 확률을 100% 로 반올림하지 않는다');
  assert.match(row(cve(8)), /class="df df-fix"[^>]*>수정 버전</, 'OSV 수정 버전');
  assert.doesNotMatch(row(cve(3)), /df-fix/, '수정 기록 없음은 빈칸 (상세에 기록 없음으로)');
  assert.match(row(cve(1)), /class="df df-det" title="Sigma 탐지 룰이 있습니다\.[^"]*">Sigma<\/span>/, '탐지 룰은 엔진 이름으로');
  assert.doesNotMatch(row(cve(1)), />탐지 룰</, "엔진을 가리지 않는 '탐지 룰' 태그 하나는 없다");
  assert.match(row(cve(2)), /class="df df-chk" title="nuclei 점검 템플릿[^"]*">nuclei<\/span>/, 'nuclei 는 점검 템플릿 모양으로 따로');
  assert.doesNotMatch(row(cve(2)), /df-det/, 'nuclei 만 있으면 탐지 룰 태그는 없다');
  assert.doesNotMatch(row(cve(9)).split('class="c-def"')[1], /df-det|df-chk|미확인/, '어떤 룰인지 모르는 행은 빈칸 (상세에서 미확인 사유)');
  assert.match(row(cve(4)), /ev-chip ev-exploit[^>]*><i><\/i>VulnCheck · SSVC<\/span>/, "출처가 여럿이면 다 적는다('외 N' 이 아니라, 21차)");
  assert.match(row(cve(14)), /<td class="c-threat"[^>]*><span class="ev-chips">[^]*lc-badge lc-ACTIVE[^>]*>기본 지원(<b>\d+개<\/b>)?<\/span>/,
               '지원 상태는 알 때만 위협 신호 칸의 칩으로 — 한국어 상태 이름, 릴리스 이름은 설명에(21차)');
  assert.doesNotMatch(row(cve(5)), /lc-badge/, '지원 상태를 모르면 칩 없음');
  // 둘째 줄 — 취약점 유형(칩) · 영향 제품 · 영향 버전 · 요약 한 조각
  assert.match(row(cve(3)), /class="c-prod"[^>]*><button type="button" class="c-type" data-action="info-tip" data-tip="크로스 사이트 스크립팅 — 입력값이 웹 페이지에 그대로 실려 방문자 브라우저에서 스크립트가 실행되는 결함 \(CWE-79 Improper Neutralization of Input During Web Page Generation \('Cross-site Scripting'\)\)" title="크로스 사이트 스크립팅 — 입력값이 웹 페이지에 그대로 실려 방문자 브라우저에서 스크립트가 실행되는 결함 \(CWE-79 Improper Neutralization of Input During Web Page Generation \('Cross-site Scripting'\)\)" aria-expanded="false">크로스 사이트 스크립팅<\/button>PHP<span class="c-ver"> · 8\.1\.\*부터 8\.1\.29 이전 외 1<\/span><span class="c-snip"> · fixture description 3<\/span><\/div>/,
               "유형 칩(누르면 풀이, 21차) · 제조사 첫 낱말로 시작하는 제품 이름은 제품만('PHP Group PHP' → 'PHP') · 영향 버전 한 줄 표기('부터'는 붙여 쓴다) · 요약 조각");
  assert.match(row(cve(1)), /<button type="button" class="c-type"[^>]*>메모리 범위 밖 쓰기<\/button>/);
  assert.match(row(cve(6)), /Oracle Java SE<span class="c-ver"> · 8u112<\/span>/, '단일 버전');
  assert.doesNotMatch(row(cve(6)), /c-type/, 'CWE 가 없으면 유형 칩 없음');
  assert.match(row(cve(1)), /class="c-date" title="CVE 공개일 2026-09-19 · CVE 레코드 갱신 미확인\. Argus가 알림을 보낸 CVE는 알림 시각이 상세의 기술 정보에 있습니다\."><span class="c-date-k">공개 <\/span>2026-09-19<\/span>/,
               "CVE 번호 아래 날짜는 알림 시각이 아니라 CVE 공개일 ('공개' 글자는 카드에서만 보인다, 갱신 시각을 모르면 미확인)");
  assert.doesNotMatch(html, /badge-kev|badge-msf/, '예전 위협 배지 스타일을 쓰지 않는다');
  filterIds(d, "activeFilters.search = 'nomatch';");
  assert.match(d.el('cve-table-body').innerHTML, /colspan="5" class="empty-state"/, '5칸');
});

test('목록 — 알림 등급 정렬이면 등급이 바뀌는 곳과 쪽 맨 위에 구분 줄(이름 · 건수 · 기준)', () => {
  const d = dashboard();
  filterIds(d, '');
  const html = d.el('cve-table-body').innerHTML;
  const groups = [...html.matchAll(/<tr class="grp-row grp-(T\d)"><td colspan="5">[^]*?<b>([^<]+)<\/b><span class="grp-n">(\d+)건<\/span><button type="button" class="info-tip" data-action="info-tip" data-tip="([^"]+)"[^>]*><svg [^]*?<\/svg><\/button><\/td><\/tr>/g)]
    .map(m => [m[1], m[2], Number(m[3]), m[4].endsWith(' 같은 등급 안에서는 CISA KEV를 먼저, 그다음 최근 공개 · 높은 EPSS 순으로 놓습니다.')]);
  assert.deepEqual(groups, [['T0', '관측된 악용', 3, true], ['T1', '악용 임박', 5, true], ['T2', '관찰', 6, true], ['T3', '신호 없음', 2, true]]);
  const descOf = tier => (html.match(new RegExp(`grp-${tier}"><td[^>]*>[^]*?data-tip="([^"]*)"`)) || [])[1];
  assert.equal(descOf('T0'), 'CISA KEV · VulnCheck KEV · CISA SSVC가 악용을 보고한 CVE입니다. 바로 알림을 보냅니다. 같은 등급 안에서는 CISA KEV를 먼저, 그다음 최근 공개 · 높은 EPSS 순으로 놓습니다.',
               'Metasploit 은 T0 설명에 없다 (T1 으로 옮김)');
  assert.match(descOf('T1'), /^악용 보고는 아직 없지만 Metasploit · Exploit-DB · nuclei 점검 템플릿이 공개됐거나, AI가 찾은 취약점이거나, EPSS 상위 1%인 CVE입니다\. 바로 알림을 보냅니다\./);
  // 구분 줄 바로 다음 행이 그 등급의 첫 행
  for (const [tier] of groups) {
    const after = html.slice(html.indexOf(`grp-${tier}`));
    assert.match(after.slice(after.indexOf('</tr>')), new RegExp(`^</tr><tr data-severity="[^"]+" data-tier="${tier}"`), tier);
  }
  assert.equal(rowIds(html).length, 16, '구분 줄은 CVE 행으로 세지 않는다');
  filterIds(d, "activeFilters.search = 'has:kev';");
  assert.match(d.el('cve-table-body').innerHTML, /grp-T0[^]*?<span class="grp-n">3건<\/span>/, '건수는 지금 조건의 결과');
  filterIds(d, "sortField = 'cvss';");
  assert.doesNotMatch(d.el('cve-table-body').innerHTML, /grp-row/, '다른 정렬에서는 구분 줄 없음');
  d.run("sortField = 'tier'; currentPage = 1; filteredCves = allCves.slice().sort(compareCves); renderTable();");
  assert.equal(d.run('listColumns()'), 5, '표를 그리기 전(칸 너비를 모름)에는 전체 칸 수');
});

test('목록 — 기본 정렬은 CVE 번호순(최신 번호 먼저), 머리글 · 정렬 메뉴의 공개일순', () => {
  const d = dashboard();
  assert.deepEqual([d.run('sortField'), d.run('sortDir')], ['id', -1], '처음 연 목록의 정렬');
  d.run('currentPage = 1; filteredCves = allCves.slice().sort(compareCves);');
  assert.deepEqual(d.run('filteredCves.map(c => c.id)'), Array.from({ length: 16 }, (_, i) => cve(16 - i)));
  // 2010년처럼 옛 연도로 늦게 발급된 번호는 연도 순서대로 아래에 온다
  d.run("allCves = allCves.concat([Object.assign({}, allCves[0], { id: 'CVE-2010-20111' }), Object.assign({}, allCves[0], { id: 'CVE-2026-100000' })]);");
  d.run('filteredCves = allCves.slice().sort(compareCves);');
  const order = d.run('filteredCves.map(c => c.id)');
  assert.deepEqual([order[0], order[order.length - 1]], ['CVE-2026-100000', 'CVE-2010-20111'], '번호는 숫자로 (자릿수가 달라도)');
  // 공개일 최신순 — 같은 날은 알림 시각 최신순, 공개일이 없으면 맨 아래
  const pub = dashboard();
  pub.run("allCves.find(c => c.id === 'CVE-2026-0003').published = '';");
  pub.run("setSort('published');");
  const ids = pub.run('filteredCves.map(c => c.id)');
  assert.deepEqual(ids.slice(0, 3), [cve(16), cve(15), cve(14)], '2026-09-19 공개 — 같은 날은 알림 시각 최신순');
  assert.deepEqual(ids.slice(-4), [cve(6), cve(5), cve(11), cve(3)], '08-19 · 08-13 · 08-01, 공개일 없음은 맨 아래');
  pub.run("sortBy('published');");
  assert.equal(pub.run('sortDir'), 1, '머리글을 다시 누르면 오래된 순');
});

test('알림 등급순 — 같은 등급 안은 CISA KEV 먼저, 그다음 공개일 최신 · EPSS 높은 순', () => {
  const d = dashboard();
  d.run("setSort('tier');");
  assert.deepEqual(d.run('filteredCves.map(c => c.id)'),
    [1, 10, 4, 14, 2, 7, 5, 11, 8, 3, 13, 15, 9, 6, 12, 16].map(cve),
    'T0: KEV(1 · 10, EPSS 높은 순) 다음 VulnCheck(4) / T1 · T2: 공개일 최신, 같은 날은 EPSS 높은 순 · 그것도 같으면 알림 시각 최신순(15 · 9)');
  assert.equal(d.run('sortDir'), 1, '등급은 T0 먼저');
  // KEV 가 공개일보다 앞선다 — 오래된 KEV 가 새 VulnCheck 보다 위
  d.run("allCves.find(c => c.id === 'CVE-2026-0010').published = '2020-01-01'; applyFilters();");
  assert.deepEqual(d.run('filteredCves.slice(0, 3).map(c => c.id)'), [cve(1), cve(10), cve(4)]);
});

test('갱신 최신순 — CVE 레코드 갱신 시각 순, 첫 칸 날짜 · 머리글이 갱신으로 바뀌고 마우스 설명에는 둘 다', () => {
  const d = dashboard();
  d.run(`(() => { const set = (n, v) => { allCves.find(c => c.id === 'CVE-2026-' + String(n).padStart(4, '0')).record_updated = v; };
    set(3, '2026-11-24T01:00:00Z'); set(9, '2026-11-23T23:59:59Z'); set(1, '2025-01-02T03:04:05Z'); })()`);
  // 날짜 머리글 버튼 — 가짜 DOM 은 querySelector 가 늘 null 이라 이 테스트에서만 하나 끼운다
  d.run(`__btn = { textContent: '공개', title: '', dataset: { sort: 'published' }, classList: { add() {}, remove() {} } };
         document.querySelector = sel => (sel === '.cve-table .th-date' ? __btn : null);`);
  d.run("setSort('record');");
  assert.deepEqual(d.run('filteredCves.slice(0, 3).map(c => c.id)'), [cve(3), cve(9), cve(1)], '늦게 갱신된 순, 갱신 시각을 모르는 행은 그 뒤');
  assert.deepEqual([...d.run('[__btn.textContent, __btn.dataset.sort, __btn.title]')], ['갱신', 'record', 'CVE 레코드 갱신일 순']);
  const html = d.el('cve-table-body').innerHTML;
  const row = id => html.split('<tr ').find(r => r.includes(`data-id="${id}"`));
  assert.match(row(cve(3)), /title="CVE 공개일 2026-09-19 · CVE 레코드 갱신 2026-11-24 01:00 UTC\.[^"]*"><span class="c-date-k">갱신 <\/span>2026-11-24<\/span>/,
               '첫 칸은 갱신일(UTC 날짜), 마우스 설명에는 공개일 · 갱신 시각 둘 다');
  assert.match(row(cve(5)), /<span class="c-date-k">갱신 <\/span>-<\/span>/, '갱신 시각을 모르면 -');
  d.run("sortBy('record');");
  assert.equal(d.run('sortDir'), 1, '머리글을 다시 누르면 오래된 순');
  // 다른 정렬로 가면 첫 칸과 머리글이 공개일로 돌아온다
  d.run("setSort('cvss');");
  assert.deepEqual([...d.run('[__btn.textContent, __btn.dataset.sort]')], ['공개', 'published']);
  assert.match(d.el('cve-table-body').innerHTML.split('<tr ').find(r => r.includes(`data-id="${cve(3)}"`)),
               /<span class="c-date-k">공개 <\/span>2026-09-19<\/span>/);
});

test('상세 시각 — CVE 공개 · CVE 레코드 갱신, Argus 알림 시각은 알림을 보낸 CVE 에만 (내부 저장 시각은 내지 않는다)', () => {
  const d = dashboard();
  d.run(`(() => { const c1 = allCves.find(c => c.id === 'CVE-2026-0001');
    c1.record_updated = '2026-11-23T14:05:12Z'; c1.alerted = '2026-11-24T10:59:51+09:00'; c1.updated = '2026-11-24T12:00:00+09:00'; })()`);
  d.run("showDetail('CVE-2026-0001')");
  const body = unesc(d.el('modal-body').innerHTML);
  assert.match(body, /레코드 시각<\/span><span class="detail-value">CVE 공개 2026-09-19 · CVE 레코드 갱신 2026-11-23 14:05 UTC · Argus 알림 2026-11-24 01:59 UTC<\/span>/);
  assert.match(body, /<span>CVE 레코드 갱신 <b>2026-11-23 14:05 UTC<\/b><\/span>/, '데이터 기준 시각도 CVE 레코드 갱신');
  assert.doesNotMatch(body, /Argus 레코드 갱신|2026-11-24 03:00 UTC/, 'Argus 가 행을 다시 저장한 시각(updated)은 내지 않는다');
  d.run("showDetail('CVE-2026-0003')");
  const plain = unesc(d.el('modal-body').innerHTML);
  assert.match(plain, /CVE 공개 2026-09-19 · CVE 레코드 갱신 미확인<\/span>/, '알림을 보낸 적 없으면 알림 시각을 적지 않는다 · 갱신 시각을 모르면 미확인');
});

test('영향 버전 한 줄 표기 — 수집 단계 형식을 줄이고, 하한이 없으면 상한만', () => {
  const d = dashboard();
  const short = v => d.run(`ArgusViewModel.shortVersions(${JSON.stringify(v)})`);
  assert.equal(short('0 부터 1.2.3 이전'), '1.2.3 이전', '하한 0 은 적지 않는다');
  assert.equal(short('unspecified 부터 12.2 이전'), '12.2 이전');
  assert.equal(short('1.0 부터 1.4 이하'), '1.0부터 1.4 이하', "'부터'는 앞 버전에 붙여 쓴다(21차)");
  assert.equal(short('1.0 부터 1.4 이전, 2.0 부터 2.3 이전, 3.0 부터 3.1 이전'), '1.0부터 1.4 이전 외 2');
  assert.equal(short('16 (단일 버전), 15 (단일 버전), 14 (단일 버전), 13 (단일 버전), 12 (단일 버전)'), '16, 15, 14, 13 외 1', '단일 버전은 넷까지');
  assert.equal(short('1da177e4c3f41524e886b7f1b8a0c1fc7321cac2 (단일 버전)'), '커밋 1da177e', '커밋 해시는 짧게');
  assert.equal(short('모든 버전'), '모든 버전');
  assert.equal(short('정보 없음'), '', '없으면 비운다');
  assert.equal(short('n/a (단일 버전)'), '');
  // 경계가 같은 구간 — 'A 부터 A 이하' 는 그 버전 하나, 'A 부터 A 이전' 은 'A 이전'
  assert.equal(short('9.7.0 부터 9.7.0 이하, 9.6.0 부터 9.6.3 이하'), '9.7.0 외 1');
  assert.equal(short('152.0.7977.82 부터 152.0.7977.82 이전'), '152.0.7977.82 이전');
});

test('조건 칩 · 검색어 이동 · URL — 필터 상태는 검색줄 한 곳에만', () => {
  const d = dashboard();
  d.run(RESET);
  d.run("toggleQueryTerm('has:cisa-kev')");
  assert.equal(d.run('activeFilters.search'), 'has:cisa-kev');
  d.run("toggleQueryTerm('lifecycle:eol')");
  assert.equal(d.run('activeFilters.search'), 'has:cisa-kev lifecycle:eol');
  assert.deepEqual(ids(d.run('filteredCves.map(c => c.id)')), [cve(10)]);
  d.run("toggleQueryTerm('has:cisa-kev')");
  assert.equal(d.run('activeFilters.search'), 'lifecycle:eol');
  d.run("activeFilters.cvssMin = 9.5; activeFilters.vendor = 'acme'; goToQuery('has:exploit no:patch')");
  assert.equal(d.run('currentView'), 'cves');
  assert.equal(d.run('activeFilters.cvssMin'), null, '대시보드에서 오면 다른 필터를 푼다');
  assert.deepEqual(ids(d.run('filteredCves.map(c => c.id)')), [cve(3)]);
  assert.match(d.run('history.last'), /view=cves/);
  assert.match(decodeURIComponent(d.run('history.last')).replace(/\+/g, ' '), /q=has:exploit no:patch/);
  d.run("switchView('dashboard')");
  assert.doesNotMatch(d.run('history.last'), /view=|q=/, '대시보드는 기본 화면이라 URL 에 남기지 않는다');
});

test('자동완성 — 필드와 값을 제안한다', () => {
  const d = dashboard();
  const vals = f => d.run(`suggestValues(${JSON.stringify(f)}).map(x => x[0])`);
  assert.ok(vals('has').includes('cisa-kev'));
  for (const v of ['snort', 'suricata', 'sigma', 'yara', 'splunk', 'nuclei', 'detection', 'weaponized', 'conflict']) {
    assert.ok(vals('has').includes(v), `has:${v} 제안`);
  }
  for (const v of ['msf', 'rules', 'patched']) assert.ok(!vals('has').includes(v), `지운 예전 값 has:${v} 는 제안하지 않는다`);
  assert.match(d.run("suggestValues('has').find(x => x[0] === 'nuclei')[1]"), /점검 템플릿 \(탐지 룰 아님\)/);
  assert.ok(vals('corr').includes('kev_eol'));
  assert.ok(vals('no').includes('patch'));
  assert.ok(vals('lifecycle').includes('eol'));
  d.run('buildVendorFilter();');
  assert.ok(vals('vendor').includes('microsoft'));
});

// 상세 본문의 칸 — 위에서부터 이 순서. 칸 하나는 다음 칸이 시작하는 곳까지.
// 대응 순서(20차) — 확인된 사실 → 조치 · 제품 → 탐지 룰 → AI 분석 → 수명주기 · 근거 · 기술 정보
const DETAIL_SECS = ['d-threat', 'd-remedy', 'd-product', 'd-rules', 'd-ai', 'd-lifecycle', 'd-evidence', 'd-tech'];
function detailSec(body, id) {
  const start = body.indexOf(`id="${id}"`);
  const ends = DETAIL_SECS.map(x => body.indexOf(`id="${x}"`)).filter(i => i > start);
  return body.slice(start, ends.length ? Math.min(...ends) : body.length);
}
// 가짜 브라우저 기록 — pushState 를 받고, 주소를 실제처럼 바꾼다(뒤로 가기 시험용).
function trackHistory(d) {
  d.run(`history.pushed = [];
    history.pushState = function (state, title, url) { this.pushed.push(String(url)); this.last = String(url); location.href = String(url); };
    history.replaceState = function (state, title, url) { this.last = String(url); location.href = String(url); };`);
}
const edit = (d, changes) => d.run(`(() => { const ch = ${JSON.stringify(changes)};
  for (const [n, o] of Object.entries(ch)) Object.assign(allCves.find(c => c.id === 'CVE-2026-' + String(n).padStart(4, '0')), o); })()`);

test('상세 — 머리글 수치 → 확인된 위협 신호 → 조치 · 영향 제품 → 접어 둔 탐지 룰 · AI · 수명주기 · 근거 · 기술 정보(20차)', () => {
  const d = dashboard();
  d.run(`allCves.find(c => c.id === 'CVE-2026-0001').analysis = { root_cause: 'AI-ROOT-CAUSE-TEXT', mitigation: ['AI-STEP'] };`);
  d.run("showDetail('CVE-2026-0001')");
  const body = d.el('modal-body').innerHTML;
  const order = DETAIL_SECS.map(id => body.indexOf(`id="${id}"`));
  assert.ok(order.every(i => i >= 0), `섹션 모두 있음 ${order}`);
  assert.deepEqual(order, [...order].sort((a, b) => a - b), '확인된 사실 → 조치 · 제품 → 탐지 룰 → AI → 참고 칸');
  for (const id of ['d-rules', 'd-ai', 'd-lifecycle', 'd-evidence', 'd-tech']) {
    assert.match(body, new RegExp(`<details class="d-sec d-fold[^"]*" id="${id}">`), `${id} 는 접어 둔다`);
  }
  assert.doesNotMatch(body, /<details[^>]* open/, '처음에는 모두 접혀 있다');
  const sec = id => detailSec(body, id);
  assert.match(sec('d-threat'), /yes-row ans-exploitation[\s\S]*?CISA KEV 등재/);
  assert.match(sec('d-threat'), /yes-row ans-weaponization[\s\S]*?Metasploit 모듈 1개/);
  assert.match(sec('d-threat'), /yes-row ans-ransomware/);
  assert.match(sec('d-threat'), /yes-row ans-detection[\s\S]*?Sigma[\s\S]*?<button type="button" class="link-btn is-jump" data-open="rules">탐지 룰 칸<\/button>/,
               '탐지 룰 줄은 위협 신호 안에, 룰 목록은 탐지 룰 칸으로 옮겨 간다');
  assert.match(sec('d-rules'), /<summary><span class="f-title">탐지 룰<\/span><small>Sigma 1<\/small>[\s\S]*?class="rule-list"/, '칸 이름 옆에 엔진별 개수');
  assert.doesNotMatch(sec('d-threat'), /yes-row ans-remediation/, 'OSV 기록이 없으면 확인된 줄에 없다');
  assert.match(sec('d-threat'), /없음 0 · 미확인 3/, '없음 · 미확인은 한 줄로 접는다');
  assert.match(sec('d-threat'), /st-chip st-unknown[^>]*>수정 버전 <b>미확인<\/b>/, 'OSV 기록 없음 → 미확인');
  assert.doesNotMatch(sec('d-threat'), /ctx-chip/, '신호 조합은 위협 신호 칸에서 뺐다(20차)');
  assert.match(sec('d-evidence'), /class="ctx-chip" data-query="has:cisa-kev has:ransom"/, '신호 조합 → 같은 조건 목록(출처별 근거 · Argus 계산 결과)');
  assert.match(sec('d-threat'), /ev-row ev-hit[\s\S]*?CISA KEV[\s\S]*?미 연방기관 기한 2026-10-10/);
  assert.match(sec('d-threat'), /ev-row ev-miss[\s\S]*?VulnCheck KEV/);
  assert.match(sec('d-threat'), /ev-row ev-unknown[\s\S]*?CISA SSVC[\s\S]*?판정 없음/);
  assert.doesNotMatch(sec('d-threat'), /id="d-panel-detection"/, '룰 목록이 있으면 탐지 룰 출처 표 칸은 따로 두지 않는다');
  assert.match(sec('d-product'), /Windows 11 version 22H3[\s\S]*?연결 안 됨/, '22H3 은 연결하지 않는다');
  assert.match(sec('d-product'), /제품 이름 규칙 · 자동 연결/);
  assert.match(sec('d-product'), /microsoft:windows_server_2019/, '정규화 키(CPE 형식) — CPE 원문이 아님을 밝힌다');
  assert.match(sec('d-product'), /<summary>제품 1개 더 보기<\/summary>/, '셋이 넘으면 접는다');
  assert.match(sec('d-lifecycle'), /Microsoft Windows Server[\s\S]*<b>2019<\/b>/);
  assert.match(sec('d-lifecycle'), /사유: endoflife\.date에 없는 제품/);
  assert.match(sec('d-remedy'), /<div class="d-line"><span class="d-k">CISA KEV<\/span><div class="d-kev"><div>미 연방기관 기한 <span class="tip-nw">2026-10-10<button type="button" class="info-tip"[^>]*><svg [^]*?<\/svg><\/button><\/span><\/div><details class="d-mini"><summary>필요 조치<\/summary>/, '다른 줄과 같은 이름 | 값 꼴 — 누구의 기한인지 값에, 필요 조치는 접어 둔다(20차)');
  assert.match(sec('d-remedy'), /data-tip="CISA가 미국 연방 민간기관에 정한 조치 기한입니다\(BOD 22-01, 2026-06-10부터 BOD 26-04\)\. 다른 기관 · 기업의 의무 기한은 아니며/);
  assert.doesNotMatch(sec('d-remedy'), /남음|지남|>CISA 원문</, "'N일 지남'은 없고, 원문이 없으면 원문이라고 하지 않는다");
  assert.match(sec('d-evidence'), /EXPLOITATION_CONFIRMED=yes/);
  assert.match(sec('d-evidence'), /RANSOMWARE=yes/);
  assert.match(sec('d-evidence'), /endoflife\.date/);
  assert.match(sec('d-evidence'), /출처 날짜와 수집 시각<\/small><button type="button" class="info-tip"[^>]*data-tip="출처 날짜는 출처가 준 날짜입니다[^"]*수집 시각은 그 값을 담은 데이터를 만든 시각입니다\."/, '설명은 i 아이콘에(19차 2차) — 휴대폰에서는 표 머리글이 숨으므로 칸 제목 옆에');
  assert.doesNotMatch(sec('d-evidence'), /<p class="d-note">출처 날짜는/, '표 아래 늘 보이던 설명 문단은 없앴다');
  assert.match(sec('d-tech'), /원문을 불러오는 중/, '원문을 아직 못 받았으면 받는 중이라고 적는다');
  assert.match(sec('d-ai'), /AI 작성 · 참고용/);
  assert.match(sec('d-ai'), /AI-ROOT-CAUSE-TEXT/);
  const beforeAi = body.slice(0, body.indexOf('id="d-ai"'));
  assert.doesNotMatch(beforeAi, /AI-ROOT-CAUSE-TEXT|AI-STEP/, 'AI 분석은 사실 · 판정 칸에 섞이지 않는다');
  assert.match(d.el('modal-sev-badge').innerHTML, /Argus · 관측된 악용/, '알림 등급은 Argus 판정으로 표기');
  assert.match(d.el('modal-sev-badge').innerHTML,
               /<details class="tier-menu"><summary class="badge badge-tier tier-T0"[^>]*>Argus · 관측된 악용<span class="tier-caret"[^]*<div class="tier-pop"><b>알림 등급 근거<\/b><ul><li>CISA KEV<\/li><\/ul><small>알림을 보낼지 정하는 기준이며 점수가 아닙니다\.<\/small><\/div><\/details>/,
               '등급 배지를 누르면 근거');
  assert.equal(d.el('modal-title').textContent, '테스트 취약점 1', '제목 칸에는 제목 글자만');
  assert.equal(d.el('modal-type').hidden, false);
  assert.equal(d.el('modal-type').innerHTML.replace(/<[^>]*>/g, ''), '메모리 범위 밖 쓰기', '제목 옆 유형(글자는 이름뿐 — i 는 그림)');
  assert.equal(d.el('modal-type').title, '메모리 범위 밖 쓰기 — 할당된 메모리 범위 밖에 데이터를 쓰는 결함 (CWE-787 Out-of-bounds Write)');
  assert.match(d.el('modal-summary').innerHTML, /origin-tag[^>]*>제목 번역 · 요약 원문</,
               '원문 파일 전에는 글자로만 판단 — 한국어 제목은 번역, 영문 요약은 원문');
  const facts = d.el('modal-scores').innerHTML;
  assert.match(facts, /CVSS 3\.1<\/span><span class="vl">9\.8 <span class="band band-Critical">Critical/);
  assert.match(facts, /<div class="fact is-kev" title="실제 악용이 확인돼 CISA KEV 목록에 오른 날"><span class="lbl">CISA KEV 등재<\/span><span class="vl"><span class="vl-unknown">불러오는 중<\/span><\/span><\/div>/, '등재일 파일을 받기 전');
  assert.doesNotMatch(facts, /조치 기한|기한|남음|지남/, '미 연방기관 기한은 머리글에 두지 않는다(조치 칸에서 설명과 함께)');
  assert.doesNotMatch(facts, /취약점 유형|영향 제품/, '머리글에는 영향 제품 · 취약점 유형 칸을 두지 않는다(20차 — 아래 칸과 겹침)');
  assert.match(d.el('modal-type').innerHTML, /^메모리 범위 밖 쓰기<button type="button" class="info-tip" data-action="info-tip" data-tip="메모리 범위 밖 쓰기 — 할당된 메모리 범위 밖에 데이터를 쓰는 결함 \(CWE-787 Out-of-bounds Write\)"/,
               '유형 풀이는 제목 옆 유형의 i 에');
  assert.match(sec('d-tech'), /<span class="detail-label">취약점 유형<\/span><span class="detail-value ty-line"><b>메모리 범위 밖 쓰기<\/b><span class="ty-explain">할당된 메모리 범위 밖에 데이터를 쓰는 결함<\/span><span class="ty-ids"><a href="https:\/\/cwe\.mitre\.org\/data\/definitions\/787\.html"/,
               '기술 정보 — 이름 · 한 줄 풀이 · 번호(MITRE 설명)');
  assert.equal(d.el('detail-origin').textContent, '대시보드', '돌아가기 = 들어오기 전 화면');
});

test('상세 AI 분석 — 악용 현황 · 지금 할 일 · 노출 확인 · 탐지 방법을 먼저(13차), 판 8 이하는 대응 방안', () => {
  const d = dashboard();
  const show = analysis => {
    d.ctx.__an = analysis;
    d.run("allCves.find(c => c.id === 'CVE-2026-0001').analysis = __an; showDetail('CVE-2026-0001');");
    const body = d.el('modal-body').innerHTML;
    const ai = detailSec(body, 'd-ai');
    return { body, ai, keys: [...ai.matchAll(/<div class="analysis-key">([^<]*)<\/div>/g)].map(m => m[1]) };
  };
  const now = show({ rule: 9, root_cause: 'ROOT', scenario: 'MITRE ATT&CK 기반 공격 흐름:\n**초기 접근(Initial Access)** – STEP',
                     impact: 'IMPACT', exploitation: 'CISA KEV 등재.', mitigation: ['TODO-1', '<b>TODO-2</b>'],
                     exposure: ['EXPOSE-1'], detection: ['DETECT-1', 7, '  '] });
  assert.deepEqual(now.keys, ['악용 현황', '지금 할 일', '노출 확인', '탐지 방법', '근본 원인', '공격 시나리오 (MITRE ATT&amp;CK)', '비즈니스 영향']);
  assert.match(now.ai, /<li>TODO-1<\/li><li>&lt;b&gt;TODO-2&lt;\/b&gt;<\/li>/, '항목 글은 escape 한다');
  assert.match(now.ai, /<ul class="mitigation-list"><li>DETECT-1<\/li><\/ul>/, '글이 아닌 · 빈 항목은 그리지 않는다');
  assert.match(now.ai, /<strong>초기 접근\(Initial Access\)<\/strong> – STEP/);
  const old = show({ rule: 8, root_cause: 'ROOT', scenario: 'S', mitigation: ['STEP'], exploitation: 'CISA KEV 등재.' });
  assert.deepEqual(old.keys, ['악용 현황', '대응 방안', '근본 원인', '공격 시나리오 (MITRE ATT&amp;CK)'],
                   '판 8 이하 대응 방안은 할 일 순서로 쓰지 않았다 — 예전 이름 그대로');
  assert.deepEqual(show({ root_cause: 'ROOT', mitigation: ['STEP'] }).keys, ['대응 방안', '근본 원인'], '판이 없는 예전 분석');
  assert.doesNotMatch(show({ rule: 9, exposure: [], detection: [1] }).body, /id="d-ai"/, '그릴 칸이 없으면 AI 분석 칸을 두지 않는다');
});

// 신호마다 '자세히'로 여는 출처 표 칸 — 그 신호 줄 바로 아래(없음 · 미확인이면 칩 줄 아래), 처음에는 닫혀 있다(§6 '화면 개편 5차').
const PANELS = ['exploitation', 'exploit', 'automation', 'ransomware', 'detection'];
test("상세 — '자세히'는 그 신호의 출처 표만 그 줄 바로 아래에, 칩도 같은 칸을 열고, EOL · 수정 버전은 그 칸으로 옮겨 간다", () => {
  const d = dashboard();
  d.run("showDetail('CVE-2026-0002')");
  const threat = detailSec(d.el('modal-body').innerHTML, 'd-threat');
  assert.doesNotMatch(threat, /d-threat-more|출처별로 보기|rules-details/, "표를 한꺼번에 여는 '출처별로 보기' 묶음은 없다");
  // 탐지 룰은 목록(여기서는 nuclei 점검 템플릿)이 있으면 출처 표 칸 대신 '탐지 룰' 칸으로 옮겨 간다(20차)
  assert.doesNotMatch(threat, /id="d-panel-detection"/);
  for (const p of PANELS.filter(x => x !== 'detection')) {
    assert.equal((threat.match(new RegExp(`id="d-panel-${p}"`, 'g')) || []).length, 1, `${p} 칸은 하나`);
    assert.match(threat, new RegExp(`<div class="ev-panel" id="d-panel-${p}" hidden>`), `${p} 칸은 처음에 닫혀 있다`);
  }
  // 확인된 신호 — '자세히' 바로 뒤에 그 신호 칸
  assert.match(threat, /yes-row ans-weaponization">[\s\S]*?<button type="button" class="link-btn ev-toggle" data-panel="exploit" aria-expanded="false" aria-controls="d-panel-exploit">자세히<\/button><\/div><div class="ev-panel" id="d-panel-exploit" hidden><div class="ev-group[^"]*" id="d-ev-exploit">/);
  // CVE-2 는 nuclei 점검 템플릿만 있다 — 탐지 룰은 '없음 · 점검 템플릿 있음' 칩, 누르면 같은 칸(룰 목록)에서 템플릿 줄
  assert.doesNotMatch(threat, /yes-row ans-detection/, 'nuclei 만 있으면 확인된 신호 줄에 탐지 룰이 없다');
  const rulesFold = detailSec(d.el('modal-body').innerHTML, 'd-rules');
  assert.match(rulesFold, /<summary><span class="f-title">점검 템플릿<\/span><small>nuclei 1<\/small>/, '점검 템플릿만 있으면 칸 이름도 점검 템플릿');
  assert.match(rulesFold, /class="rule-eng">nuclei<small>점검 <span class="tip-nw">템플릿<button type="button" class="info-tip"[^>]*><svg [^]*?<\/svg><\/button><\/span><\/small>[\s\S]*?href="https:\/\/github\.com\/projectdiscovery\/nuclei-templates\/blob\/main\/x\.yaml"/,
               'rules 가 비어 있어도 nuclei 색인의 템플릿은 목록에 싣는다');
  assert.match(threat, /yes-row ans-lifecycle">[\s\S]*?<button type="button" class="link-btn is-jump" data-open="lifecycle">수명주기 상세<\/button><\/div>(?!<div class="ev-panel")/);
  // 없음 · 미확인 — 칩을 누르면 칩 줄 아래에서 그 신호 칸
  const line = threat.slice(threat.indexOf('class="st-line"'), threat.indexOf('class="st-panels"'));
  assert.match(line, /없음 2 · 미확인 3/);
  assert.match(line, /<button type="button" data-panel="exploitation" aria-expanded="false" aria-controls="d-panel-exploitation" class="st-chip st-no">실제 악용 <b>보고 없음<\/b><\/button>/);
  assert.match(line, /<button type="button" data-open="remediation" class="st-chip st-unknown" title="[^"]+">수정 버전 <b>미확인<\/b><\/button>/);
  assert.match(line, /<button type="button" data-open="rules" class="st-chip st-no">탐지 룰 <b>없음 · nuclei 점검 템플릿 있음<\/b><\/button>/, '누르면 탐지 룰 칸으로');
  const rest = threat.slice(threat.indexOf('class="st-panels"'));
  assert.deepEqual([...rest.matchAll(/id="d-panel-(\w+)"/g)].map(m => m[1]), ['exploitation', 'automation', 'ransomware']);
  d.run("showDetail('CVE-2026-0008')");
  assert.match(detailSec(d.el('modal-body').innerHTML, 'd-threat'), /yes-row ans-remediation">[\s\S]*?<button type="button" class="link-btn is-jump" data-open="remediation">조치 칸<\/button>/);
  // 룰이 있다고만 기록되고 어떤 룰인지 없으면 미확인 — 목록 대신 출처 표에 사유
  d.run("showDetail('CVE-2026-0009')");
  const official = detailSec(d.el('modal-body').innerHTML, 'd-threat');
  assert.match(official, /data-panel="detection"[^>]*class="st-chip st-unknown" title="[^"]*어떤 룰인지 기록 없음[^"]*">탐지 룰 <b>미확인<\/b>/);
  assert.match(official, /id="d-panel-detection" hidden>[\s\S]*?<table class="ev-table">[\s\S]*?공개 룰 저장소[\s\S]*?어떤 룰인지 기록 없음/);
  assert.doesNotMatch(official, /class="rule-list"/);
  // 탐지 룰과 점검 템플릿이 함께 있으면 — 확인된 줄에는 탐지 룰 출처만, 템플릿은 뒤에 따로
  d.run(`Object.assign(allCves.find(c => c.id === 'CVE-2026-0001'), { has_nuclei_template: true }); ctxCache.clear(); showDetail('CVE-2026-0001')`);
  assert.match(detailSec(d.el('modal-body').innerHTML, 'd-threat'), /yes-row ans-detection">[\s\S]*?<span class="y-val">Sigma · nuclei 점검 템플릿도 있음<\/span>/);
  // 확인된 신호가 없을 때도 칩으로 연다
  d.run("showDetail('CVE-2026-0005')");
  const none = detailSec(d.el('modal-body').innerHTML, 'd-threat');
  assert.match(none, /class="none-card"[\s\S]*?class="st-chips"><button type="button" data-panel="exploitation"[\s\S]*?class="st-panels"><div class="ev-panel" id="d-panel-exploitation" hidden>/);
});

test("상세 — 출처 표 칸은 한 번에 하나만 열리고, 같은 버튼을 다시 누르면 닫힌다", () => {
  const d = dashboard();
  d.run("showDetail('CVE-2026-0001')");
  // 가짜 DOM 은 HTML 을 읽지 않는다 — 그려진 대로 모두 닫힌 상태에서 시작한다.
  d.run(`for (const t of PANEL_TYPES) byId('d-panel-' + t).hidden = true;`);
  const open = () => PANELS.filter(p => !d.el(`d-panel-${p}`).hidden);
  d.run("togglePanel('exploit', null)");
  assert.deepEqual(open(), ['exploit']);
  d.run("togglePanel('detection', null)");
  assert.deepEqual(open(), ['detection'], '다른 칸을 열면 앞의 칸은 닫힌다');
  d.run("togglePanel('detection', null)");
  assert.deepEqual(open(), [], '같은 칸을 다시 누르면 닫힌다');
  d.run("openEvidence('ransomware'); openEvidence('ransomware')");
  assert.deepEqual(open(), ['ransomware'], '이름으로 열 때는 닫지 않는다');
  d.run("openEvidence('lifecycle')");
  assert.equal(d.el('d-lifecycle').open, true, 'EOL 은 수명주기 상세를 펼친다');
  assert.equal(d.run('PANEL_TYPES.length'), PANELS.length);
});

// 나란히 보기의 오른쪽 칸 — 가짜 DOM 에는 배치가 없어 칸 · 대상의 위치를 정해 준다(칸 위 68 · 고정 막대 아래 118 · 칸 높이 800).
function fakePane(d, target, rect) {
  d.run(`(() => {
    const pane = byId('view-detail');
    pane.classList = { contains: c => c === 'is-pane' };
    pane.scrollTop = 100; pane.clientHeight = 800; pane.scrolled = null;
    pane.getBoundingClientRect = () => ({ top: 68, bottom: 868 });
    pane.contains = () => true;
    pane.querySelector = s => (s === '.detail-bar' ? { getBoundingClientRect: () => ({ bottom: 118 }) } : null);
    pane.scrollTo = o => { pane.scrolled = o; };
    const el = byId(${JSON.stringify(target)});
    el.getBoundingClientRect = () => (${JSON.stringify(rect)});
    el.intoView = false; el.scrollIntoView = () => { el.intoView = true; };
  })()`);
}
test('나란히 보기 — 상세 안에서 옮겨 가기(EOL · 수정 버전 · 출처 간 차이)는 오른쪽 칸만 스크롤하고 창(목록)은 그대로', () => {
  const d = dashboard();
  d.run("showDetail('CVE-2026-0001')");
  fakePane(d, 'd-remedy', { top: 668, bottom: 900 });
  d.run("openEvidence('remediation')");
  // 대상 위(668 - 68 = 600)를 고정 막대 아래(118 - 68 + 8 = 58)로 — 100 + 542
  assert.equal(d.run("JSON.stringify(byId('view-detail').scrolled)"), JSON.stringify({ top: 642, behavior: 'smooth' }));
  assert.equal(d.run("byId('d-remedy').intoView"), false, 'scrollIntoView 는 칸을 담은 창까지 움직여 쓰지 않는다');
  // 이미 보이는 칸은 옮기지 않는다(nearest) · 칸 아래로 넘치면 보일 만큼만
  fakePane(d, 'd-panel-exploitation', { top: 300, bottom: 600 });
  d.run("byId('d-panel-exploitation').hidden = true; openEvidence('exploitation')");
  assert.equal(d.run("byId('view-detail').scrolled"), null);
  fakePane(d, 'd-panel-exploitation', { top: 700, bottom: 1000 });
  d.run("openEvidence('exploitation')");
  assert.equal(d.run("byId('view-detail').scrolled.top"), 100 + (1000 - 68 - 800));
  // 한 화면 상세는 창이 곧 스크롤 — 예전처럼 scrollIntoView
  d.run("byId('view-detail').classList = { contains: () => false }");
  d.run("openEvidence('remediation')");
  assert.equal(d.run("byId('d-remedy').intoView"), true);
});

test('상세 — 원문(cve-facts) · 원 출처 날짜(cve-evidence)가 있으면 출처와 함께 보인다', () => {
  const d = dashboard();
  d.ctx.__files = {
    facts: { schema: 1, generated_at: '2026-09-27T03:00:00+00:00', facts: {
      'CVE-2026-0001': { o: ['ai', 'ai'], t: 'Windows RCE original title', d: 'Original English description.', a: 'microsoft' },
      'CVE-2026-0003': { o: ['source', 'ai'] } } },
    evidence: { schema: 1, generated_at: '2026-09-27T03:10:00Z', sources: { 'cisa-kev': { catalog_version: '2026.09.26' } },
      actions: ['Apply mitigations per vendor instructions.'],
      kev: { 'CVE-2026-0001': ['2026-09-01', '2026-10-10', 0, ['https://example.com/advisory'], 'Microsoft Windows RCE'] },
      edb: { 'CVE-2026-0002': [['51234', '2026-09-10', '2026-09-11', 1, 'remote', 'windows']] },
      msf: { 'CVE-2026-0001': [['exploit/windows/http/example_rce', 600, '2026-08-30', 'exploit', 1]] } },
  };
  d.run('detailFiles.facts = __files.facts; detailFiles.evidence = __files.evidence;');
  d.run("showDetail('CVE-2026-0001')");
  const body = d.el('modal-body').innerHTML;
  assert.match(d.el('modal-scores').innerHTML, /CISA KEV 등재<\/span><span class="vl">2026-09-01<\/span><span class="sub">26일 전<\/span>/, '등재 후 며칠 — 데이터 기준일(09-27) 기준');
  assert.match(detailSec(body, 'd-remedy'), /<div class="d-kev"><div>미 연방기관 기한 2026-10-10 <span class="tip-nw"><span class="d-muted">\(등재 후 39일\)<\/span><button type="button" class="info-tip"[^>]*><svg [^]*?<\/svg><\/button><\/span><\/div><details class="d-mini"><summary>필요 조치<\/summary>/,
               '등재 후 며칠을 줬는지 = CISA 가 본 급한 정도');
  assert.match(detailSec(body, 'd-remedy'), /Apply mitigations per vendor instructions\.<span class="origin-tag is-source">CISA 원문<\/span>/);
  assert.match(detailSec(body, 'd-threat'), /KEV 등재일 <b>2026-09-01<\/b>/);
  assert.match(detailSec(body, 'd-threat'), /필요 조치 \(CISA 원문\): Apply mitigations per vendor instructions\./);
  assert.match(detailSec(body, 'd-threat'), /exploit\/windows\/http\/example_rce<\/code> · 등급 excellent · 점검\(check\) 지원 · 취약점 공개일 2026-08-30/);
  assert.match(detailSec(body, 'd-remedy'), /Apply mitigations per vendor instructions\./);
  assert.match(detailSec(body, 'd-evidence'), /2026-09-01<small>KEV 등재일<\/small>/, '원 출처 날짜 칸');
  assert.match(detailSec(body, 'd-evidence'), /출처 날짜 생성 시각/);
  assert.match(detailSec(body, 'd-tech'), /lang="en">Windows RCE original title<\/span><span class="origin-tag is-source"/);
  assert.match(detailSec(body, 'd-tech'), /CNA \(발급 기관\)<\/span><span class="detail-value">microsoft/);
  assert.match(d.el('modal-summary').innerHTML, />AI 번역 · 요약</, '가운뎃점 앞뒤는 띄운다(20차)');
  d.run("showDetail('CVE-2026-0002')");
  const b2 = d.el('modal-body').innerHTML;
  assert.match(detailSec(b2, 'd-threat'), /EDB-51234 ↗<\/a> · 공개 2026-09-10 · 검증됨 · remote\/windows/);
  assert.match(detailSec(b2, 'd-evidence'), /2026-09-10<small>Exploit-DB 공개일 \(가장 이른 항목\)<\/small>/);
  assert.match(detailSec(b2, 'd-tech'), /이 CVE의 원문은 아직 없습니다/, '파일은 받았지만 이 CVE 는 없음');
  d.run("showDetail('CVE-2026-0003')");
  assert.match(d.el('modal-summary').innerHTML, />제목 원문 · 요약 AI 번역</);
  d.run('detailFiles.facts = null;');
  d.run("showDetail('CVE-2026-0001')");
  assert.match(detailSec(d.el('modal-body').innerHTML, 'd-tech'), /원문을 불러오지 못했습니다/);
});

test('출처 간 차이 — 어느 쪽도 지우지 않고 목록 · 상세 · 검색어가 같은 판단', () => {
  const d = dashboard();
  d.run(`Object.assign(allCves.find(c => c.id === 'CVE-2026-0010'), { ssvc_exploitation: 'none', cvss_alt: { '4.0': 6.9, '3.1': 9.9 } });`);
  assert.deepEqual(search(d, 'conflict:exploitation'), [cve(10)]);
  assert.deepEqual(search(d, 'conflict:cvss'), [cve(10)]);
  assert.deepEqual(search(d, 'conflict:any'), [cve(10)]);
  assert.deepEqual(search(d, 'has:conflict'), [cve(10)]);
  filterIds(d, "activeFilters.search = 'conflict:any';");
  assert.match(d.el('cve-table-body').innerHTML, /class="sc-flag"/, '목록 CVSS 칸에 등급 차이 표시');
  d.run("showDetail('CVE-2026-0010')");
  const body = d.el('modal-body').innerHTML;
  const threat = detailSec(body, 'd-threat');
  assert.match(threat, /class="d-flag"><b>출처 간 차이<\/b> KEV에는 있는데 CISA SSVC는 악용 진행 중\(active\)으로 판정하지 않음 <button type="button" class="link-btn" data-panel="exploitation"/,
               "악용 근거 차이는 접지 않고 보이고, '자세히'는 실제 악용 칸을 연다");
  // 차이의 두 쪽은 관련 신호 칸(실제 악용) 안에 — 칸 밖의 다른 신호 칸에는 넣지 않는다
  const panel = threat.slice(threat.indexOf('id="d-panel-exploitation"'), threat.indexOf('</div><div class="yes-row', threat.indexOf('id="d-panel-exploitation"')));
  assert.match(panel, /출처 간 차이: 악용 근거[\s\S]*?CISA KEV 등재[\s\S]*?CISA SSVC 판정: 악용 · 공개 PoC 없음\(none\)/);
  assert.match(panel, /data-query="conflict:exploitation"/);
  assert.equal((threat.match(/출처 간 차이: 악용 근거/g) || []).length, 1);
  assert.doesNotMatch(threat, /출처 간 차이: CVSS/, 'CVSS 버전 차이는 위협 신호 칸에 두지 않는다');
  // CVSS 버전 차이 — 머리글 수치 칸과 기술 정보(버전별 점수 · 같은 경우 목록)
  assert.match(d.el('modal-scores').innerHTML, /class="warn"[^>]*>v4\.0은 6\.9 Medium</, '버전별 등급 차이는 머리글 수치에');
  const tech = detailSec(body, 'd-tech');
  assert.match(tech, /CVSS <span class="tip-nw">버전별[\s\S]*?v3\.1 9\.9 · Critical[\s\S]*?v4\.0 6\.9 · Medium|CVSS <span class="tip-nw">버전별[\s\S]*?v4\.0 6\.9 · Medium[\s\S]*?v3\.1 9\.9 · Critical/, '어느 쪽도 지우지 않는다');
  assert.match(tech, /data-query="conflict:cvss"[^>]*>같은 경우 보기 <code>conflict:cvss<\/code>/);
});

test('화면 전환 — 좁은 화면: 상세는 한 화면, URL 의 cve, 닫으면 들어오기 전 화면으로', () => {
  const d = dashboard();
  d.run('innerWidth = 900;');
  d.run("switchView('cves')");
  filterIds(d, "activeFilters.search = 'has:poc';");
  d.run("showDetail('CVE-2026-0003')");
  assert.equal(d.run('currentView'), 'detail');
  assert.equal(d.run('splitOpen'), false, '1200px 미만은 나란히 보기를 쓰지 않는다');
  assert.match(d.run('history.last'), /cve=CVE-2026-0003/);
  assert.match(decodeURIComponent(d.run('history.last')), /view=cves&q=has:poc/, '목록 맥락은 URL 에 남긴다');
  assert.doesNotMatch(d.run('history.last'), /full=1/, 'full 은 넓은 화면에서만');
  assert.deepEqual(JSON.parse(d.run("localStorage.getItem('argus-recent')")).map(x => x.id), ['CVE-2026-0003'],
                   '연 상세는 이 브라우저의 최근 본 CVE 에 남는다');
  assert.equal(d.el('detail-origin').textContent, 'CVE 목록');
  d.run('closeModal()');
  assert.equal(d.run('currentView'), 'cves');
  assert.doesNotMatch(d.run('history.last'), /cve=/);
  d.run("switchView('dashboard'); openCve('CVE-2026-0002')");
  assert.equal(d.run('currentView'), 'detail');
  assert.equal(d.el('detail-pos').textContent, '', '대시보드에서 하나만 열면 이전 · 다음 없음');
  d.run('closeModal()');
  assert.equal(d.run('currentView'), 'dashboard', '대시보드에서 열었으면 대시보드로');
  assert.doesNotMatch(d.run('history.last'), /view=|cve=/);
  d.run("location.href = 'https://example.test/cve.html?view=cves&q=has%3Akev&cve=CVE-2026-0004'; applyUrlState(); openFromUrl();");
  assert.equal(d.run('currentView'), 'detail');
  assert.equal(d.el('modal-id').textContent, 'CVE-2026-0004');
  assert.equal(d.run('activeFilters.search'), 'has:kev');
  d.run('closeModal()');
  assert.equal(d.run('currentView'), 'cves');
  d.run("location.href = 'https://example.test/cve.html?cve=CVE-2026-0003'; applyUrlState(); openFromUrl();");
  assert.equal(d.el('detail-pos').textContent, '', '공유 링크로 연 상세는 이전 · 다음 없음');
  assert.equal(d.el('detail-bottom').hidden, true, '넘길 CVE 가 없으면 아래 막대도 감춘다');
  d.run("location.href = 'https://example.test/cve.html?cve=CVE-1999-0001'; applyUrlState(); openFromUrl();");
  assert.match(d.el('modal-body').innerHTML, /추적 목록\(최근 90일/, '추적 밖 CVE 는 없다고 알린다');
});

test('나란히 보기 — 넓은 화면의 목록에서 상세를 오른쪽에 열고, 행을 바꿔도 기록을 늘리지 않는다', () => {
  const d = dashboard();
  trackHistory(d);
  d.run("goToQuery('has:poc')");
  const base = d.run('history.pushed.length');
  assert.deepEqual(d.run('filteredCves.map(c => c.id)'), [cve(14), cve(3)], '알림 등급 순');
  d.run("showDetail('CVE-2026-0003')");
  assert.equal(d.run('currentView'), 'cves', '목록은 그대로');
  assert.equal(d.run('splitOpen'), true);
  assert.equal(d.run('history.pushed.length'), base + 1, '처음 열 때만 기록');
  assert.match(decodeURIComponent(d.run('location.href')), /view=cves&q=has:poc&cve=CVE-2026-0003$/);
  assert.equal(d.el('detail-pos').textContent, '2 / 2');
  assert.equal(d.run('document.documentElement.dataset.nav'), 'rail', '1680px 미만에서는 메뉴를 아이콘으로 접는다');
  d.run('stepDetail(-1)');
  assert.equal(d.run('detailId'), cve(14));
  d.run("showDetail('CVE-2026-0003')");
  assert.equal(d.run('history.pushed.length'), base + 1, '이전 · 다음 · 다른 행은 기록을 늘리지 않는다');
  d.run('openFull()');
  assert.equal(d.run('currentView'), 'detail');
  assert.equal(d.run('splitOpen'), false);
  assert.match(d.run('location.href'), /full=1/, '새로 고쳐도 한 화면으로');
  assert.equal(d.el('detail-pos').textContent, '2 / 2', '한 화면에서도 목록 순서로 이전 · 다음');
  d.run("location.href = 'https://example.test/cve.html?view=cves&q=has%3Apoc&cve=CVE-2026-0003'; onPopState({ state: null });");
  assert.equal(d.run('splitOpen'), true, '뒤로 가기로 나란히 보기에 돌아온다');
  d.run('detailPushed = false; closeModal()');
  assert.equal(d.run('splitOpen'), false);
  assert.equal(d.run('currentView'), 'cves');
  assert.doesNotMatch(d.run('location.href'), /cve=/);
  assert.equal(d.run('document.documentElement.dataset.nav'), undefined, '닫으면 메뉴를 다시 편다');
  d.run("localStorage.setItem('argus-nav', 'open'); showDetail('CVE-2026-0003')");
  assert.equal(d.run('document.documentElement.dataset.nav'), undefined, '사용자가 고른 메뉴 상태가 먼저');
});

test('조건 줄 — 조건 칩은 늘 모두 보이고(접지 않음) 칩에는 이름만, 전체 건수는 설명에', () => {
  const d = dashboard();
  d.run('renderQuickChips()');
  const quick = d.el('quick-chips').innerHTML;
  assert.equal((quick.match(/class="q-chip /g) || []).length, 10, '조건 칩 10개 모두');
  assert.doesNotMatch(quick, /q-more|is-extra|접기|조건 \+/, "'조건 +N' 으로 접지 않는다");
  assert.doesNotMatch(quick, /<b>/, '칩에는 숫자를 적지 않는다');
  assert.match(quick, /data-term="has:kev"[^>]*title="[^"]*\(검색어 has:kev, 전체 3건\)">\s*<i><\/i>악용 근거<\/button>/, '전체 건수는 마우스를 올리면 보이는 설명에');
  const src = d.el('source-chips').innerHTML;
  assert.doesNotMatch(src, /<b>/, '필터 안 출처별 칩도 이름만');
  assert.match(src, /data-term="has:vulncheck-kev"[^>]*전체 \d+건\)">/);
  // '필터' 안은 세 묶음 — 출처별 · 탐지 룰 엔진 · 기록 없음 · 미확인. 예전 묶음(has:msf · has:rules)은 없다.
  const terms = id => [...d.el(id).innerHTML.matchAll(/data-term="([^"]+)"/g)].map(m => m[1]);
  assert.deepEqual(terms('source-chips'), ['has:vulncheck-kev', 'has:ssvc-active', 'has:metasploit', 'has:edb', 'has:poc', 'has:nuclei', 'has:ai']);
  assert.deepEqual(terms('engine-chips'), ['has:snort', 'has:suricata', 'has:sigma', 'has:yara', 'has:splunk', 'has:crowdsec',
                                           'has:sentinel', 'has:secops', 'has:elastic']);
  assert.match(d.el('engine-chips').innerHTML, /data-term="has:elastic"\s+title="Elastic 탐지 룰이 있는 CVE입니다\. 룰 출처는 elastic\/detection-rules입니다\./);
  assert.deepEqual(terms('state-chips'), ['no:patch', 'unknown:eol']);
  assert.match(d.el('engine-chips').innerHTML, /class="q-chip is-source g-defense" data-term="has:snort"\s+title="Snort 2 · Snort 3 탐지 룰이 있는 CVE입니다\. 룰 출처는 ET Open · Snort Community · VulnCheck입니다\. \(검색어 has:snort, 전체 0건\)">\s*<i><\/i>Snort<\/button>/);
  assert.match(d.el('engine-chips').innerHTML, /data-term="has:crowdsec"\s+title="CrowdSec AppSec · CrowdSec 시나리오 탐지 룰이 있는 CVE입니다\. 룰 출처는 CrowdSec Hub입니다\./);
  assert.match(d.el('engine-chips').innerHTML, /data-term="has:sigma"[^>]*전체 1건\)">\s*<i><\/i>Sigma</, '건수는 검색어로 센 값');
  assert.match(src, /data-term="has:nuclei"[^>]*title="nuclei 점검 템플릿이 있는 CVE입니다\. [^"]*탐지 룰에는 넣지 않습니다\./);
  // 출처가 판단하지 못한 CVE 가 많은 칩 — 출처가 판단한 CVE 수 · 비율 · 미확인 수를 지금 데이터로 세어 설명에
  const agg = d.run('liveAggregate()');
  for (const [term, code] of [['has:auto', 'AUTOMATABLE'], ['has:ransom', 'RANSOMWARE'], ['lifecycle:eol', 'EOL_AFFECTED'], ['has:patch', 'PATCH_AVAILABLE']]) {
    const judged = agg.signals[code].yes + agg.signals[code].no;
    const note = `출처가 판단한 CVE는 ${judged}건(추적 중인 CVE의 ${(judged / 16 * 100).toFixed(1)}%)이고, 나머지 ${16 - judged}건은 미확인입니다. (검색어 ${term},`;
    assert.ok(unesc(quick.match(new RegExp(`data-term="${term}"[^>]*title="([^"]*)"`))[1]).includes(`. ${note}`), `${term}: ${note}`);
  }
  const fxRows = d.run('__fx.cves');
  assert.equal(agg.signals.AUTOMATABLE.yes + agg.signals.AUTOMATABLE.no,
               fxRows.filter(c => ['yes', 'no'].includes(String(c.ssvc_automatable || '').toLowerCase())).length, 'SSVC 판정이 있는 CVE');
  assert.equal(agg.signals.RANSOMWARE.no, 0, "랜섬웨어는 출처가 '있음'만 적어 판단한 CVE = 있음");
  assert.doesNotMatch(quick, /data-term="has:kev"[^>]*출처가 판단한/, '미확인이 없는 신호에는 적지 않는다');
  // VulnCheck KEV 는 CISA KEV 항목도 싣는다 — 악용 근거 · VulnCheck KEV 칩 설명에
  assert.match(quick, /data-term="has:kev"[^>]*title="[^"]*실제 악용 보고를 근거로 합니다\. \(검색어 has:kev,/);
  assert.match(src, /data-term="has:vulncheck-kev"[^>]*title="VulnCheck KEV에 등재된 CVE입니다\. VulnCheck KEV는 CISA KEV 항목도 함께 싣습니다/);
  // '필터' 숫자 = 필터 안에 들어 있는 조건만 — 검색어와 조건 줄에 늘 보이는 CVSS · EPSS 는 세지 않는다(나란히 보기도 같다)
  d.run("activeFilters.cvssMin = 7; activeFilters.vendor = 'Microsoft'; renderChips();");
  assert.equal(d.el('filter-count').textContent, '1');
  d.run("switchView('cves'); showDetail('CVE-2026-0003'); renderChips();");
  assert.equal(d.run('splitOpen'), true);
  assert.equal(d.el('filter-count').textContent, '1', '나란히 보기에서도 조건 줄은 같다');
});

test('최근 본 CVE — 상세를 열면 이 브라우저에만 10건까지, 빈 검색창을 누르면 목록, 본 CVE 는 목록에서 흐리게', () => {
  const d = dashboard();
  const stored = () => JSON.parse(d.run("localStorage.getItem('argus-recent') || '[]'")).map(x => x.id);
  for (const n of [3, 1, 2, 3]) d.run(`showDetail('${cve(n)}')`);
  assert.deepEqual(stored(), [cve(3), cve(2), cve(1)], '최근 것이 먼저, 같은 CVE 는 한 번');
  d.run(`rememberViewed('x"><img src=x>'); rememberViewed('')`);
  assert.deepEqual(stored(), [cve(3), cve(2), cve(1)], 'CVE ID 가 아니면 남기지 않는다');
  // 빈 검색창을 누르면 — ID · 심각도 · 본 지 얼마 · 제목 · 유형
  d.run("byId('search-input').value = ''; renderViewed();");
  const box = d.el('search-recent');
  assert.equal(box.hidden, false);
  assert.equal(d.el('search-pop').hidden, false);
  assert.match(box.innerHTML, /<b>최근 본 CVE<\/b><button type="button" class="sr-clear">지우기<\/button>/);
  assert.deepEqual([...box.innerHTML.matchAll(/<span class="cve-id">([^<]+)<\/span>/g)].map(m => m[1]), [cve(3), cve(2), cve(1)]);
  assert.match(box.innerHTML, /CVE-2026-0001<\/span><span class="badge badge-sev sev-Critical">Critical<\/span><span class="sr-ago">방금<\/span>/);
  assert.match(box.innerHTML, /<span class="sr-l2">테스트 취약점 1 · 메모리 범위 밖 쓰기<\/span>/, '제목 · 유형');
  assert.match(box.innerHTML, /이 브라우저에만 저장합니다 · 최대 10건/);
  d.run("byId('search-input').value = 'has'; renderViewed();");
  assert.equal(d.el('search-recent').hidden, true, '글자가 있으면 검색 제안 · 미리보기');
  // 누르면 상세 — 이전 · 다음은 그 목록 안에서
  d.run("byId('search-input').value = ''; renderViewed(); openViewedItem(1);");
  assert.equal(d.run('currentView'), 'detail');
  assert.equal(d.el('modal-id').textContent, cve(2));
  assert.equal(d.el('detail-pos').textContent, '최근 본 CVE · 2 / 3');
  // 목록에서는 ID 를 흐리게
  d.run("switchView('cves')");
  filterIds(d, '');
  const html = d.el('cve-table-body').innerHTML;
  assert.match(html, /<span class="cve-id is-seen" title="최근 본 CVE">CVE-2026-0002<\/span>/);
  assert.match(html, /<span class="cve-id">CVE-2026-0004<\/span>/, '보지 않은 CVE 는 그대로');
  // 10건까지 · 추적 목록에서 빠진 CVE 는 목록에 싣지 않는다
  for (let n = 4; n <= 16; n++) d.run(`rememberViewed('${cve(n)}')`);
  assert.equal(stored().length, 10);
  assert.equal(stored()[0], cve(16));
  d.run(`localStorage.setItem('argus-recent', JSON.stringify([{ id: 'CVE-1999-0001', at: Date.now() }, { id: '${cve(5)}', at: Date.now() - 3 * 36e5 }, { id: 'bad', at: 1 }]))`);
  d.run("byId('search-input').value = ''; renderViewed();");
  assert.deepEqual([...d.el('search-recent').innerHTML.matchAll(/<span class="cve-id">([^<]+)<\/span>/g)].map(m => m[1]), [cve(5)]);
  assert.match(d.el('search-recent').innerHTML, /<span class="sr-ago">3시간 전<\/span>/);
  // 지우기
  d.run('clearViewed(); renderViewed();');
  assert.equal(d.run("localStorage.getItem('argus-recent')"), null);
  assert.match(d.el('search-recent').innerHTML, /최근 본 CVE가 없습니다\. 상세를 열면 여기에 10건까지 남습니다\./);
  // 저장이 막혀도 상세 · 목록은 그대로
  d.run("localStorage.getItem = () => { throw new Error('blocked'); }; localStorage.setItem = () => { throw new Error('blocked'); };");
  d.run(`showDetail('${cve(1)}')`);
  assert.equal(d.el('modal-id').textContent, cve(1));
  assert.equal(d.run('viewedList().length'), 0, '읽지 못하면 빈 목록');
  assert.deepEqual(['30000', '300000', '10800000', '172800000'].map(ms => d.run(`agoText(Date.now() - ${ms}, Date.now())`)),
                   ['방금', '5분 전', '3시간 전', '2일 전']);
});

test('방문 기록 — 대시보드 숫자 · 제품 순위 · 화면 이동은 기록을 남기고, 뒤로 가기는 주소대로 화면을 되돌린다', () => {
  const d = dashboard();
  trackHistory(d);
  d.run("goToQuery('has:cisa-kev')");
  assert.equal(d.run('currentView'), 'cves');
  assert.equal(d.run('history.pushed.length'), 1);
  assert.match(decodeURIComponent(d.run('history.pushed[0]')), /view=cves&q=has:cisa-kev/);
  d.run("switchView('dashboard', { push: true })");
  assert.equal(d.run('history.pushed.length'), 2);
  d.run("filterByProduct('Java SE')");
  assert.equal(d.run('history.pushed.length'), 3, '영향 제품 순위도 기록을 남긴다');
  assert.equal(d.run('activeFilters.product'), 'java se');
  d.run("location.href = 'https://example.test/cve.html'; onPopState({ state: { scroll: 0 } });");
  assert.equal(d.run('currentView'), 'dashboard');
  d.run("location.href = 'https://example.test/cve.html?view=cves&q=has%3Apoc'; onPopState({ state: { scroll: 120 } });");
  assert.equal(d.run('currentView'), 'cves');
  assert.equal(d.run('activeFilters.search'), 'has:poc');
  d.run("location.href = 'https://example.test/cve.html?view=cves&q=has%3Apoc&cve=CVE-2026-0003&full=1'; onPopState({ state: null });");
  assert.equal(d.run('currentView'), 'detail');
  assert.equal(d.run('splitOpen'), false);
  assert.equal(d.el('modal-id').textContent, 'CVE-2026-0003');
});

test('검색 미리보기 — 목록 밖에서는 화면을 옮기지 않고 결과를 보여 주며, Enter 를 눌러야 목록으로 간다', () => {
  const d = dashboard();
  trackHistory(d);
  d.run("renderSearchPreview('windows')");
  assert.equal(d.run('currentView'), 'dashboard', '입력만으로 화면을 옮기지 않는다');
  const ids = JSON.parse(JSON.stringify(d.run('previewState.ids')));
  assert.deepEqual([...ids].sort(), search(d, 'windows'), '미리보기 건수 = 그 검색어로 연 목록');
  const box = d.el('search-preview').innerHTML;
  assert.match(box, new RegExp(`CVE ${ids.length}건`));
  assert.match(box, new RegExp(`목록에서 ${ids.length}건 보기`));
  assert.equal((box.match(/class="sp-item"/g) || []).length, Math.min(5, ids.length));
  assert.equal(d.run('history.pushed.length'), 0, '미리보기는 기록을 남기지 않는다');
  d.run('openPreviewItem(0)');
  assert.equal(d.run('currentView'), 'detail');
  assert.equal(d.el('detail-pos').textContent, `검색 "windows" · 1 / ${ids.length}`, '이전 · 다음은 검색 결과 순서');
  d.run("switchView('dashboard')");
  d.el('search-input').value = 'has:poc';
  d.run('submitSearch()');
  assert.equal(d.run('currentView'), 'cves');
  assert.equal(d.run('activeFilters.search'), 'has:poc');
  assert.match(decodeURIComponent(d.run('history.pushed[history.pushed.length - 1]')), /view=cves&q=has:poc/, 'Enter 는 기록을 남긴다');
  d.run("switchView('dashboard')");
  d.el('search-input').value = 'cve-2026-0003';
  d.run('submitSearch()');
  assert.equal(d.run('currentView'), 'detail', 'CVE ID 를 정확히 넣으면 그 상세');
  assert.equal(d.el('modal-id').textContent, 'CVE-2026-0003');
  d.run("switchView('cves'); renderSearchPreview('windows')");
  assert.equal(d.el('search-preview').hidden, true, '목록 화면에서는 입력하는 대로 목록이 거른다');
});

test('새 검색어 — sev · published · kev · due (기준일 = 데이터를 만든 시각의 UTC 날짜, Nd 는 기준일 포함 N일)', () => {
  const d = dashboard();
  edit(d, { 2: { published: '2026-09-21', kev_due_date: '2026-09-28' }, 3: { published: '2026-09-20' }, 4: { published: '2026-09-27' },
            5: { published: '2026-09-28' }, 10: { kev_due_date: '2026-09-29' }, 1: { kev_due_date: '2026-09-30' } });
  assert.equal(d.run('refDay()'), '2026-09-27');
  assert.deepEqual(search(d, 'sev:critical'), [cve(1), cve(7), cve(10)]);
  assert.deepEqual(search(d, 'sev:none'), [cve(5)], 'CVSS 점수 없음');
  assert.deepEqual(search(d, 'published:7d'), [cve(2), cve(4)], '09-21 ~ 09-27, 기준일 뒤 날짜는 넣지 않는다');
  assert.deepEqual(search(d, 'published:1d'), [cve(4)], '기준일 당일');
  assert.deepEqual(search(d, 'published:7'), [], '단위가 없으면 아무것도 통과시키지 않는다');
  assert.deepEqual(search(d, 'due:3d'), [cve(10)], 'CISA KEV 인 것만, 기준일부터 3일 안(09-27 ~ 09-29)');
  assert.deepEqual(search(d, 'kev:7d'), [], '등재일 파일(cve-evidence.json) 전에는 셀 수 없다');
  d.run(`detailFiles.evidence = { schema: 1, kev: { 'CVE-2026-0001': ['2026-09-21', '2026-10-10'], 'CVE-2026-0010': ['2026-09-20', '2026-09-29'] } };`);
  assert.deepEqual(search(d, 'kev:7d'), [cve(1)], 'CISA KEV 등재일 기준');
  assert.deepEqual(search(d, 'kev:30d'), [cve(1), cve(10)]);
});

test('대시보드 카드 줄 — 제목에 제품 이름이 있으면 되풀이하지 않고, 위협 칩 · 탐지 룰은 셋째 줄에(22차)', () => {
  const d = dashboard();
  d.run('renderDashboard()');
  const t = r => d.run(`todayTitleHtml(${JSON.stringify(r)})`);
  assert.equal(t({ product: { name: 'Fortinet FortiAnalyzer', bare: 'FortiAnalyzer' }, title: 'Fortinet FortiAnalyzer 인증 우회 취약점' }),
               'Fortinet FortiAnalyzer 인증 우회 취약점', "예전에는 'Fortinet FortiAnalyzer · Fortinet FortiAnaly…'");
  assert.equal(t({ product: { name: 'IBM Langflow OSS', bare: 'Langflow OSS' }, title: 'Langflow OSS에서 다수의 취약점' }),
               'Langflow OSS에서 다수의 취약점', '제조사를 뺀 제품 이름으로 본다');
  assert.equal(t({ product: { name: 'Apache Tomcat', bare: 'Tomcat' }, title: '원격 코드 실행 취약점' }),
               '<b>Apache Tomcat</b> · 원격 코드 실행 취약점', '제목에 없으면 앞에 붙인다');
  assert.equal(t({ product: { name: '', bare: '' }, title: 'A & B' }), 'A &amp; B');
  // 뷰 모델이 제조사를 붙이지 않은 이름(bare)을 준다
  const rows = JSON.parse(d.run(`JSON.stringify(allCves.map(c => { const r = listRowOf(c);
    return { id: c.id, bare: r.product.bare, name: r.product.name, det: r.detection.state, fams: r.detection.families, chk: r.detection.check, fix: r.fix.state }; }))`));
  for (const r of rows) if (r.name) assert.ok(r.name.toLowerCase().includes(r.bare.toLowerCase()), `${r.id}: ${r.name} ⊇ ${r.bare}`);
  // 셋째 줄 — 칩이 있을 때만. 탐지 룰 · 수정 버전은 목록의 '탐지 · 수정' 칸과 같은 표시(계열은 2개까지, 나머지는 '외 N')
  const row = (id, chips) => d.run(`todayRowHtml(allCves.find(c => c.id === ${JSON.stringify(id)}), { key1: () => '공개 09-01', chips: () => ${JSON.stringify(chips)} })`);
  const plain = rows.find(r => r.det !== 'yes' && !r.chk && r.fix !== 'yes');
  const ruled = rows.find(r => r.det === 'yes');
  assert.ok(plain && ruled, '시험 데이터에 탐지 룰이 있는 CVE · 없는 CVE');
  assert.doesNotMatch(row(plain.id, ''), /t-l3/, '칩도 탐지 표시도 없으면 셋째 줄을 두지 않는다');
  assert.match(row(plain.id, '<i>칩</i>'), /<span class="t-l3"><i>칩<\/i><\/span>/);
  const ruledRow = row(ruled.id, '');
  assert.match(ruledRow, /<span class="t-l3"><span class="df df-det"/);
  assert.equal((ruledRow.match(/class="df df-det"/g) || []).length, Math.min(2, ruled.fams.length));
  if (ruled.fams.length > 2) assert.match(ruledRow, new RegExp(`class="df df-more"[^>]*>외 ${ruled.fams.length - 2}<`));
  // 첫 줄 끝은 날짜(칩은 더 이상 첫 줄에 두지 않는다)
  assert.match(row(plain.id, '<i>칩</i>'), /<span class="t-key">공개 09-01<\/span><\/span>\s*<span class="t-l2">/);
  assert.doesNotMatch(d.el('dash-today').innerHTML, /t-opt|t-right/);
});

test('대시보드 최근 동향 — 카드 숫자 = 그 검색어로 연 목록 건수, KPI 아래 변화도 같은 검색어로 센다', () => {
  const d = dashboard();
  edit(d, { 2: { published: '2026-09-21' }, 4: { published: '2026-09-27' }, 5: { published: '2026-09-25' },
            15: { severity: 'Critical', cvss: 9.1 }, 10: { kev_due_date: '2026-09-27' } });
  d.run('renderDashboard()');
  assert.match(d.el('dash-today').innerHTML, /KEV 신규 등재[\s\S]*?등재일 정보를 불러오는 중/, '등재일 파일 전');
  assert.match(d.el('dash-kpis').innerHTML, /id="stat-kev">2<\/span>\s*<span class="kpi-sub"><span class="nw">악용 근거 전체 3건<\/span><\/span>/, '변화를 셀 수 없으면 출처 건수');
  d.run(`detailFiles.evidence = { schema: 1, kev: { 'CVE-2026-0001': ['2026-09-22', '2026-10-10'], 'CVE-2026-0010': ['2026-09-26', '2026-09-27'] } };
    renderDashboard();`);
  const today = d.el('dash-today').innerHTML;
  const cards = [...today.matchAll(/data-card="(\w+)"[\s\S]*?class="t-n" data-query="([^"]+)"[^>]*>(\d+)</g)]
    .map(m => ({ key: m[1], q: unesc(m[2]), n: Number(m[3]) }));
  assert.deepEqual(cards.map(c => c.key), ['kev', 'crit', 'exp']);
  for (const c of cards) assert.equal(search(d, c.q).length, c.n, `${c.key}: ${c.q}`);
  assert.deepEqual(cards.map(c => c.n), [2, 1, 1]);
  const card = key => today.slice(today.indexOf(`data-card="${key}"`), today.indexOf('</article>', today.indexOf(`data-card="${key}"`)));
  assert.deepEqual([...card('kev').matchAll(/data-cve="([^"]+)"/g)].map(m => m[1]), [cve(10), cve(1)], '등재일 최신순');
  assert.match(card('kev'), /class="t-link" data-query="due:3d"[^>]*>미 연방기관 기한 3일 안 1건</, '누구의 기한인지 이름에, 빨간 강조 없이');
  assert.match(card('kev'), /<span class="badge [^"]*">[^<]*<\/span><span class="t-key">등재 09-26<\/span><\/span>/, '줄마다 등재일만 — 첫 줄 끝(22차, 칩은 셋째 줄로)');
  assert.doesNotMatch(card('kev'), /is-hot|t-due|기한 오늘|기한 지남/);
  assert.match(card('kev'), />2건 모두 보기 →</);
  assert.match(card('crit'), /알림 · 갱신 5건 중/);
  assert.match(card('exp'), /<h2>익스플로잇이 나온 새 CVE<\/h2>/, 'PC 세 칸 폭에서 한 줄(22차)');
  assert.match(card('exp'), /새로 공개된 3건 중 · Exploit-DB · Metasploit · PoC/, "머리의 '최근 7일'을 되풀이하지 않는다(22차)");
  assert.match(card('exp'), /data-cve="CVE-2026-0002"/);
  d.run("openCveFrom('CVE-2026-0001', todayLists.kev)");
  assert.equal(d.run('currentView'), 'detail');
  assert.equal(d.el('detail-pos').textContent, 'KEV 신규 등재 · 2 / 2', '이전 · 다음은 그 카드의 순서');
  assert.equal(d.el('detail-origin').textContent, '대시보드');
  const kpis = d.el('dash-kpis').innerHTML;
  assert.match(kpis, /id="stat-total">16<\/span>\s*<span class="kpi-sub"><b class="kpi-up">\+3<\/b> 최근 7일 공개/);
  assert.equal(search(d, 'published:7d').length, 3);
  assert.match(kpis, /id="stat-kev">2<\/span>\s*<span class="kpi-sub"><b class="kpi-up">\+2<\/b> 최근 7일 등재/);
  assert.equal(search(d, 'kev:7d').length, 2);
  assert.match(kpis, /id="stat-24h">5<\/span>\s*<span class="kpi-sub"><span class="nw">Critical 1<\/span> · <span class="nw">KEV 0<\/span><\/span>/);
  assert.match(kpis, /id="stat-ai">1<\/span>\s*<span class="kpi-sub"><b class="kpi-up">\+1<\/b> 최근 7일 공개/);
  assert.equal(search(d, 'published:7d has:ai').length, 1);
  d.run('detailFiles.evidence = null; renderDashboard();');
  assert.match(d.el('dash-today').innerHTML, /불러오지 못해 셀 수 없습니다[\s\S]*?data-query="has:cisa-kev"[^>]*>CISA KEV 전체 보기/,
               '등재일 파일을 못 받으면 0 대신 셀 수 없다고');
});

test('테마 — 시스템 → 라이트 → 다크 → 시스템, 고른 값은 저장', () => {
  const d = dashboard();
  const theme = () => d.run('currentTheme()');
  assert.equal(theme(), 'system');
  d.run('cycleTheme()');
  assert.equal(theme(), 'light');
  assert.equal(d.run("localStorage.getItem('argus-theme')"), 'light');
  assert.equal(d.el('theme-toggle').title, '테마: 라이트 (누르면 다크)');
  d.run('cycleTheme()');
  assert.equal(theme(), 'dark');
  d.run('cycleTheme()');
  assert.equal(theme(), 'system');
  assert.equal(d.run("localStorage.getItem('argus-theme')"), null);
});

test('상세 — 미확인의 사유 (점수 없음 · 추적 밖 제품 · endoflife.date 미제공 · 수정 기록 없음)', () => {
  const d = dashboard();
  d.run("showDetail('CVE-2026-0005')");
  assert.match(d.el('modal-scores').innerHTML, /점수 없음<\/span><\/span><span class="sub">0점이 아니라 미확인/);
  const b5 = d.el('modal-body').innerHTML;
  assert.match(b5, /class="none-card"[\s\S]*?확인된 위협 신호 없음[\s\S]*?7개 항목 중 없음 3 · 미확인 4/);
  assert.match(b5, /st-chip st-unknown" title="[^"]*endoflife\.date에 없는 제품이 있음[^"]*">EOL <b>미확인<\/b>/, '미확인은 사유를 붙인다');
  assert.doesNotMatch(d.el('modal-signals').innerHTML, /c-none|lc-none/, '머리글에는 확인된 것만');
  d.run("showDetail('CVE-2026-0012')");
  assert.match(d.el('modal-body').innerHTML, /lc-unresolved[\s\S]*OpenSSH[\s\S]*사유: endoflife\.date에 없는 제품/);
  d.run("showDetail('CVE-2026-0003')");
  const b3 = d.el('modal-body').innerHTML;
  assert.match(b3, /st-chip st-no">수정 버전 <b>기록 없음<\/b>/);
  assert.match(detailSec(b3, 'd-remedy'), /OSV에 영향 패키지는 있지만 수정 버전 기록이 없습니다/);
});

// 제품 수명주기 화면 — endoflife.date 전체 목록(fixture: tests/fixtures/lifecycle_catalog_sample.json, 기준일 TODAY).
function lifecyclePage(catalog = readJson('lifecycle_catalog_sample.json')) {
  const d = dashboard();
  d.ctx.__cat = catalog;
  d.run('setLifecycleCatalog(__cat);');
  const view = code => {
    d.run(`Object.assign(LC_PAGE, { q: '', soon: false, product: null, auto: null }); LC_PAGE.open.clear(); ${code || ''}; renderLifecycleView();`);
    return d.el('lc-cats').innerHTML;
  };
  return { d, view };
}
const picks = html => [...html.matchAll(/class="lc-pick" data-slug="([^"]+)"/g)].map(m => m[1]);
const catsOf = html => [...html.matchAll(/<section class="lc-cat" data-cat="([^"]+)"/g)].map(m => m[1]);
const rowsOf = html => [...html.matchAll(/<tr( class="([^"]*)")?( hidden)?><td data-label="버전"><b>([^<]+)<\/b>/g)]
  .map(m => ({ cycle: m[4], hidden: !!m[3], cls: m[2] || '' }));

test('제품 수명주기 — 상태 이름은 한국어(목록 칩과 같게), 상태 배지의 개수는 단위까지(24차)', () => {
  const { d } = lifecyclePage();
  assert.deepEqual(JSON.parse(d.run('JSON.stringify(LC.SHORT)')),
                   { ACTIVE: '기본 지원', SECURITY_SUPPORT: '보안 지원', EXTENDED_SUPPORT: '확장 지원', EOL: 'EOL', UNKNOWN: '미확인' });
  assert.match(d.run("lcBadge('EOL', 39)"), />EOL<b>39개<\/b><\/span>$/, "예전 'EOL ×39'");
  assert.match(d.run("lcBadge('ACTIVE')"), /title="기본 지원: 제조사의 기본 지원 기간">기본 지원<\/span>$/);
  for (const s of ['ACTIVE', 'SECURITY_SUPPORT', 'EXTENDED_SUPPORT', 'UNKNOWN']) {
    const badge = d.run(`lcBadge(${JSON.stringify(s)}, 2)`);
    const shown = badge.replace(/<[^>]+>/g, '') + ' ' + (/title="([^"]*)"/.exec(badge) || [])[1];
    assert.doesNotMatch(shown, /ACTIVE|SECURITY|EXTENDED|UNKNOWN|×/, `${s}: 보이는 글 · 마우스 설명`);
    assert.match(badge, new RegExp(`class="lc-badge lc-${s}"`), '색을 정하는 class 는 판정 코드 그대로');
  }
  // 검색어 값은 그대로 영어 낱말(lifecycle:active …) — 판정 코드도 그대로
  assert.equal(d.run("LC.queryStatus('active')"), 'ACTIVE');
  const help = require('fs').readFileSync(require('path').join(__dirname, '..', 'docs', 'cve.html'), 'utf8');
  const lcHelp = help.slice(help.indexOf('id="lc-help"'), help.indexOf('id="lc-meta"'));
  assert.doesNotMatch(lcHelp, /ACTIVE|SECURITY|EXTENDED|UNKNOWN/, '설명 카드도 한국어 상태 이름');
});

test('제품 수명주기 — 분류는 처음에 접혀 있고, 제품 수 · 90일 안에 EOL 제품 수만 보인다', () => {
  const { d, view } = lifecyclePage();
  const html = view();
  assert.deepEqual(catsOf(html), ['os', 'server-app', 'database', 'framework'], '정한 순서 · 제품이 있는 분류만');
  assert.doesNotMatch(html, /lc-grid/, '처음에는 모두 접힘');
  assert.equal((html.match(/aria-expanded="false"/g) || []).length, 4);
  assert.match(html, /data-cat="server-app"[\s\S]*?서버 애플리케이션[\s\S]*?제품 <b>2<\/b>[\s\S]*?90일 안에 EOL <b>1<\/b>/);
  assert.doesNotMatch(html.slice(html.indexOf('data-cat="os"'), html.indexOf('data-cat="server-app"')), /90일 안에 EOL/, '없으면 적지 않는다');
  // 90일 안에 EOL = 기준일 다음 날부터 90일 안(오늘 EOL 은 이미 EOL) — lifecycle.js 로 직접 센 값과 같다
  const LCJ = require('../docs/js/lifecycle.js');
  const cat = readJson('lifecycle_catalog_sample.json');
  const soon = new Set(cat.releases.filter(r => LCJ.eolWithin(r, '<=', 90, TODAY)).map(r => r.product_slug));
  assert.deepEqual([...soon], ['kubernetes']);
  assert.equal(d.el('lc-soon-n').textContent, String(soon.size));
  // 머리는 한 줄에 들어가게 짧게 — 출처(endoflife.date)는 설명 카드 · 버전 표 아래 · 바닥글에(24차)
  assert.equal(d.el('lc-asof').innerHTML, '제품 <b>7</b>개 · 버전 <b>23</b>개 · 상태 기준일 2026-09-27');
  assert.match(d.el('lc-meta').textContent, /^endoflife\.date · 매일 확인 · 마지막 변경 2026-09-27 12:00 UTC$/);
  assert.equal(d.el('lc-count').innerHTML, '', '거르지 않으면 건수 줄이 없다');
  assert.doesNotMatch(html + d.el('lc-asof').innerHTML, /CVE|data-query|release:/, 'CVE 연결은 이 화면에 싣지 않는다');
});

test('제품 수명주기 — 분류를 펴면 이름 격자, 제품을 누르면 지원 중인 버전 먼저 · 지난 버전은 더 보기', () => {
  const { view } = lifecyclePage();
  let html = view("LC_PAGE.open.add('server-app')");
  assert.deepEqual(picks(html), ['kubernetes', 'nginx'], '이름순(대소문자 무시)');
  assert.match(html, /data-slug="kubernetes" title="Kubernetes · 90일 안에 EOL: 1\.34 2026-10-27 \(D-30\)"[^>]*>[\s\S]*?<span class="lc-dday">D-30<\/span>/);
  assert.doesNotMatch(html, /lc-detail/, '제품을 누르기 전에는 표가 없다');
  html = view("LC_PAGE.open.add('server-app'); LC_PAGE.product = 'kubernetes'");
  assert.match(html, /data-slug="kubernetes"[^>]*aria-expanded="true" aria-controls="lc-d-kubernetes"/);
  assert.deepEqual(rowsOf(html), [{ cycle: '1.37', hidden: false, cls: '' }, { cycle: '1.34', hidden: false, cls: 'is-soon' },
                                  { cycle: '1.33', hidden: true, cls: 'lc-extra' }]);
  assert.match(html, /data-kind="지난 버전">지난 버전 1개 더 보기</);
  assert.match(html, /<td data-label="EOL" class="lc-eol">2026-10-27<span class="lc-dday" title="EOL까지 30일">D-30<\/span>/);
  assert.match(html, /lc-UNKNOWN[\s\S]*?<span class="lc-phase">제조사 단계: Maintenance Support<\/span>/, 'UNKNOWN 은 제조사 단계 이름을 함께');
  assert.match(html, /<th>버전<\/th><th>상태<\/th><th>출시<\/th><th title="제조사의 'Active Support' 단계가 끝나는 날입니다\.">기본 지원 종료<\/th><th title="[^"]*">EOL<\/th><th>최신 버전<\/th>/,
               '제품에 있는 단계만 칸으로(Kubernetes 는 확장 지원 없음)');
  assert.doesNotMatch(html, /보안 지원 종료|릴리스/);
  assert.match(html, /별칭 k8s/);
  assert.match(html, /기본 지원 종료 = 'Active Support' 단계의 끝 · EOL = 'Maintenance Support' 단계의 끝<br>출처: <a href="https:\/\/endoflife\.date\/kubernetes"/);
  // 단계가 셋인 제품 · 라벨의 겹치는 앞부분 · 확장 지원 중인 버전은 '지난 버전'이 아니다
  html = view("LC_PAGE.open.add('os'); LC_PAGE.product = 'debian'");
  assert.match(html, /<th title="[^"]*">기본 지원 종료<\/th><th title="[^"]*">EOL<\/th><th title="[^"]*">확장 지원 종료<\/th>/);
  assert.match(html, /<b>13<\/b><span class="lc-cycle-label">\(Trixie\)<\/span>/);
  assert.deepEqual(rowsOf(html).map(r => r.hidden), [false, false, false, false], 'EXTENDED 는 지원 중');
  assert.doesNotMatch(html, /더 보기/);
  // 지원 중인 버전이 없으면 가장 최근 버전 하나만
  const cat = readJson('lifecycle_catalog_sample.json');
  cat.releases = cat.releases.map(r => (r.product_slug === 'redis' ? Object.assign({}, r, { eol_date: '2020-01-01', eol_reached: true }) : r));
  const old = lifecyclePage(cat);
  html = old.view("LC_PAGE.open.add('database'); LC_PAGE.product = 'redis'");
  assert.deepEqual(rowsOf(html).map(r => r.hidden), [false, true, true]);
  assert.match(html, /data-slug="redis"[^>]*title="Redis · 모든 버전이 EOL"[\s\S]*?<span class="lc-gone">전체 EOL<\/span>/);
});

test('제품 수명주기 — 검색: 이름 · 별칭 · 제조사 태그(통째로) · 버전, 맞는 분류만 펼침', () => {
  const { d, view } = lifecyclePage();
  let html = view("LC_PAGE.q = 'k8s'");
  assert.deepEqual(catsOf(html), ['server-app']);
  assert.deepEqual(picks(html), ['kubernetes']);
  assert.match(html, /<span class="lc-pick-sub">별칭 k8s<\/span>/);
  assert.match(html, /class="lc-cat-head is-static"/, '거르는 동안 분류는 접을 수 없이 펼쳐 둔다');
  assert.match(html, /id="lc-d-kubernetes"/, '결과가 하나면 표를 연다');
  assert.equal(d.el('lc-count').innerHTML, '제품 <b>1</b>개 · 분류 <b>1</b>개');
  html = view("LC_PAGE.q = 'SERVER'");
  assert.deepEqual(picks(html), ['windows-server']);
  assert.match(html, /Microsoft Windows <mark>Server<\/mark>/, '대소문자 무시 · 맞은 곳 표시');
  html = view("LC_PAGE.q = 'oracle'");
  assert.deepEqual(picks(html), ['mysql']);
  assert.match(html, /<span class="lc-pick-sub">태그 oracle<\/span>/);
  assert.match(view("LC_PAGE.q = 'orac'"), /찾는 제품이 없습니다/, '태그는 통째로 같을 때만');
  html = view("LC_PAGE.q = 'debian 12'");
  assert.match(html, /<span class="lc-pick-sub">버전 12<\/span>/);
  assert.deepEqual(rowsOf(html).filter(r => /is-hit/.test(r.cls)).map(r => r.cycle), ['12']);
  html = view("LC_PAGE.q = 'bookworm'");
  assert.deepEqual(picks(html), ['debian'], '코드명');
  html = view("LC_PAGE.q = '22'");
  assert.deepEqual(picks(html), ['nodejs'], '숫자는 사이클 앞부분만 — 2022 같은 날짜에 걸리지 않는다');
  html = view("LC_PAGE.q = '8'");
  assert.deepEqual(picks(html).sort(), ['mysql', 'redis'], '8 → 8.4 · 8.0 · 8.10 · 8.8 (숫자는 k8s 같은 이름 · 별칭에 걸지 않는다)');
  // 같은 검색어에서 닫은 표는 다시 열지 않는다(공백만 다른 검색어 포함)
  d.run("Object.assign(LC_PAGE, { q: 'k8s', soon: false, product: null, auto: 'k8s' }); renderLifecycleView();");
  assert.doesNotMatch(d.el('lc-cats').innerHTML, /id="lc-d-kubernetes"/);
});

test('제품 수명주기 — 90일 안에 EOL: 해당 제품만 남은 날 순으로, 칸마다 가장 가까운 버전', () => {
  const { d, view } = lifecyclePage();
  const html = view('LC_PAGE.soon = true');
  assert.deepEqual(catsOf(html), ['server-app']);
  assert.deepEqual(picks(html), ['kubernetes']);
  // 날짜는 한 덩어리로 줄을 바꾼다 — 하이픈에서 끊지 않는다(24차)
  assert.match(html, /<span class="lc-pick-sub">1\.34 · <span class="nw">2026-10-27<\/span><\/span>/);
  assert.match(html, /90일 안에 EOL <b>1<\/b> \/ 2/);
  assert.equal(d.el('lc-count').innerHTML, '제품 <b>1</b>개 · 버전 <b>1</b>개 · 기준일 2026-09-27');
  // 기준일이 바뀌면 다시 센다 — 오늘 EOL 인 버전은 이미 EOL 이라 빠지고, 90일 안으로 들어온 버전이 생긴다
  d.run("lcToday = '2026-10-26';");
  assert.match(view('LC_PAGE.soon = true'), /data-slug="kubernetes"[\s\S]*?<span class="lc-dday">D-1<\/span>/);
  d.run("lcToday = '2026-10-27';");
  const later = view('LC_PAGE.soon = true');
  assert.deepEqual(picks(later), ['windows-server']);
  assert.match(later, /<span class="lc-pick-sub">Windows Server 2016 \(LTSC\) · <span class="nw">2027-01-12<\/span><\/span><\/span><span class="lc-dday">D-77<\/span>/);
});

test('제품 수명주기 — 목록을 못 받으면 안내와 다시 불러오기, 모르는 분류는 뒤에, 값은 이스케이프', () => {
  const d = dashboard();
  d.run('renderLifecycleView();');
  assert.match(d.el('lc-cats').innerHTML, /불러오지 못했습니다[\s\S]*data-lc-retry/, '브라우저가 아니면(fetch 없음) 실패로');
  const cat = readJson('lifecycle_catalog_sample.json');
  cat.products.zzz = Object.assign({}, cat.products.nginx, { label: '<img src=x onerror=alert(1)>', category: 'robots' });
  cat.releases.push({ product_slug: 'zzz', cycle: '1<b>', eol_reached: false });
  const { view } = lifecyclePage(cat);
  const html = view("LC_PAGE.open.add('robots'); LC_PAGE.product = 'zzz'");
  assert.deepEqual(catsOf(html), ['os', 'server-app', 'database', 'framework', 'robots']);
  assert.doesNotMatch(html, /<img|<b>1<b>/);
  assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(html, /<b>1&lt;b&gt;<\/b>/);
  const bad = lifecyclePage({ schema: 2, products: {}, releases: [] });
  assert.match(bad.view(), /불러오지 못했습니다/, '모르는 스키마는 읽지 않는다');
});

test('내보내기 스키마는 그대로 — 파생 값을 CVE 행에 섞지 않는다', () => {
  const d = dashboard();
  filterIds(d, '');
  d.run('filteredCves.forEach(cveContext)');
  const json = d.run('JSON.stringify(filteredCves)');
  assert.doesNotMatch(json, /lifecycle|"entries"|"unresolved"|EXPLOITATION_CONFIRMED|correlations/);
  assert.equal(d.run('toCsv(filteredCves)').split('\n')[0], BASELINE.exports.csv.split('\n')[0]);
});

test('검색어 cwe: 는 번호가 같은 것만 — cwe:79 가 CWE-798 을 잡지 않는다', () => {
  const d = dashboard();
  d.run("allCves.find(c => c.id === 'CVE-2026-0005').cwe = ['CWE-798'];");
  assert.deepEqual(search(d, 'cwe:79'), [cve(3)]);
  assert.deepEqual(search(d, 'cwe:cwe-798'), [cve(5)]);
  assert.deepEqual(search(d, 'cwe:7'), []);
});

test('검색어 vendor: · product: 는 이름의 공백을 빼고 견준다 — 자동 완성 값으로 찾을 수 있다', () => {
  const d = dashboard();
  const values = d.run("buildAffectedFilter('vendor', 'vendor-filter'); JSON.stringify(suggestValues('vendor').map(v => v[0]))");
  assert.ok(JSON.parse(values).includes('apachesoftwarefoundation'), values);
  assert.deepEqual(search(d, 'vendor:apachesoftwarefoundation'), [cve(8)]);
  assert.deepEqual(search(d, 'product:windowsserver2019'), [cve(1)]);
  assert.deepEqual(search(d, 'product:nginx'), [cve(2)], '일부만 적어도 찾는다');
});

test('제품 · 벤더 목록에서 고른 이름은 같은 이름만 — 옆에 적힌 건수와 목록 건수가 같다', () => {
  const d = dashboard();
  const options = JSON.parse(d.run("buildAffectedFilter('product', 'product-filter'); JSON.stringify(topNames.product)"));
  const java = options.find(o => o.name === 'Java SE');
  assert.equal(java.count, 2);
  assert.deepEqual(ids(filterIds(d, "activeFilters.product = 'java se';")), [cve(6), cve(15)]);
  assert.deepEqual(ids(filterIds(d, "activeFilters.product = 'windows server 2019';")), [cve(1)],
                   "'Windows Server 2019 (Server Core installation)' 만 있는 CVE 는 다른 이름이다");
  assert.deepEqual(ids(filterIds(d, "activeFilters.product = 'windows';")), [], '일부만 아는 이름은 검색어 product: 로 찾는다');
  assert.deepEqual(ids(filterIds(d, "activeFilters.vendor = 'oracle';")), [cve(6), cve(15)]);
});

test('영향 제품 순위 — 이름을 코드에 넣지 않는다 (따옴표 · 역슬래시가 든 이름)', () => {
  const d = dashboard();
  const name = "O'Reilly \\'); alert(1); ('";
  d.run(`renderProductBars([{ product: ${JSON.stringify(name)}, vendor: 'x', count: 3 }])`);
  const html = d.el('product-dist').innerHTML;
  assert.match(html, /data-action="filter-product"/);
  assert.doesNotMatch(html, /onclick|filterByProduct\(/, '누르면 하는 일은 ACTIONS 한 곳 — HTML 에 코드가 없다');
  // 누르면 data-product 값(브라우저가 이스케이프를 되돌린 글) 그대로 필터가 걸린다
  d.run(`ACTIONS.get('filter-product')({ dataset: { product: ${JSON.stringify(name)} } })`);
  assert.equal(d.run('activeFilters.product'), name.toLowerCase());
  d.run(`renderProductBars([{ product: 'a" onmouseover="alert(1)', vendor: '', count: 1 }])`);
  assert.match(d.el('product-dist').innerHTML, /data-product="a&quot; onmouseover=&quot;alert\(1\)"/, '큰따옴표는 속성 값 안에서 이스케이프된다');
});

test('CSV — 수식으로 읽힐 칸은 앞에 작은따옴표를 붙인다', () => {
  const d = dashboard();
  d.run("allCves[0].title = '=HYPERLINK(\"http://x.example\",\"click\")'; allCves[1].title = '-2+3'; allCves[2].title = '@SUM(A1)';");
  const csv = d.run('toCsv(allCves.slice(0, 4))').split('\n');
  assert.match(csv[1], /,"'=HYPERLINK\(""http:\/\/x\.example"",""click""\)",/);
  assert.match(csv[2], /,'-2\+3,/);
  assert.match(csv[3], /,'@SUM\(A1\),/);
  assert.doesNotMatch(csv[4], /,'/, '보통 글은 그대로');
});

test('별칭 · 화제도 — 목록 배지 · 별칭 검색 · poc: 검색어 · 상세 · 화제 CVE 칸 (export 가 채운 값)', () => {
  const d = dashboard();
  d.run(`(() => {
    const by = id => allCves.find(c => c.id === id);
    Object.assign(by('CVE-2026-0002'), { has_poc: true, poc_urls: ['https://github.com/a/x'], poc_count: 55, nicknames: ['Java4Shell'] });
    Object.assign(by('CVE-2026-0003'), { has_poc: true, poc_urls: ['https://github.com/b/y'], poc_count: 784,
                                          nicknames: ['PHP2Shell', 'HTTP2Shell'], published: '2026-03-01' });
    Object.assign(by('CVE-2026-0005'), { has_poc: true, poc_urls: ['https://github.com/c/z'], poc_count: 7 });
    Object.assign(by('CVE-2026-0004'), { nicknames: ['CitrixBleed 2'] });
    _haystack.clear();
  })()`);
  // 검색 — 별칭은 CVE 레코드에 없는 이름이라 검색 문구에 따로 넣는다
  assert.deepEqual(search(d, 'java4shell'), [cve(2)]);
  assert.deepEqual(search(d, 'http2shell'), [cve(3)], '다른 이름으로도 찾는다');
  assert.deepEqual(search(d, 'citrixbleed2'), [cve(4)], '띄어 쓴 별칭은 붙여 쓴 표기로도 찾는다');
  assert.deepEqual(search(d, 'citrixbleed 2'), [cve(4)], '띄어 쓴 그대로도 찾는다');
  assert.deepEqual(search(d, 'poc:>=50'), [cve(2), cve(3)]);
  assert.deepEqual(search(d, 'poc:>=100'), [cve(3)]);
  // 목록 — 알림 시각 옆 배지, 마우스를 올리면 출처 · 다른 이름 · 저장소 수
  filterIds(d, '');
  const html = d.el('cve-table-body').innerHTML;
  const row = id => html.split('<tr ').find(r => r.includes(`data-id="${id}"`));
  assert.match(row(cve(2)), /<span class="tag-name" title="별칭: [^"]*공개 PoC 저장소 55개[^"]*악용 근거는 아닙니다\.">Java4Shell<\/span>/);
  assert.match(row(cve(3)), /다른 이름 HTTP2Shell[^"]*">PHP2Shell</);
  assert.doesNotMatch(row(cve(1)), /tag-name/, '별칭이 없으면 배지도 없다');
  // 상세 — 머리글 배지, PoC 행은 저장소 수(링크는 판정 때 실은 앞 몇 개)
  d.run("showDetail('CVE-2026-0002')");
  assert.match(d.el('modal-sev-badge').innerHTML, /class="tag-name"[^>]*>Java4Shell</);
  assert.match(d.el('modal-body').innerHTML, /공개 저장소 55개/);
  assert.match(d.el('modal-body').innerHTML, /링크는 앞 1개만 싣습니다/);
  // 대시보드 — 공개 90일 이내만, 저장소가 많은 순. CVE-2026-0003 은 공개 3월이라 빠진다
  d.run('renderDashboard();');
  const hot = [...d.el('dash-hot').innerHTML.matchAll(/data-cve="([^"]+)"/g)].map(m => m[1]);
  assert.deepEqual(hot, [cve(2), cve(5)]);
  assert.match(d.el('dash-hot').innerHTML, /PoC 저장소 55개/);
  // 접힌 칸 요약은 1위와 그 수를 단위까지(22차 — 예전 'Java4Shell 55 …')
  assert.equal(d.el('fold-hot-sum').textContent, '1위 Java4Shell · PoC 55개');
});

test('별칭 — 뷰 모델 스크립트가 없어도 목록 배지 · 검색이 동작한다', () => {
  const d = withFixture(loadDashboard([{ file: 'docs/js/cve-dashboard.js' }, { file: 'docs/js/cve-detail.js' }, { file: 'docs/js/dashboard-view.js' }]));
  d.run('dataReady = true;');
  d.run("Object.assign(allCves.find(c => c.id === 'CVE-2026-0002'), { has_poc: true, poc_count: 5, nicknames: ['Java4Shell'] }); _haystack.clear();");
  assert.deepEqual([...filterIds(d, "activeFilters.search = 'java4shell';")], [cve(2)]);
  assert.match(d.el('cve-table-body').innerHTML, />Java4Shell<\/span>/);
});

test('i 아이콘 — 글자 i 가 아니라 SVG · cve.html 패널 제목 7곳도 같은 모양 · 글꼴 줄임 선언에 inherit 를 섞지 않는다(19차 3차)', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const d = dashboard();
  const icon = d.run('INFO_ICON');
  assert.match(icon, /^<svg viewBox="0 0 16 16" aria-hidden="true" focusable="false">[^]*<\/svg>$/);
  assert.doesNotMatch(icon.replace(/<[^>]*>/g, ''), /\S/, '아이콘 안에 글자가 없다 — 글꼴에 따라 i 가 원 안에서 밀리지 않게');
  assert.equal(d.run('infoTip("설명입니다.")'),
    `<button type="button" class="info-tip" data-action="info-tip" data-tip="설명입니다." aria-label="설명: 설명입니다." aria-expanded="false">${icon}</button>`);
  assert.equal(d.run('infoTip("")'), '');
  const html = fs.readFileSync(path.join(__dirname, '..', 'docs', 'cve.html'), 'utf8');
  const inner = [...html.matchAll(/<button type="button" class="info-tip"[^>]*>([^]*?)<\/button>/g)].map(m => m[1]);
  assert.equal(inner.length, 7, '대시보드 패널 제목 7곳');
  assert.ok(inner.every(x => x === icon), 'cve.html 의 i 도 infoTip 과 같은 SVG');
  // 'font: 700 10px/1 inherit' 처럼 inherit 를 다른 값과 섞으면 선언 전체가 무효가 되어 i 가 글꼴마다 밀렸다
  const css = fs.readFileSync(path.join(__dirname, '..', 'docs', 'css', 'style.css'), 'utf8');
  const bad = [...css.matchAll(/(?:^|[;{\s])font:\s*([^;}]*)/g)].map(m => m[1].trim()).filter(v => /\binherit\b/.test(v) && v !== 'inherit');
  assert.deepEqual(bad, []);
  // 안내 상자의 i 도 같은 SVG · 룰 이름 옆 i 는 아래 작은 줄 끝에, 그 줄이 없으면 엔진 이름 바로 뒤에
  const src = fs.readFileSync(path.join(__dirname, '..', 'docs', 'js', 'cve-detail.js'), 'utf8');
  assert.match(src, /<span class="info-i" aria-hidden="true">\$\{INFO_ICON\}<\/span>/);
  const dash = fs.readFileSync(path.join(__dirname, '..', 'docs', 'js', 'cve-dashboard.js'), 'utf8');
  assert.match(dash, /<span class="rule-eng">\$\{escapeHtml\(eng\.label\)\}\$\{sub \? `<small>\$\{tipAfter\(sub, note\)\}<\/small>` : infoTip\(note\)\}<\/span>/);
  // 마지막 낱말과 i 를 한 덩어리로 — 16자 넘는 낱말은 묶지 않고, 설명이 없으면 글만
  assert.equal(d.run('tipAfter("기록 없음", "설명.")'), `기록 <span class="tip-nw">없음${d.run('infoTip("설명.")')}</span>`);
  assert.equal(d.run('tipAfter("미확인", "설명.")'), `<span class="tip-nw">미확인${d.run('infoTip("설명.")')}</span>`);
  assert.equal(d.run('tipAfter("a <b> & c", "")'), 'a &lt;b&gt; &amp; c');
  assert.equal(d.run('tipAfter("x org.apache.logging.log4j:log4j-core", "설명.")'), `x org.apache.logging.log4j:log4j-core${d.run('infoTip("설명.")')}`);
});
