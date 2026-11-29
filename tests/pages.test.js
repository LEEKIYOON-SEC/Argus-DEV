'use strict';
// 5차 휴대폰 속도 — 화면용 파일(목록 파일 · 목록용 패키지 · 상세 조각, src/build_context.js)과 받는 방식 셋.
//   list   cves-list.json · cve-packages-list.json 으로 목록을 그리고, 상세는 그 CVE 조각을 받아 채운다.
//   full   목록 파일이 없으면 예전처럼 cves.json · cve-packages.json.
//   detail 알림 링크(cve.html?cve=…)는 조각 하나로 상세를 먼저 그리고, 다른 화면으로 갈 때 목록을 받는다.
// 어느 방식이든 화면 결과(신호 · 검색 · 상세)는 전체 파일로 그린 것과 같아야 한다.
process.env.TZ = 'UTC';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { loadDashboard, readJson } = require('./helpers/dashboard_vm');
const CTX = require('../docs/js/context.js');
const { build, buildPages, writePages, productDecoder, LIST_FILE, PACKAGES_LIST_FILE } = require('../src/build_context.js');

const TODAY = '2026-09-27';
const ALIASES = require('../data/lifecycle_aliases.json');
const FILES = ['lifecycle.js', 'context.js', 'entities.js', 'cwe-data.js', 'cwe.js', 'viewmodel.js', 'cve-dashboard.js',
               'cve-detail.js', 'dashboard-view.js', 'lifecycle-view.js', 'sources-view.js'].map(f => ({ file: `docs/js/${f}` }));
const SECS = ['d-threat', 'd-remedy', 'd-product', 'd-lifecycle', 'd-evidence', 'd-tech', 'd-ai'];

function inputs() {
  return {
    cves: readJson('dashboard_cves.json'),
    stats: readJson('dashboard_stats.json'),
    products: readJson('dashboard_products.json'),
    packages: readJson('dashboard_packages.json'),
    lifecycle: readJson('lifecycle_sample.json'),
    aliases: ALIASES,
    facts: { schema: 1, generated_at: '2026-09-27T03:10:00+00:00', facts: {
      'CVE-2026-0002': { o: ['ai', 'ai'], t: 'Fixture original title', d: 'Fixture original description for the record.' },
    } },
    evidence: { schema: 1, generated_at: '2026-09-27T03:20:00+00:00',
      sources: { 'cisa-kev': { fetched_at: '2026-09-27T02:00:00+00:00', catalog_version: '2026.09.27', released: '', entries: 1 } },
      actions: ['Apply mitigations per vendor instructions.'],
      kev: { 'CVE-2026-0001': ['2026-09-20', '2026-10-11', 0, [], 'Fixture KEV name'] },
      edb: { 'CVE-2026-0002': [['50001', '2026-09-10', '2026-09-11', 1, 'webapps', 'php']] }, msf: {} },
    kevCatalog: null,
  };
}

const NOW = new Date(`${TODAY}T12:00:00Z`);

// 배포본 — 주소(쿼리 빼고) → 내용. over 로 파일을 빼거나(undefined) 바꾼다.
function siteFiles(over = {}) {
  const inp = inputs();
  const pages = buildPages(inp, NOW);
  const files = {
    'data/stats.json': inp.stats, 'data/cve-context.json': build(inp, NOW), 'data/cves.json': inp.cves,
    'data/cve-packages.json': inp.packages, 'data/cve-products.json': inp.products, 'data/lifecycle.json': inp.lifecycle,
    'data/lifecycle_aliases.json': ALIASES, 'data/cve-facts.json': inp.facts, 'data/cve-evidence.json': inp.evidence,
    [`data/${LIST_FILE}`]: pages.list, [`data/${PACKAGES_LIST_FILE}`]: pages.packages,
  };
  for (const s of pages.shards) files[`data/${CTX.detailShardFile(s.shard)}`] = s;
  for (const [k, v] of Object.entries(over)) { if (v === undefined) delete files[k]; else files[k] = v; }
  return files;
}

const settle = async () => { for (let i = 0; i < 20; i++) await new Promise(r => setImmediate(r)); };

// 화면 스크립트를 그 주소로 열고 init() — 받은 주소를 남긴다.
async function open(url, files) {
  const d = loadDashboard(FILES);
  const asked = [];
  d.ctx.location.href = `https://example.test/${url}`;
  d.ctx.location.search = url.includes('?') ? url.slice(url.indexOf('?')) : '';
  d.ctx.fetch = u => {
    asked.push(String(u));
    const body = files[String(u).split('?')[0]];
    return Promise.resolve({ ok: body !== undefined, status: body === undefined ? 404 : 200,
                             json: () => (body === undefined ? Promise.reject(new Error('404')) : Promise.resolve(JSON.parse(JSON.stringify(body)))) });
  };
  d.run(`lcToday = ${JSON.stringify(TODAY)};`);
  await d.run('init()');
  await settle();
  return { d, asked, data: () => asked.filter(a => a.startsWith('data/')).map(a => a.split('?')[0]) };
}

async function detailBody(page, id) {
  page.d.run(`showDetail(${JSON.stringify(id)}, { full: true })`);
  await settle();
  return page.d.el('modal-body').innerHTML;
}

const section = (body, id) => {
  const start = body.indexOf(`id="${id}"`);
  const ends = SECS.map(x => body.indexOf(`id="${x}"`)).filter(i => i > start);
  return start < 0 ? '' : body.slice(start, ends.length ? Math.min(...ends) : body.length);
};

/* ---------- 만드는 쪽 (src/build_context.js) ---------- */

test('목록 파일 — 상세 전용 필드를 빼고, 룰은 온 곳만 남긴다. 행 수 · 나머지 필드는 그대로', () => {
  const inp = inputs();
  const { list } = buildPages(inp, NOW);
  assert.equal(list.schema, 1);
  assert.equal(list.shards, CTX.DETAIL_SHARDS);
  assert.equal(list.stats_at, inp.stats.generated_at, '조각 주소의 판 표시(?v=)로 쓴다');
  assert.equal(list.rows.length, inp.cves.length);
  inp.cves.forEach((cve, i) => {
    const row = list.rows[i];
    for (const k of CTX.DETAIL_ONLY) assert.ok(!(k in row), `${cve.id} 에 ${k} 가 없다`);
    for (const [k, v] of Object.entries(cve)) if (!CTX.DETAIL_ONLY.includes(k)) assert.deepEqual(row[k], v, `${cve.id}.${k}`);
  });
  const ruled = inp.cves.filter(c => c.rules && Object.keys(c.rules).length);
  assert.ok(ruled.length, '룰이 있는 행이 있어야 시험이 된다');
  for (const c of ruled) assert.deepEqual(list.rows.find(r => r.id === c.id).rule_sources, CTX.ruleSourcesOf(c));
  assert.deepEqual(CTX.ruleSourcesOf({ rules: { sigma: {}, network: [{ engine: 'snort3', source: 'Snort 3 Community' },
                                                                      { engine: 'suricata7', source: 'Suricata 7 ET Open' }] } }),
                   ['sigma', 'snort-community', 'et-open']);
});

test('목록용 패키지 — 이름은 그대로(데이터 지문이 같다), 버전은 빼고 고친 버전이 있는 CVE 만 따로', () => {
  const inp = inputs();
  const { packages } = buildPages(inp, NOW);
  const full = inp.packages.packages;
  assert.deepEqual(Object.keys(packages.packages).sort(), Object.keys(full).sort());
  for (const [id, m] of Object.entries(full)) assert.deepEqual(Object.keys(packages.packages[id]), Object.keys(m), id);
  assert.deepEqual(packages.fixed.sort(), Object.keys(full).filter(id => CTX.hasFix(full[id])).sort());
  assert.ok(packages.fixed.length && packages.fixed.length < Object.keys(full).length, '고친 버전이 있는 것 · 없는 것이 섞여야 시험이 된다');
  assert.deepEqual(CTX.fingerprint({ packages }).packages, CTX.fingerprint({ packages: inp.packages }).packages,
                   'CI 사전 계산(cve-context.json)이 목록용 파일로도 맞는다');
});

test('상세 조각 — CVE 마다 CTX.detailShardOf 조각 하나에 전체 행(자르기 전 영향 제품) · 패키지 · 원문 · 출처 날짜', () => {
  const inp = inputs();
  const { shards } = buildPages(inp, NOW);
  assert.equal(shards.length, CTX.DETAIL_SHARDS);
  const affectedOf = productDecoder(inp.products);
  for (const cve of inp.cves) {
    const homes = shards.filter(s => cve.id in s.cves).map(s => s.shard);
    assert.deepEqual(homes, [CTX.detailShardOf(cve.id)], `${cve.id} 는 조각 하나에만`);
    const e = shards[homes[0]].cves[cve.id];
    assert.deepEqual(e.row, Object.assign({}, cve, { affected: affectedOf(cve) }));
    assert.deepEqual(e.packages, inp.packages.packages[cve.id]);
  }
  const s1 = shards[CTX.detailShardOf('CVE-2026-0001')];
  assert.deepEqual(s1.cves['CVE-2026-0001'].evidence.kev,
                   ['2026-09-20', '2026-10-11', 'Apply mitigations per vendor instructions.', [], 'Fixture KEV name'], '조치 문구는 번호 대신 글로');
  const s2 = shards[CTX.detailShardOf('CVE-2026-0002')];
  assert.deepEqual(s2.cves['CVE-2026-0002'].facts, inp.facts.facts['CVE-2026-0002']);
  assert.equal(s2.facts_at, inp.facts.generated_at);
  assert.equal(s2.evidence_at, inp.evidence.generated_at);
  assert.equal(CTX.detailShardFile(7), 'detail/007.json');
  assert.equal(CTX.detailShardOf('cve-2026-0001'), CTX.detailShardOf('CVE-2026-0001'), '대소문자와 상관없이 같은 조각');
});

test('쓰기 — 조각을 다 쓴 뒤 목록 파일을 맨 마지막에. 도중에 실패하면 목록 파일을 지워 전체 파일로 동작하게', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'argus-pages-'));
  try {
    const pages = buildPages(inputs(), NOW);
    const w = writePages(dir, pages);
    assert.equal(w.shards, CTX.DETAIL_SHARDS);
    assert.equal(fs.readdirSync(path.join(dir, 'detail')).length, CTX.DETAIL_SHARDS);
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dir, LIST_FILE), 'utf8')), pages.list);
    assert.ok(fs.existsSync(path.join(dir, PACKAGES_LIST_FILE)));
    assert.ok(!fs.existsSync(path.join(dir, 'detail.tmp')) && !fs.existsSync(path.join(dir, 'detail.old')), '임시 폴더는 남기지 않는다');
    // 다시 쓰면 앞 조각을 바꿔 끼운다
    writePages(dir, pages);
    assert.equal(fs.readdirSync(path.join(dir, 'detail')).length, CTX.DETAIL_SHARDS);
    // 목록 파일을 쓰다 실패 — 목록 · 목록용 패키지 파일을 남기지 않는다
    const broken = Object.assign({}, pages, { list: { bad: 1n } });
    assert.throws(() => writePages(dir, broken));
    assert.ok(!fs.existsSync(path.join(dir, LIST_FILE)), '목록 파일이 없으면 화면은 예전처럼 cves.json 을 받는다');
    assert.ok(!fs.existsSync(path.join(dir, PACKAGES_LIST_FILE)));
    assert.ok(!fs.existsSync(path.join(dir, `${LIST_FILE}.tmp`)));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ---------- 화면 쪽 ---------- */

test('목록 — 목록 파일 · 목록용 패키지로 그린다(cves.json · cve-packages.json · cve-facts.json 을 받지 않는다)', async () => {
  const page = await open('cve.html?view=cves', siteFiles());
  assert.equal(page.d.run('dataMode'), 'list');
  const got = page.data();
  for (const f of [LIST_FILE, PACKAGES_LIST_FILE, 'stats.json', 'cve-products.json', 'lifecycle.json']) assert.ok(got.includes(`data/${f}`), f);
  for (const f of ['cves.json', 'cve-packages.json', 'cve-facts.json']) assert.ok(!got.includes(`data/${f}`), `${f} 는 받지 않는다`);
  assert.equal(page.d.run('allCves.length'), 16);
  assert.equal(page.d.run("allCves.some(c => 'analysis' in c || 'references' in c)"), false);
  assert.ok(page.d.run("document.getElementById('cve-table-body').innerHTML").includes('data-id="CVE-2026-0001"'), '목록이 그려진다');
});

test('목록 — 신호 · 검색 · 조건 칩 · 출처 건수가 전체 파일로 그린 것과 같다', async () => {
  const files = siteFiles();
  const list = await open('cve.html?view=cves', files);
  const full = await open('cve.html?view=cves', siteFiles({ [`data/${LIST_FILE}`]: undefined, [`data/${PACKAGES_LIST_FILE}`]: undefined }));
  assert.equal(full.d.run('dataMode'), 'full');
  assert.equal(list.d.run('contextValid'), true, '목록용 패키지로도 CI 사전 계산 지문이 맞는다');
  const states = p => p.d.run('JSON.stringify(allCves.map(c => [c.id, cveContext(c).states, cveContext(c).correlations]))');
  assert.equal(states(list), states(full), 'PATCH_AVAILABLE 포함 모든 신호');
  for (const q of ['apache2', 'has:patch', 'no:patch', 'has:sigma', 'has:kev', 'has:exploit', 'eol:yes', 'Widget', 'kev:7d', 'is:exploited']) {
    assert.deepEqual(list.d.run(`queryList(${JSON.stringify(q)}).map(c => c.id)`), full.d.run(`queryList(${JSON.stringify(q)}).map(c => c.id)`), q);
  }
  assert.equal(list.d.run('JSON.stringify(ruleSourceCounts())'), full.d.run('JSON.stringify(ruleSourceCounts())'), '출처 화면 룰 건수');
  list.d.run('renderQuickChips()'); full.d.run('renderQuickChips()');
  assert.equal(list.d.el('quick-chips').innerHTML, full.d.el('quick-chips').innerHTML);
});

test('목록에서 상세 — 조각이 올 때까지 본문은 기다리고, 오면 전체 파일로 그린 것과 같다(원문은 조각에서)', async () => {
  const id = 'CVE-2026-0002';
  const list = await open('cve.html?view=cves', siteFiles());
  const full = await open('cve.html?view=cves', siteFiles({ [`data/${LIST_FILE}`]: undefined, [`data/${PACKAGES_LIST_FILE}`]: undefined }));
  list.d.run(`showDetail(${JSON.stringify(id)}, { full: true })`);
  assert.match(list.d.el('modal-body').innerHTML, /불러오는 중/, '조각 전에는 분석 · 룰 · 참고 링크를 없음으로 그리지 않는다');
  assert.equal(list.d.el('modal-id').textContent, id, '머리글은 목록 행으로 바로');
  await settle();
  const want = await detailBody(full, id);
  assert.equal(list.d.el('modal-body').innerHTML, want, '본문 전체가 같다');
  assert.match(want, /Fixture original description/, '원문이 그려진다');
  const shards = list.asked.filter(a => a.startsWith('data/detail/'));
  assert.deepEqual(shards, [`data/${CTX.detailShardFile(CTX.detailShardOf(id))}?v=${encodeURIComponent('2026-09-27T03:00:00+00:00')}`],
                   '그 CVE 조각 하나만, 목록 파일의 판으로');
  assert.ok(!list.data().includes('data/cve-facts.json'), '원문 전체 파일(12MB)은 받지 않는다');
  assert.ok(list.data().includes('data/cve-evidence.json'), '출처 날짜 파일은 예전처럼(목록 필터도 쓴다)');
  // 같은 조각의 다른 CVE 는 다시 받지 않는다
  const sib = list.d.run(`allCves.map(c => c.id).find(x => x !== ${JSON.stringify(id)} && CTX.detailShardOf(x) === CTX.detailShardOf(${JSON.stringify(id)}))`);
  if (sib) { await detailBody(list, sib); assert.equal(list.asked.filter(a => a.startsWith('data/detail/')).length, 1); }
});

test('목록에서 상세 — 조각을 못 받으면 있는 것으로 그리고 빠진 것을 알린다', async () => {
  const id = 'CVE-2026-0002';
  const files = siteFiles({ [`data/${CTX.detailShardFile(CTX.detailShardOf(id))}`]: undefined });
  const list = await open('cve.html?view=cves', files);
  const body = await detailBody(list, id);
  assert.match(body, /상세 조각\(data\/detail\/\d{3}\.json\)을 받지 못해/);
  assert.match(body, /상세 조각을 받지 못해 원문을 보여 드리지 못합니다/);
  assert.match(body, /id="d-threat"/, '목록 행으로 그릴 수 있는 칸은 그린다');
});

test('알림 링크 — 조각 하나와 작은 파일만 받아 상세를 그리고, 본문은 전체 파일로 그린 것과 같다', async () => {
  const id = 'CVE-2026-0002';
  const page = await open(`cve.html?cve=${id}`, siteFiles());
  assert.equal(page.d.run('dataMode'), 'detail');
  assert.deepEqual(page.data().sort(), ['data/lifecycle.json', 'data/lifecycle_aliases.json', `data/${CTX.detailShardFile(CTX.detailShardOf(id))}`,
                                        'data/stats.json'].sort(), '목록 · 패키지 · 제품 · 원문 전체 파일은 받지 않는다');
  assert.equal(page.d.el('modal-id').textContent, id);
  const body = page.d.el('modal-body').innerHTML;
  const full = await open('cve.html?view=cves', siteFiles({ [`data/${LIST_FILE}`]: undefined, [`data/${PACKAGES_LIST_FILE}`]: undefined }));
  const want = await detailBody(full, id);
  for (const sec of SECS.filter(s => s !== 'd-evidence')) assert.equal(section(body, sec), section(want, sec), sec);
  assert.match(section(body, 'd-evidence'), /cve-facts\.json \(원문 · export\) <b>/, '받지 않은 파일(제품 · 사전 계산)만 데이터 판 목록에서 빠진다');
  assert.match(body, /Fixture original description/);
  assert.equal(page.d.el('modal-title').textContent, full.d.el('modal-title').textContent);
  assert.equal(page.d.el('modal-scores').innerHTML, full.d.el('modal-scores').innerHTML);
});

test('알림 링크 — 다른 화면 · 검색 · 다른 CVE 로 가면 그때 목록을 받는다(그 전에는 받지 않는다)', async () => {
  const id = 'CVE-2026-0002';
  const page = await open(`cve.html?cve=${id}`, siteFiles());
  assert.ok(!page.data().includes(`data/${LIST_FILE}`));
  page.d.run("switchView('cves')");
  await settle();
  assert.equal(page.d.run('dataMode'), 'list');
  assert.ok(page.data().includes(`data/${LIST_FILE}`) && page.data().includes('data/cve-context.json'));
  assert.equal(page.d.run('allCves.length'), 16);
  assert.ok(page.d.el('cve-table-body').innerHTML.includes('data-id="CVE-2026-0001"'));
  assert.equal(page.d.run(`allCves.find(c => c.id === ${JSON.stringify(id)})._detail`), true, '이미 받은 조각은 목록 행에 채운다');
  assert.equal(page.d.run('detailFiles.evidence !== shardEvidence'), true, '출처 날짜는 목록 필터용 전체 파일로 다시(조각 것은 그 CVE 만 있다)');
  assert.equal(page.d.run("!!(detailFiles.evidence && detailFiles.evidence.kev['CVE-2026-0001'])"), true, '다른 CVE 의 KEV 등재일도 있다');
  // 검색 입력도 목록을 부른다
  const p2 = await open(`cve.html?cve=${id}`, siteFiles());
  p2.d.run("renderSearchPreview('apache')");
  await settle();
  assert.equal(p2.d.run('dataMode'), 'list');
  // 다른 CVE 를 열면 목록을 받은 뒤 그 CVE 를 연다
  const p3 = await open(`cve.html?cve=${id}`, siteFiles());
  p3.d.run("openCve('CVE-2026-0001')");
  await settle();
  assert.equal(p3.d.run('dataMode'), 'list');
  assert.equal(p3.d.el('modal-id').textContent, 'CVE-2026-0001');
});

test('알림 링크 — 조각이 없거나 그 CVE 가 없으면 예전처럼 다 받아서 연다', async () => {
  const id = 'CVE-2026-0002';
  const shard = `data/${CTX.detailShardFile(CTX.detailShardOf(id))}`;
  const page = await open(`cve.html?cve=${id}`, siteFiles({ [shard]: undefined, [`data/${LIST_FILE}`]: undefined }));
  assert.equal(page.d.run('dataMode'), 'full');
  assert.equal(page.d.el('modal-id').textContent, id);
  assert.match(page.d.el('modal-body').innerHTML, /id="d-threat"/);
  const odd = await open('cve.html?cve=CVE-2026-9999', siteFiles());
  assert.equal(odd.d.run('dataMode'), 'list', '추적 목록에 없는 CVE — 목록을 받아 예전 안내를 보인다');
  assert.match(odd.d.el('modal-body').innerHTML, /지금 추적 목록\(최근 90일 안에 갱신된 CVE\)에 없는 CVE/);
});

test('목록용 패키지인데 CI 사전 계산이 안 맞으면 전체 패키지 파일로 바꿔 수명주기를 직접 센다', async () => {
  const ctx = JSON.parse(JSON.stringify(build(inputs(), NOW)));
  ctx.inputs.packages = 'stale';
  const page = await open('cve.html?view=cves', siteFiles({ 'data/cve-context.json': ctx }));
  assert.ok(page.data().includes('data/cve-packages.json'), '드문 경우 — 사전 계산 지문이 다를 때');
  assert.equal(page.d.run('packagesFixed'), null);
  const full = await open('cve.html?view=cves', siteFiles({ 'data/cve-context.json': ctx, [`data/${LIST_FILE}`]: undefined,
                                                            [`data/${PACKAGES_LIST_FILE}`]: undefined }));
  const states = p => p.d.run('JSON.stringify(allCves.map(c => [c.id, cveContext(c).states]))');
  assert.equal(states(page), states(full));
});

test('JSON 내보내기 — 목록 칸만, 어떤 상세를 열었는지와 상관없이 같다(전체는 data/cves.json 안내)', async () => {
  const page = await open('cve.html?view=cves', siteFiles());
  const exportJson = () => {
    page.d.run("window.__saved = null; downloadBlob = (content, name) => { window.__saved = content; };");
    page.d.run("exportData('json')");
    return JSON.parse(page.d.run('window.__saved'));
  };
  const before = exportJson();
  await detailBody(page, 'CVE-2026-0002');
  assert.equal(page.d.run("allCves.find(c => c.id === 'CVE-2026-0002')._detail"), true);
  const after = exportJson();
  assert.deepEqual(after, before, '상세를 연 행도 목록 칸만');
  assert.ok(after.every(r => !('analysis' in r) && !('_detail' in r) && !('rules' in r)));
  const html = fs.readFileSync(path.join(__dirname, '..', 'docs', 'cve.html'), 'utf8');
  assert.match(html, /JSON은 목록 칸만 담습니다[\s\S]*<a href="data\/cves\.json" download>data\/cves\.json<\/a>/);
});
