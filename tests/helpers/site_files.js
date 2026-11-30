'use strict';
// 검사용 배포본 — fixture 로 만든 data/ 파일(주소 → 내용). pages.test.js(가짜 fetch)와 browser.test.js(실제 브라우저)가 같이 쓴다.
const CTX = require('../../docs/js/context.js');
const { readJson } = require('./dashboard_vm');
const { build, buildPages, LIST_FILE, PACKAGES_LIST_FILE } = require('../../src/build_context.js');

const TODAY = '2026-09-27';
const NOW = new Date(`${TODAY}T12:00:00Z`);
const ALIASES = require('../../data/lifecycle_aliases.json');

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

// 배포본 — 주소(쿼리 빼고) → 내용. over 로 파일을 빼거나(undefined) 바꾼다. extend(inp) 는 만들기 전에 입력을 고친다.
function siteFiles(over = {}, extend = null) {
  const inp = inputs();
  if (extend) extend(inp);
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

module.exports = { TODAY, NOW, ALIASES, inputs, siteFiles };
