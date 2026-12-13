#!/usr/bin/env node
// AI 분석 지시문의 제품 수명주기 근거(13차) — 화면 · build_context.js 와 같은 docs/js/lifecycle.js 로 판정한다(다시 구현하지 않는다).
// 파이썬(src/lifecycle_facts.py)이 CVE 하나마다 부른다.
// 사용: node src/eol_facts.js lifecycle.json lifecycle_aliases.json  < {"today": "YYYY-MM-DD", "affected": [...], "packages": {...}}
// 출력: {"entries": [{product, cycle, status, eol_date, extended_support_end, supported}], "unresolved": n}
//   status 는 lifecycle.statusOf 그대로(ACTIVE · SECURITY_SUPPORT · EXTENDED_SUPPORT · EOL · UNKNOWN). supported 는 지원이 끝난 판일 때
//   같은 제품에서 아직 지원되는(ACTIVE · SECURITY_SUPPORT) 판 — 새것부터 3개.
'use strict';
const fs = require('fs');
const path = require('path');
const LC = require(path.join(__dirname, '..', 'docs', 'js', 'lifecycle.js'));

const SUPPORTED = new Set(['ACTIVE', 'SECURITY_SUPPORT']);
const ENDED = new Set(['EOL', 'EXTENDED_SUPPORT']);

function readJson(file, fallback) {
  if (!file || !fs.existsSync(file)) return fallback;
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function facts(data, aliases, input) {
  const today = /^\d{4}-\d{2}-\d{2}$/.exec(String(input.today || '')) ? input.today : LC.localToday(new Date());
  const products = data.products || {};
  const matcher = LC.createMatcher(data, aliases);
  const result = matcher.forCve(input.affected || [], input.packages || {});
  const supportedOf = slug => (matcher.releasesBy[slug] || [])
    .filter(r => SUPPORTED.has(LC.statusOf(r, products[slug], today)))
    .sort((a, b) => String(b.release_date || '').localeCompare(String(a.release_date || '')))
    .slice(0, 3).map(r => String(r.cycle));
  const entries = result.entries.map(e => {
    const status = LC.statusOf(e.rel, products[e.slug], today);
    return {
      product: (products[e.slug] && products[e.slug].label) || e.slug,
      cycle: String(e.rel.cycle),
      status,
      eol_date: typeof e.rel.eol_date === 'string' ? e.rel.eol_date : null,
      extended_support_end: typeof e.rel.extended_support_end === 'string' ? e.rel.extended_support_end : null,
      supported: ENDED.has(status) ? supportedOf(e.slug) : [],
    };
  });
  return { entries, unresolved: result.unresolved.length };
}

function main() {
  const [lifecyclePath, aliasPath] = process.argv.slice(2);
  const data = readJson(lifecyclePath, null);
  if (!data) throw new Error(`lifecycle data not found: ${lifecyclePath}`);
  const input = JSON.parse(fs.readFileSync(0, 'utf8') || '{}');
  process.stdout.write(JSON.stringify(facts(data, readJson(aliasPath, {}), input)));
}

if (require.main === module) {
  try {
    main();
  } catch (e) {
    process.stderr.write(String(e && e.stack || e));
    process.exit(1);
  }
}

module.exports = { facts };
