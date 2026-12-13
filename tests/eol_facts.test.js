'use strict';
// src/eol_facts.js — AI 분석 지시문의 제품 수명주기 근거(13차). 화면과 같은 docs/js/lifecycle.js 판정을 그대로 쓰는지,
// 파이썬(src/lifecycle_facts.py)이 부르는 명령줄 꼴이 같은 답을 내는지 본다.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const LC = require('../docs/js/lifecycle.js');
const H = require('../src/eol_facts.js');
const { readJson } = require('./helpers/dashboard_vm');

const TODAY = '2026-09-27';
const ALIASES = require('../data/lifecycle_aliases.json');
const SAMPLE = readJson('lifecycle_sample.json');
const HELPER = path.join(__dirname, '..', 'src', 'eol_facts.js');
const AFFECTED = [
  { vendor: 'Microsoft', product: 'Windows Server 2019', versions: 'x' },
  { vendor: 'Microsoft', product: 'Windows 10 Version 22H2', versions: 'x' },
  { vendor: 'F5', product: 'nginx', versions: '1.25.0 부터 1.25.5 이전' },
  { vendor: 'OpenBSD', product: 'OpenSSH', versions: '9.8p1 이전' },
];

test('판정은 화면과 같은 lifecycle.js — 상태 · 날짜 · 제품 이름', () => {
  const out = H.facts(SAMPLE, ALIASES, { today: TODAY, affected: AFFECTED, packages: {} });
  const matcher = LC.createMatcher(SAMPLE, ALIASES);
  const site = matcher.forCve(AFFECTED, {});
  assert.equal(out.entries.length, site.entries.length);
  site.entries.forEach((e, i) => {
    assert.equal(out.entries[i].status, LC.statusOf(e.rel, SAMPLE.products[e.slug], TODAY));
    assert.equal(out.entries[i].product, SAMPLE.products[e.slug].label);
    assert.equal(out.entries[i].cycle, String(e.rel.cycle));
  });
  assert.deepEqual(out.entries.map(e => [e.product, e.cycle, e.status, e.eol_date, e.extended_support_end]), [
    ['Microsoft Windows Server', '2019', 'SECURITY_SUPPORT', '2029-01-09', null],
    ['Microsoft Windows', '10-22h2', 'EXTENDED_SUPPORT', '2025-10-14', '2028-10-10'],
    ['nginx', '1.25', 'EOL', '2024-05-29', null],
  ]);
  assert.equal(out.unresolved, 1, 'OpenSSH 는 upstream 에 없다');
});

test('지원이 끝난 판에만 아직 지원되는 판을 — 같은 제품, 새것부터 셋', () => {
  const out = H.facts(SAMPLE, ALIASES, { today: TODAY, affected: AFFECTED, packages: {} });
  const by = Object.fromEntries(out.entries.map(e => [e.cycle, e.supported]));
  assert.deepEqual(by['1.25'], ['1.31', '1.30'], '1.26 · 1.24 는 지원이 끝났다');
  assert.deepEqual(by['10-22h2'], ['11-24h2-iot-lts', '11-24h2-e-lts', '11-24h2-e'], '셋까지');
  assert.deepEqual(by['2019'], [], '아직 지원 중인 판에는 붙이지 않는다');
  const later = H.facts(SAMPLE, ALIASES, { today: '2031-01-01', affected: AFFECTED.slice(2, 3), packages: {} });
  assert.ok(later.entries[0].supported.every(c => ['1.31', '1.30'].includes(c)));
});

test('오늘 날짜가 깨졌으면 이 컴퓨터의 오늘로', () => {
  const bad = H.facts(SAMPLE, ALIASES, { today: '12/12/2026', affected: AFFECTED.slice(2, 3) });
  const good = H.facts(SAMPLE, ALIASES, { today: LC.localToday(new Date()), affected: AFFECTED.slice(2, 3) });
  assert.deepEqual(bad, good);
  assert.deepEqual(H.facts(SAMPLE, ALIASES, { today: TODAY }), { entries: [], unresolved: 0 }, '영향 제품이 없으면 빈 답');
});

test('명령줄 — 파이썬이 부르는 꼴이 같은 답을 내고, 데이터가 없으면 실패로 끝난다', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'eol-facts-'));
  try {
    const data = path.join(dir, 'lifecycle.json');
    const aliases = path.join(dir, 'lifecycle_aliases.json');
    fs.writeFileSync(data, JSON.stringify(SAMPLE));
    fs.writeFileSync(aliases, JSON.stringify(ALIASES));
    const input = { today: TODAY, affected: AFFECTED, packages: {} };
    const run = spawnSync(process.execPath, [HELPER, data, aliases], { input: JSON.stringify(input), encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(JSON.parse(run.stdout), H.facts(SAMPLE, ALIASES, input));
    const noAliases = spawnSync(process.execPath, [HELPER, data, path.join(dir, 'none.json')],
      { input: JSON.stringify(input), encoding: 'utf8' });
    assert.equal(noAliases.status, 0, '별칭 파일이 없어도 판정한다');
    const missing = spawnSync(process.execPath, [HELPER, path.join(dir, 'none.json'), aliases], { input: '{}', encoding: 'utf8' });
    assert.equal(missing.status, 1);
    assert.match(missing.stderr, /lifecycle data not found/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
