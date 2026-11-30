'use strict';
// 실제 브라우저 화면 검사(DEV 전용) — 휴대폰 폭(393 · 360 · 320px)에서
//   · 화면 넷(대시보드 · 목록 · 수명주기 · 출처)과 상세가 화면보다 넓지 않고 보이는 요소가 화면 밖으로 나가지 않는다.
//     접힌 칸 · 메뉴 · 팝업 · 설명 버튼을 하나씩 열어서도 본다.
//   · 상세가 열린다 — 알림 링크(조각 하나) · 목록에서 누르기 · 화면용 파일이 없을 때(전체 파일).
//   · 스크립트 오류 · 콘솔 오류 · 예상 밖 요청 실패가 없다.
// 데이터는 fixture(tests/helpers/site_files.js)에 긴 제목 · 긴 패키지 이름이 많은 CVE 한 건을 더한 것이다(다른 검사의 기준값은 그대로).
// Playwright 가 없거나 브라우저를 띄우지 못하면 건너뛴다.
// 실데이터로 돌리기: ARGUS_UI_DATA=<내려받은 data 폴더> [ARGUS_UI_CVES=CVE-…,CVE-…] node --test tests/browser.test.js
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { siteFiles } = require('./helpers/site_files');
const CTX = require('../docs/js/context.js');
const { LIST_FILE, PACKAGES_LIST_FILE } = require('../src/build_context.js');

let pw = null;
try { pw = require('playwright'); } catch (_) { /* 없으면 건너뛴다 */ }

const DOCS = path.resolve(__dirname, '..', 'docs');
const FIXTURES = path.resolve(__dirname, 'fixtures');
const WIDTHS = [393, 360, 320];
const LONG_ID = 'CVE-2026-1234567';
// 운영 데이터에서 잰 가장 긴 값(2026-11-30 · 22,089건) — 띄어쓰기 없는 낱말이 제목 57자 · 설명 81자 · 영향 제품 50자, 별칭 16자.
const TITLE_PATH = '`GET /api/v1/events/subscriptions/validation/condition/<expr>`';
const CLASS_PATH = 'server/shared/src/main/java/cn/surveyking/server/storage/LocalStorageService.java';
const PACKAGES = ['Microsoft.AspNetCore.Components.WebAssembly.Server', 'com.fasterxml.jackson.core:jackson-databind',
                  'suse/manager/5.0/x86_64/server:5.0.5.7.30.1', 'golang.org/x/crypto/ssh/knownhosts', 'github.com/jackc/pgx/v5/pgproto3'];
const SECTIONS = ['d-threat', 'd-remedy', 'd-product', 'd-evidence', 'd-tech', 'd-ai'];
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
                '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };

// 긴 내용의 CVE — 제목 · 설명 · 영향 제품 · 패키지 이름 · 참고 링크 · 알림 근거가 운영 데이터의 가장 긴 값만큼 길다.
function addLongCve(inp) {
  const row = JSON.parse(JSON.stringify(inp.cves.find(c => c.id === 'CVE-2026-0001')));
  const url = i => `https://github.com/advisories/GHSA-xxxx-yyyy-zzzz/${CLASS_PATH}?tab=readme-ov-file&ref=${i}#remediation-and-mitigation`;
  Object.assign(row, {
    id: LONG_ID,
    title: `OpenMetadata ${TITLE_PATH} 경로의 SpEL 표현식 주입으로 인증 없이 원격 코드를 실행할 수 있는 취약점`,
    description: `${CLASS_PATH} 의 경로 검사가 빠져 인증 없이 원격에서 임의 파일을 읽고 쓸 수 있습니다. ${PACKAGES.join(' · ')} 를 쓰는 서비스가 영향을 받습니다.`,
    nicknames: ['IngressNightmare', 'Looney Tunables'], poc_count: 1234, has_poc: true,
    poc_urls: Array.from({ length: 8 }, (_, i) => `https://github.com/someone-with-a-long-name-${i}/${LONG_ID}-proof-of-concept-exploit`),
    affected: Array.from({ length: 30 }, (_, i) => ({ vendor: `Vendor ${i}`, product: `${PACKAGES[i % PACKAGES.length]}${i}`,
                                                    versions: `10.0.17763.0 부터 10.0.17763.9245 이전 · 9.0.0-preview.${i} 부터 9.0.${i} 이전` })),
    references: Array.from({ length: 12 }, (_, i) => url(i)),
    metasploit_modules: ['exploit/linux/http/openmetadata_spel_expression_injection_remote_code_execution'],
    has_metasploit_module: true, has_public_exploit: true, is_vulncheck_kev: true, ssvc_exploitation: 'active',
    triggers: ['kev', 'kev_ransomware', 'vulncheck_kev', 'ssvc_active', 'metasploit', 'exploitdb', 'epss_critical'],
    cwe: ['CWE-787', 'CWE-122', 'CWE-20'], _exploit_db_url: 'https://www.exploit-db.com/exploits/99999',
    analysis: { root_cause: `${CLASS_PATH} 의 경계 검사 누락으로 힙 버퍼를 넘겨 쓴다. [추정] CWE-787 특성상 ${PACKAGES[1]} 역직렬화가 원인으로 보인다.`,
                scenario: `**초기 접근(Initial Access)** – ${TITLE_PATH} 로 요청을 보낸다 (T1190: Exploit Public-Facing Application).\n**실행(Execution)** – ${url(0)}`,
                impact: `서버 장악 — ${CLASS_PATH}`, mitigation: [`${PACKAGES[0]} 보안 패치 적용`, `${url(1)} 권고 확인`] },
  });
  inp.cves.push(row);
  inp.packages.packages[LONG_ID] = Object.fromEntries(Array.from({ length: 40 }, (_, i) =>
    [`${PACKAGES[i % PACKAGES.length]}-${i}`, { NuGet: [`8.0.${i}`], 'Debian:12': [`1.${i}-1`], 'Ubuntu:24.04:LTS': [`1.${i}-1ubuntu1`] }]));
  inp.facts.facts[LONG_ID] = { o: ['ai', 'ai'], t: `OpenMetadata ${TITLE_PATH} SpEL injection`, d: `Original description: ${CLASS_PATH} lacks a path check.` };
  inp.evidence.kev[LONG_ID] = ['2026-09-20', '2026-10-11', 0, [], `OpenMetadata ${TITLE_PATH} Remote Code Execution Vulnerability`];
  inp.stats.triggers = Object.assign({}, inp.stats.triggers, {
    kev_ransomware: 'CISA KEV 등재 — 랜섬웨어 캠페인에 사용 확인', ssvc_active: 'CISA SSVC Exploitation=active — 악용 진행형',
    metasploit: 'Metasploit 모듈 공개 — 무기화됨', exploitdb: 'Exploit-DB 공개 익스플로잇 등재',
    epss_critical: 'EPSS 상위 1% (p99+) — 악용 확률 최상위' });
}

function writeSite(dir, files) {
  for (const [rel, body] of Object.entries(files)) {
    const file = path.join(dir, rel.replace(/^data\//, ''));
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, JSON.stringify(body));
  }
  fs.copyFileSync(path.join(FIXTURES, 'lifecycle_catalog_sample.json'), path.join(dir, 'lifecycle_catalog.json'));
}

// docs/ 의 화면 코드와 data/ 를 따로 내준다(저장소의 docs/data 는 쓰지 않는다).
function serve(dataDir) {
  const server = http.createServer((req, res) => {
    const url = decodeURIComponent(req.url.split('?')[0].split('#')[0]);
    const [root, rel] = url.startsWith('/data/') ? [dataDir, url.slice('/data/'.length)] : [DOCS, url.slice(1) || 'cve.html'];
    const file = path.resolve(root, rel);
    if (!file.startsWith(path.resolve(root) + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
      res.writeHead(404); res.end(); return;
    }
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    fs.createReadStream(file).pipe(res);
  });
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve(server)));
}

// 화면 안에서 돈다 — 지금 화면을 보고, 접힌 칸 · 버튼을 하나씩 열어 다시 본다. 화면 밖으로 나간 요소를 글로 돌려준다.
async function scanInPage() {
  const frame = () => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
  const vw = document.documentElement.clientWidth;
  const text = el => (el.textContent || el.getAttribute('aria-label') || el.title || '').trim().replace(/\s+/g, ' ').slice(0, 30);
  const name = el => `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ''}${typeof el.className === 'string' && el.className.trim() ? `.${el.className.trim().split(/\s+/)[0]}` : ''}`;
  const shown = el => { const s = getComputedStyle(el); return s.display !== 'none' && s.visibility !== 'hidden' && Number(s.opacity) !== 0; };
  const clipped = el => {
    for (let p = el.parentElement; p && p !== document.body; p = p.parentElement) if (/(auto|scroll|hidden|clip)/.test(getComputedStyle(p).overflowX)) return true;
    return false;
  };
  const visible = el => { const b = el.getBoundingClientRect(); return b.width > 0 && b.height > 0; };
  const out = [];
  const check = what => {
    const sw = document.documentElement.scrollWidth;
    const wide = [];
    const hidden = [];
    for (const el of document.querySelectorAll('body *')) {
      if (el.closest('.sidebar, #sidebar-backdrop') || el.closest('details:not([open]) > :not(summary)')) continue;
      const b = el.getBoundingClientRect();
      if (!b.width || !b.height || (b.right <= vw + 1 && b.left >= -1)) continue;
      if (wide.some(w => w.contains(el)) || clipped(el)) continue;
      if (!shown(el)) { if (!hidden.some(w => w.contains(el))) hidden.push(el); continue; }
      wide.push(el);
    }
    // 블록 안의 띄어쓰기 없는 긴 글은 요소 상자는 화면 안인데 글자만 밖으로 나간다 — 글 조각(줄)마다도 잰다.
    const texts = [];
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      const el = n.parentElement;
      if (!el || !n.textContent.trim() || texts.some(t => t.el === el) || wide.some(w => w.contains(el))) continue;
      if (el.closest('.sidebar, #sidebar-backdrop') || el.closest('details:not([open]) > :not(summary)') || !shown(el)) continue;
      const range = document.createRange();
      range.selectNodeContents(n);
      const right = Math.max(0, ...[...range.getClientRects()].map(r => r.right));
      if (right > vw + 1 && !clipped(n.parentNode === el ? el.firstChild || el : el)) {
        let p = el, cut = false;
        for (; p && p !== document.body; p = p.parentElement) if (/(auto|scroll|hidden|clip)/.test(getComputedStyle(p).overflowX)) { cut = true; break; }
        if (!cut) texts.push({ el, right: Math.round(right), text: n.textContent.trim().slice(0, 40) });
      }
    }
    const where = el => { const b = el.getBoundingClientRect(); return `${name(el)} ${Math.round(b.left)}~${Math.round(b.right)}px`; };
    // 보이지 않는 요소(투명 · 숨김)도 문서 폭은 넓힌다 — 보이는 요소 · 글이 없으면 그것을 원인으로 적는다.
    if (sw > vw + 1) out.push(`${what}: 문서 폭 ${sw}px > 화면 ${vw}px${wide.length || texts.length ? '' : ` — 보이지 않는 요소 ${hidden.slice(0, 2).map(where).join(' · ') || '없음'}`}`);
    for (const el of wide.slice(0, 3)) out.push(`${what}: ${where(el)} (화면 ${vw}px)`);
    for (const t of texts.slice(0, 3)) out.push(`${what}: ${name(t.el)} 안의 글 "${t.text}" 오른쪽 끝 ${t.right}px (화면 ${vw}px)`);
  };
  check('처음 화면');
  for (const s of [...document.querySelectorAll('details > summary')].filter(s => visible(s) && !s.closest('.sidebar'))) {
    const d = s.parentElement;
    if (d.open) continue;
    d.open = true;
    await frame();
    check(`펼침 "${text(s)}"`);
    d.open = false;
    await frame();
  }
  const buttons = [...document.querySelectorAll('.help-btn, #filter-toggle, #syntax-help, button[aria-expanded="false"]')]
    .filter(b => visible(b) && !b.closest('.sidebar') && !b.classList.contains('view-tab') && b.id !== 'menu-toggle');
  for (const b of buttons) {
    b.click();
    await frame();
    check(`버튼 "${text(b)}"`);
    b.click();
    await frame();
  }
  return out;
}

const READY = "typeof dataReady !== 'undefined' && dataReady === true";
const detailDone = id => `(() => { const m = document.getElementById('modal-id'); const b = document.getElementById('modal-body');
  return !!m && m.textContent === ${JSON.stringify(id)} && !!b && b.textContent.length > 200 && !/불러오는 중|받는 중/.test(b.textContent)
    && typeof detailFiles === 'object' && detailFiles.facts !== undefined && detailFiles.evidence !== undefined; })()`;

async function openPage(browser, base, width, url, expectMissing = []) {
  const context = await browser.newContext({ viewport: { width, height: 800 }, deviceScaleFactor: 1, isMobile: true, hasTouch: true });
  const page = await context.newPage();
  const problems = [];
  page.on('pageerror', e => problems.push(`스크립트 오류: ${String(e).slice(0, 200)}`));
  page.on('console', m => { if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) problems.push(`콘솔 오류: ${m.text().slice(0, 200)}`); });
  page.on('requestfailed', r => problems.push(`요청 실패: ${r.url()} ${(r.failure() || {}).errorText || ''}`));
  page.on('response', r => {
    const rel = r.url().replace(base, '').split('?')[0];
    if (r.status() >= 400 && !expectMissing.includes(rel) && rel !== '/favicon.ico') problems.push(`HTTP ${r.status()}: ${rel}`);
  });
  await page.goto(`${base}/${url}`, { waitUntil: 'commit', timeout: 60000 });
  return { context, page, problems };
}

// 준비 조건 뒤에도 나중에 받는 파일(수명주기 전체 목록 등)이 있어 요청이 멎을 때까지 기다린다.
async function settle(page, ready) {
  await page.waitForFunction(ready, null, { timeout: 60000, polling: 50 });
  await page.waitForLoadState('networkidle', { timeout: 60000 });
  await page.waitForTimeout(150);
}

async function launch(t) {
  if (!pw) { t.skip('Playwright 가 없어 브라우저 화면 검사를 건너뜀'); return null; }
  try {
    return await pw.chromium.launch();
  } catch (e) {
    t.skip(`브라우저를 띄우지 못해 건너뜀: ${String(e.message || e).split('\n')[0]}`);
    return null;
  }
}

async function checkViews(browser, base, width, detailIds, mode) {
  const found = [];
  const views = [['대시보드', 'cve.html', READY], ['목록', 'cve.html?view=cves', READY], ['수명주기', 'cve.html?view=lifecycle', READY],
                 ['출처', 'cve.html?view=sources', READY], ...detailIds.map(id => [`상세 ${id}`, `cve.html?cve=${id}`, detailDone(id)])];
  for (const [label, url, ready] of views) {
    const s = await openPage(browser, base, width, url);
    try {
      await settle(s.page, ready);
      const m = await s.page.evaluate(() => (typeof dataMode === 'string' ? dataMode : ''));
      if (mode && m !== (label.startsWith('상세') ? 'detail' : mode)) found.push(`${label}: 받는 방식 ${m}`);
      if (label.startsWith('상세')) {
        const have = await s.page.evaluate(ids => ids.filter(x => document.getElementById(x)), SECTIONS);
        if (!have.includes('d-threat') || !have.includes('d-product')) found.push(`${label}: 상세 칸이 빠짐 (${have.join(', ')})`);
      }
      for (const p of await s.page.evaluate(scanInPage)) found.push(`${label}: ${p}`);
      found.push(...s.problems.map(p => `${label}: ${p}`));
    } finally {
      await s.context.close();
    }
  }
  return found;
}

async function rowClick(browser, base, width, id, expectMissing = []) {
  const s = await openPage(browser, base, width, 'cve.html?view=cves', expectMissing);
  try {
    await settle(s.page, `${READY} && document.querySelectorAll('#cve-table-body tr[data-id]').length > 0`);
    // 그 CVE 만 남겨 첫 쪽에 오게 한다(검색창 미리보기는 띄우지 않는다 — 행을 가린다).
    await s.page.evaluate(q => { activeFilters.search = q; applyFilters(); }, id);
    await s.page.locator(`#cve-table-body tr[data-id="${id}"]`).first().click();
    await settle(s.page, detailDone(id));
    const mode = await s.page.evaluate(() => dataMode);
    const scan = await s.page.evaluate(scanInPage);
    return { mode, found: [...scan.map(p => `목록에서 누른 상세: ${p}`), ...s.problems.map(p => `목록에서 누른 상세: ${p}`)] };
  } finally {
    await s.context.close();
  }
}

test('브라우저 화면 — 휴대폰 폭 가로 넘침 · 상세 열림 · 오류 없음', { timeout: 300000 }, async t => {
  const browser = await launch(t);
  if (!browser) return;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'argus-ui-'));
  const listDir = path.join(tmp, 'list');
  const fullDir = path.join(tmp, 'full');
  const files = siteFiles({}, addLongCve);
  writeSite(listDir, files);
  writeSite(fullDir, Object.fromEntries(Object.entries(files).filter(([k]) =>
    k !== `data/${LIST_FILE}` && k !== `data/${PACKAGES_LIST_FILE}` && !k.startsWith('data/detail/'))));
  const servers = [await serve(listDir), await serve(fullDir)];
  const [list, full] = servers.map(s => `http://127.0.0.1:${s.address().port}`);
  try {
    for (const width of WIDTHS) {
      await t.test(`${width}px — 화면 넷과 상세(화면용 파일 있음)`, async () => {
        const found = await checkViews(browser, list, width, [LONG_ID, 'CVE-2026-0001'], 'list');
        const click = await rowClick(browser, list, width, LONG_ID);
        assert.equal(click.mode, 'list');
        assert.deepEqual([...found, ...click.found], []);
      });
    }
    await t.test('화면용 파일이 없을 때(전체 파일) — 목록 · 알림 링크 · 목록에서 누르기', async () => {
      // 알림 링크는 조각부터 찾아보고, 없으면 예전처럼 전체 파일로 그린다.
      const missing = [`/data/${LIST_FILE}`, `/data/${PACKAGES_LIST_FILE}`, `/data/${CTX.detailShardFile(CTX.detailShardOf(LONG_ID))}`];
      const found = [];
      for (const [url, ready] of [['cve.html?view=cves', READY], [`cve.html?cve=${LONG_ID}`, detailDone(LONG_ID)]]) {
        const s = await openPage(browser, full, 393, url, missing);
        try {
          await settle(s.page, ready);
          const m = await s.page.evaluate(() => dataMode);
          if (m !== 'full') found.push(`${url}: 받는 방식 ${m}`);
          for (const p of await s.page.evaluate(scanInPage)) found.push(`${url}: ${p}`);
          found.push(...s.problems.map(p => `${url}: ${p}`));
        } finally {
          await s.context.close();
        }
      }
      const click = await rowClick(browser, full, 393, LONG_ID, missing);
      assert.equal(click.mode, 'full');
      assert.deepEqual([...found, ...click.found], []);
    });
  } finally {
    await browser.close();
    for (const s of servers) s.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// 실데이터 — 내려받은 data 폴더를 그대로 내준다. 상세는 ARGUS_UI_CVES 가 없으면 패키지가 가장 많은 CVE · 근거가 가장 많은 알림 등급 CVE
// · 제목이 가장 긴 CVE 를 고른다.
function pickRealCves(dataDir) {
  if (process.env.ARGUS_UI_CVES) return process.env.ARGUS_UI_CVES.split(',').map(s => s.trim()).filter(Boolean);
  const read = name => { try { return JSON.parse(fs.readFileSync(path.join(dataDir, name), 'utf8')); } catch (_) { return null; } };
  const list = read(LIST_FILE);
  const rows = (list && list.rows) || read('cves.json') || [];
  const pk = ((read(PACKAGES_LIST_FILE) || read('cve-packages.json') || {}).packages) || {};
  const most = (score) => rows.reduce((best, r) => (score(r) > score(best) ? r : best), rows[0] || {}).id;
  return [...new Set([most(r => Object.keys(pk[r.id] || {}).length), most(r => (/^T[01]$/.test(r.tier || '') ? (r.triggers || []).length : -1)),
                      most(r => String(r.title || '').length)].filter(Boolean))];
}

test('브라우저 화면 — 실데이터(ARGUS_UI_DATA)', { timeout: 900000, skip: !process.env.ARGUS_UI_DATA && 'ARGUS_UI_DATA 가 없어 건너뜀' }, async t => {
  const browser = await launch(t);
  if (!browser) return;
  const dataDir = path.resolve(process.env.ARGUS_UI_DATA);
  const server = await serve(dataDir);
  const base = `http://127.0.0.1:${server.address().port}`;
  const ids = pickRealCves(dataDir);
  try {
    for (const width of WIDTHS) {
      await t.test(`${width}px — ${ids.join(' · ')}`, async () => {
        assert.deepEqual(await checkViews(browser, base, width, ids, ''), []);
      });
    }
  } finally {
    await browser.close();
    server.close();
  }
});
