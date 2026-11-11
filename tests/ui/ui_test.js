// Browser checks for the Sentinel dashboard.
//
// What it does: copies this project to a temporary folder, resets the demo there, starts the local
// stand-in for Cabinet's file API with auto-apply on, and drives the dashboard in a real browser.
// Your working copy is never touched. The temporary folder is removed at the end.
//
// Run it (from the cabinet root):    make ui-test
// First time only:                   cd tests/ui && npm install && npx playwright install chromium
//
// Optional environment variables
//   SENTINEL_CHROME      path to a Chrome or Chromium binary to use instead of Playwright's own
//                        macOS example: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
//   SENTINEL_NO_SANDBOX  set to 1 when running as root (containers, CI)
//   SENTINEL_KEEP        set to 1 to keep the temporary copy and print its path
//
// Status: written and run on Linux. It has not been run on macOS.
const { chromium } = require('playwright');
const { execFileSync, spawn } = require('child_process');
const fs = require('fs');
const http = require('http');
const os = require('os');
const net = require('net');
const path = require('path');

const SOURCE = path.resolve(__dirname, '..', '..');
const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-ui-'));
const results = [];
const check = (name, ok, extra) => { results.push([ok, name, extra || '']); console.log((ok ? 'PASS ' : 'FAIL ') + name + (extra ? '  ' + extra : '')); };
const engine = (...a) => execFileSync('python3', ['-I', path.join(ROOT, 'engine', 'sentinel.py'), ...a], { cwd: ROOT, encoding: 'utf8' });

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => { const { port } = srv.address(); srv.close(() => resolve(port)); });
  });
}

function ping(url) {
  return new Promise((resolve) => {
    const req = http.get(url, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode === 200)); });
    req.on('error', () => resolve(false));
    req.setTimeout(1000, () => { req.destroy(); resolve(false); });
  });
}

async function waitFor(url, tries) {
  for (let i = 0; i < tries; i++) {
    if (await ping(url)) return;
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('The local server did not start: ' + url);
}

function prepareCopy() {
  fs.cpSync(SOURCE, ROOT, {
    recursive: true,
    filter: (src) => !/[\\/](\.git|node_modules|__pycache__|\.cabinet-state)([\\/]|$)/.test(src),
  });
  execFileSync('make', ['--no-print-directory', 'reset'], { cwd: ROOT, stdio: 'ignore' });
}

(async () => {
  prepareCopy();
  const port = await freePort();
  const base = 'http://127.0.0.1:' + port + '/api/assets/sentinel-dashboard/index.html';
  const server = spawn('python3', ['-I', path.join(ROOT, 'engine', 'dev_server.py'), '--port', String(port), '--auto-apply'],
    { cwd: ROOT, stdio: 'ignore' });
  let browser;
  try {
    await waitFor(base, 50);
    const launch = { args: process.env.SENTINEL_NO_SANDBOX ? ['--no-sandbox'] : [] };
    if (process.env.SENTINEL_CHROME) launch.executablePath = process.env.SENTINEL_CHROME;
    browser = await chromium.launch(launch);
    const ctx = await browser.newContext({ viewport: { width: 1360, height: 900 }, colorScheme: 'light' });
    const page = await ctx.newPage();
    const consoleErrors = [];
    page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text()); });
    page.on('pageerror', (e) => consoleErrors.push('pageerror ' + e.message));

    /* ---- 1. hostile agent text is inert */
    const evil = [
      '---', 'type: analysis', 'finding: FND-AC001-dlevi', 'generated_by: attacker-agent', '---',
      '# Analysis <img src=x onerror="window.__pwned=1">',
      '<script>window.__pwned = 2</script>',
      'Dana kept access [click](javascript:window.__pwned=3). See EV-deadbeef99 and `EV-3d3b56` and EV-c68ea0.',
      '**bold <b onmouseover="window.__pwned=4">x</b>**', '',
      '| a | b |', '|---|---|', '| <iframe src="javascript:window.__pwned=5"> | ok |', ''].join('\n');
    fs.writeFileSync(path.join(ROOT, 'sentinel', 'analysis', 'FND-AC001-dlevi.md'), evil);
    engine('board');
    await page.goto(base + '#findings/FND-AC001-dlevi', { waitUntil: 'networkidle' });
    await page.waitForSelector('#drawer .sec');
    const failBanner = await page.locator('#drawer .callout.bad').first().innerText();
    check('invented evidence id is flagged by the citation guard', /failed the citation check/i.test(failBanner), JSON.stringify(failBanner.slice(0, 70)));
    const stillHidden = await page.evaluate(() => { const d = [...document.querySelectorAll('#drawer details')].find((x) => /anyway/.test(x.textContent)); return d && !d.open; });
    check('failing report text is collapsed by default', !!stillHidden);
    await page.locator('#drawer summary', { hasText: 'Show the text anyway' }).click();
    await page.waitForTimeout(200);
    const info = await page.evaluate(() => {
      const md = document.querySelector('#drawer .md');
      return { pwned: window.__pwned, text: md.textContent, bad: ['img', 'script', 'iframe', 'b[onmouseover]', 'a[href]'].filter((q) => md.querySelector(q)), chips: md.querySelectorAll('.ev-id').length };
    });
    check('no injected script ran', info.pwned === undefined, 'window.__pwned=' + info.pwned);
    check('hostile markup is shown as plain text', info.text.includes('<script>window.__pwned = 2</script>') && info.text.includes('<img src=x'), '');
    check('no img/script/iframe/link elements were created', info.bad.length === 0, info.bad.join(','));
    check('citations render as chips, unknown id marked', info.chips >= 3);
    // Defence in depth: even if something did inject a script node, the policy refuses to run it.
    const csp = await page.evaluate(() => new Promise((resolve) => {
      document.addEventListener('securitypolicyviolation', (e) => resolve('blocked:' + e.violatedDirective), { once: true });
      const s = document.createElement('script'); s.textContent = 'window.__pwned2 = 1'; document.body.append(s);
      setTimeout(() => resolve('not blocked:' + window.__pwned2), 800);
    }));
    check('content security policy blocks an injected inline script', csp.startsWith('blocked:script-src'), csp);
    fs.unlinkSync(path.join(ROOT, 'sentinel', 'analysis', 'FND-AC001-dlevi.md')); engine('board');

    /* ---- 2. approver eligibility in the form */
    await page.goto(base + '#findings/FND-AC001-dlevi', { waitUntil: 'networkidle' }); await page.waitForSelector('#drawer select');
    const dis = await page.evaluate(() => [...document.querySelectorAll('#drawer select option')].map((o) => [o.value, o.disabled]));
    check('ineligible approvers cannot be chosen', dis.filter(([v]) => ['hshani', 'lorr', 'gamar'].includes(v)).every(([, d]) => d) && dis.filter(([v]) => ['npeled', 'rtal'].includes(v)).every(([, d]) => !d), JSON.stringify(dis));
    check('approve button is disabled until a name and the checkbox are set', await page.locator('#drawer .btn.primary').isDisabled());

    /* ---- 3. approve, apply, verify, and the dashboard follows */
    await page.selectOption('#drawer select', 'npeled');
    await page.locator('#drawer label.check input').check();
    check('approve button enables once both are set', await page.locator('#drawer .btn.primary').isEnabled());
    await page.fill('#drawer textarea', 'Approved. Payroll data must stay with Finance.');
    await page.locator('#drawer .btn.primary').click();
    await page.waitForSelector('.toast.on', { timeout: 5000 });
    const approvalFile = path.join(ROOT, 'sentinel', 'approvals', 'FND-AC001-dlevi.json');
    check('approval was written to the approvals folder', fs.existsSync(approvalFile));
    const saved = JSON.parse(fs.readFileSync(approvalFile, 'utf8'));
    check('saved approval carries the exact plan hash', /^[0-9a-f]{64}$/.test(saved.plan_hash) && saved.approver === 'npeled' && saved.decision === 'approve', saved.plan_hash.slice(0, 12));
    await page.waitForSelector('#drawer .pill:has-text("Fixed and verified")', { timeout: 40000 });
    check('drawer switched to the fixed-and-verified view without a reload', true);
    const checks = await page.locator('#drawer .list li').count();
    check('verification checks are listed', checks >= 6, checks + ' items');
    await page.goto(base + '#overview', { waitUntil: 'networkidle' }); await page.waitForSelector('.hero-num');
    const idx = (await page.locator('.hero-num').innerText()).trim();
    check('posture index rose from 41 to 56', idx === '56', 'index=' + idx);
    check('the delta from the verified fix is shown', /\+15 from 1 verified fix/.test(await page.locator('.delta').innerText()));
    await page.goto(base + '#audit', { waitUntil: 'networkidle' }); await page.waitForSelector('.callout');
    const ledgerOk = (await page.locator('.callout').first().innerText()).includes('Ledger intact');
    check('ledger still verifies after the change', ledgerOk);
    const posture = await page.locator('section:has(h2:text("Posture checks")) li').allInnerTexts();
    check('independent posture check P1 is now clean', /P1[\s\S]*Clean/.test(posture[0]), posture[0].replace(/\n/g, ' | ').slice(0, 90));
    const s1 = await page.locator('section:has(h2:text("Safety checks")) li').allInnerTexts();
    check('business-continuity safety check still passes', /S1[\s\S]*Pass/.test(s1[0]));

    /* ---- 4. save failure falls back to copyable JSON */
    await page.route('**/api/assets/sentinel/approvals/*', (route) => (route.request().method() === 'PUT' ? route.fulfill({ status: 500, body: '{"error":"disk full"}' }) : route.continue()));
    await page.goto(base + '#findings/FND-AI002-svc-ai-support-summarizer', { waitUntil: 'networkidle' }); await page.waitForSelector('#drawer select');
    await page.selectOption('#drawer select', 'npeled'); await page.locator('#drawer label.check input').check();
    await page.locator('#drawer .btn.primary').click();
    await page.waitForSelector('#drawer .callout.bad', { timeout: 5000 });
    const fb = await page.locator('#drawer .callout.bad').first().innerText();
    check('failed save shows a clear message and the JSON to save by hand', /Could not save automatically/.test(fb) && (await page.locator('#drawer pre.json').count()) >= 1);

    /* ---- 5. rejection needs a reason */
    await page.unroute('**/api/assets/sentinel/approvals/*');
    await page.goto(base + '#findings/FND-AC002-ybar', { waitUntil: 'networkidle' }); await page.waitForSelector('#drawer select');
    await page.selectOption('#drawer select', 'hshani');
    await page.getByRole('button', { name: 'Reject' }).click();
    check('rejecting without a comment is refused', /Say why you are rejecting/.test(await page.locator('#drawer [role=alert]').first().innerText()));

    /* ---- 6. dark theme and keyboard */
    await page.goto(base + '#overview', { waitUntil: 'networkidle' });
    await page.getByRole('button', { name: /dark theme/i }).click(); await page.waitForTimeout(200);
    const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    check('dark theme applies', bg === 'rgb(23, 19, 16)', bg);
    await page.getByRole('button', { name: /light theme/i }).click();
    await page.goto(base + '#findings', { waitUntil: 'networkidle' });
    await page.locator('tr.click .risk .meter').first().hover(); await page.waitForTimeout(150);
    const tipText = await page.locator('.tip').innerText();
    check('a tooltip shows only its own text', /Risk \d+ of 100/.test(tipText) && !/null|undefined/.test(tipText), JSON.stringify(tipText));
    await page.mouse.move(5, 5);
    await page.locator('tr.click').first().focus(); await page.keyboard.press('Escape');
    await page.locator('.linklike').first().focus(); await page.keyboard.press('Enter'); await page.waitForSelector('#drawer.on');
    check('Enter on a finding opens the drawer', true);
    await page.keyboard.press('Escape'); await page.waitForTimeout(400);
    check('Escape closes the drawer', !(await page.evaluate(() => document.getElementById('drawer').classList.contains('on'))));

    const real = consoleErrors.filter((e) => !/status of (404|500)/.test(e) && !/Content Security Policy/.test(e));
    check('no unexpected console errors', real.length === 0, real.join(' | '));
  } finally {
    if (browser) await browser.close();
    server.kill();
    if (process.env.SENTINEL_KEEP) console.log('\nTemporary copy kept at ' + ROOT);
    else fs.rmSync(ROOT, { recursive: true, force: true });
  }
  const failed = results.filter((r) => !r[0]).length;
  console.log('\n' + (results.length - failed) + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error('CRASH', e); try { fs.rmSync(ROOT, { recursive: true, force: true }); } catch (x) { /* ignore */ } process.exit(2); });
