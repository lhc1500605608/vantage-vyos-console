import { chromium } from 'playwright-core';
import { spawn } from 'node:child_process';
import { createHmac } from 'node:crypto';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const artifacts = path.resolve('e2e/artifacts');
fs.mkdirSync(artifacts, { recursive: true });
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const ingestToken = process.env.E2E_INGEST_TOKEN || 'e2e-ingest-token-0123456789';

// Minimal RFC 6238 helper for browser acceptance of the real MFA flow. Test-only secrets stay in memory.
function totpCode(base32Secret, atMs = Date.now()) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const normalized = base32Secret.toUpperCase().replace(/[\s=-]/g, '');
  let buffer = 0; let bits = 0; const bytes = [];
  for (const ch of normalized) {
    buffer = (buffer << 5) | alphabet.indexOf(ch); bits += 5;
    if (bits >= 8) { bits -= 8; bytes.push((buffer >>> bits) & 0xff); buffer &= (1 << bits) - 1; }
  }
  const counter = Buffer.alloc(8); counter.writeBigUInt64BE(BigInt(Math.floor(atMs / 1000 / 30)));
  const digest = createHmac('sha1', Buffer.from(bytes)).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const value = ((digest[offset] & 0x7f) << 24) | (digest[offset + 1] << 16) | (digest[offset + 2] << 8) | digest[offset + 3];
  return String(value % 1_000_000).padStart(6, '0');
}

let base = process.env.BASE_URL || '';
let ownedServer = null;
let tempDataDir = null;
if (!base) {
  const port = Number(process.env.E2E_PORT || 8799);
  const defaultBin = process.platform === 'win32' ? path.resolve('go/bin/vantage-api.exe') : path.resolve('go/bin/vantage-api');
  const nativeBinary = process.env.VANTAGE_API_BIN ? path.resolve(process.env.VANTAGE_API_BIN) : defaultBin;
  if (!fs.existsSync(nativeBinary)) {
    throw new Error(`未找到 Go vantage-api 可执行文件（${nativeBinary}），请先构建 Go 后端或通过 VANTAGE_API_BIN / BASE_URL 指定。`);
  }
  if (!fs.existsSync(path.resolve('dist/index.html'))) {
    throw new Error('未找到前端构建产物 dist/index.html，请先运行 npm run build。');
  }
  base = `http://127.0.0.1:${port}`;
  const tempRoot = process.env.E2E_TEMP_ROOT ? path.resolve(process.env.E2E_TEMP_ROOT) : os.tmpdir();
  fs.mkdirSync(tempRoot, { recursive: true });
  tempDataDir = fs.mkdtempSync(path.join(tempRoot, 'vantage-e2e-'));
  ownedServer = spawn(nativeBinary, [], {
    env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', STATIC_DIR: path.resolve('dist'), DATA_DIR: tempDataDir, CONFIRM_SECONDS: '90', DEMO_SIMULATION: 'true', INGEST_TOKEN: ingestToken, VANTAGE_DATA_KEY: process.env.E2E_DATA_KEY || 'e2e-only-not-production-master-key-2026', WEBAUTHN_ENABLED: 'true', WEBAUTHN_RP_ID: 'localhost', WEBAUTHN_ORIGINS: `http://localhost:${port}` },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let serverLog = '';
  ownedServer.stdout.on('data', (chunk) => { serverLog += String(chunk); });
  ownedServer.stderr.on('data', (chunk) => { serverLog += String(chunk); });
  const deadline = Date.now() + 15_000;
  let ready = false;
  while (Date.now() < deadline && ownedServer.exitCode === null) {
    try {
      const response = await fetch(`${base}/api/health`);
      if (response.ok) { ready = true; break; }
    } catch { /* server is still starting */ }
    await sleep(180);
  }
  if (!ready) {
    ownedServer.kill();
    throw new Error(`E2E 演示服务启动失败：\n${serverLog}`);
  }
}

const candidates = [
  process.env.CHROME_PATH,
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
].filter(Boolean);
const executablePath = candidates.find((candidate) => fs.existsSync(candidate));
if (!executablePath) throw new Error('未找到本机 Chrome/Chromium，请通过 CHROME_PATH 指定可执行文件。');

let browser = null;
try {
browser = await chromium.launch({ executablePath, headless: true, args: ['--no-sandbox', '--disable-gpu'] });
const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1, locale: 'zh-CN', acceptDownloads: true });
const page = await context.newPage();
const issues = [];
const passed = [];
page.on('console', (msg) => { if (msg.type() === 'error') issues.push(`console: ${msg.text().slice(0, 300)}`); });
page.on('pageerror', (err) => issues.push(`pageerror: ${err.message}`));
page.on('response', (res) => { if (res.status() >= 400) issues.push(`http ${res.status()} ${res.url()}`); });

const shot = async (name, fullPage = false) => {
  await page.screenshot({ path: path.join(artifacts, name), fullPage });
};
const clearToasts = async () => {
  await page.waitForFunction(() => document.querySelectorAll('.toast').length === 0, null, { timeout: 9000 }).catch(() => undefined);
};
const step = async (name, fn) => {
  try {
    await fn();
    passed.push(name);
    console.log(`PASS  ${name}`);
  } catch (error) {
    await shot(`smoke-failure-${passed.length}.png`, true).catch(() => undefined);
    console.error(`FAIL  ${name}\n${error.stack || error}`);
    throw error;
  }
};

  await step('login page renders and demo admin signs in', async () => {
    await page.goto(`${base}/login`, { waitUntil: 'networkidle' });
    await page.getByTestId('demo-login-admin').waitFor();
    assert.equal(await page.locator('.login-heading h2').innerText(), '登录控制台');
    assert.equal(await page.locator('.demo-account').count(), 3);
    await shot('smoke-login.png');
    await page.getByTestId('demo-login-admin').click();
    await page.waitForURL((url) => url.pathname === '/');
    await page.waitForSelector('.stat-card');
    assert.equal(await page.locator('.page-title').innerText(), 'edge-gw-01', 'overview title is the device hostname, not a consumer greeting');
    assert.equal(/早上好|下午好|晚上好/.test(await page.locator('.page-head').innerText()), false);
    assert.equal(await page.locator('.env-card').count(), 0, 'no duplicate sidebar environment card');
    assert.equal(await page.locator('.mode-pill').count(), 1, 'environment mode appears once in the top bar');
    assert.equal(await page.locator('.eyebrow').count(), 0, 'decorative English eyebrows are removed');
    const desktopShell = await page.evaluate(() => {
      const sidebar = document.querySelector('.sidebar');
      const links = [...document.querySelectorAll('.sidebar a')].map((node) => node.getBoundingClientRect().bottom);
      const logout = document.querySelector('.profile-logout')?.getBoundingClientRect().bottom ?? Infinity;
      return { items: links.length, last: Math.max(...links), logout, height: window.innerHeight, scrollOverflow: sidebar ? sidebar.scrollHeight - sidebar.clientHeight : 0 };
    });
    assert.equal(desktopShell.items, 20, 'all desktop navigation entries are present');
    assert.ok(desktopShell.last <= desktopShell.height && desktopShell.logout <= desktopShell.height, `sidebar links and logout fit fully at 1440x900: ${JSON.stringify(desktopShell)}`);
    assert.ok(desktopShell.scrollOverflow <= 1, 'desktop sidebar does not hide bottom entries behind internal scrolling');
    assert.match(await page.title(), /概览/);
    const sessionCookies = await context.cookies(`${base}/api`);
    const sessionCookie = sessionCookies.find((cookie) => cookie.name === 'vantage_session');
    assert.ok(sessionCookie, 'authenticated session cookie is stored for /api');
    assert.equal(sessionCookie.path, '/api', 'cookie Path is narrowed so other same-host container ports never receive it');
    assert.equal(sessionCookie.httpOnly, true);
    assert.equal(sessionCookie.sameSite, 'Strict');
  });

  await step('theme switch and overview render correctly', async () => {
    await clearToasts();
    await page.getByRole('button', { name: '切换外观主题' }).click();
    assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), 'dark');
    await page.waitForTimeout(350);
    await shot('smoke-overview-dark.png');
    await page.getByRole('button', { name: '切换外观主题' }).click();
    assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), 'light');
    await page.waitForTimeout(250);
    await shot('smoke-overview.png');
    assert.equal(await page.locator('.kpi-grid .stat-card').count(), 4);
  });

  await step('global command palette searches and deep-links into a client drawer', async () => {
    await page.keyboard.press('Control+K');
    await page.waitForSelector('.palette');
    await page.locator('.palette-input-row input').fill('lab-01');
    const result = page.locator('.palette-row', { hasText: '研发测试机' }).first();
    await result.waitFor({ timeout: 5000 });
    await result.click();
    await page.waitForURL((url) => url.pathname === '/clients' && url.searchParams.get('client') === 'lab-01');
    await page.locator('.drawer').waitFor();
    assert.equal(await page.locator('.drawer-head h2').innerText(), '研发测试机');
    assert.match(await page.locator('.drawer').innerText(), /10\.10\.10\.88/);
    await page.locator('.drawer').getByRole('button', { name: '关闭侧栏' }).click();
    await page.locator('.drawer').waitFor({ state: 'detached' });
  });

  const ruleName = 'E2E 阻断测试规则';
  await step('firewall: create rule -> stage -> diff -> apply -> confirm -> history', async () => {
    await page.goto(`${base}/firewall`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.fw-table tbody tr');
    await page.getByRole('button', { name: '新建规则', exact: true }).click();
    await page.locator('#firewall-add-form').waitFor();
    await page.getByPlaceholder('例如：禁止访客访问办公网管理端口').fill(ruleName);
    const selects = page.locator('#firewall-add-form select');
    await selects.nth(1).selectOption('drop');
    await selects.nth(2).selectOption('tcp');
    await page.getByPlaceholder('10.20.30.0/24 或 203.0.113.10').fill('10.20.30.0/24');
    await page.getByPlaceholder('10.10.10.0/24 或 172.16.30.10').fill('10.10.10.50');
    await page.getByPlaceholder('例如 443 或 80,443,8000-8080').fill('445');
    await page.locator('#firewall-add-form').getByRole('switch', { name: '记录规则命中日志' }).click();
    await page.waitForTimeout(280);
    await shot('smoke-firewall-modal.png');
    await page.locator('.modal').getByRole('button', { name: '暂存更改' }).click();
    await page.locator('.modal').waitFor({ state: 'detached' });
    await page.locator('.change-dock').waitFor();
    assert.match(await page.locator('.change-dock').innerText(), /1 项更改等待应用/);
    assert.equal(await page.locator('.fw-table tbody tr', { hasText: ruleName }).count(), 0, 'staging must not alter the visible running config');

    await page.locator('.change-dock').getByRole('button', { name: '查看差异' }).click();
    await page.locator('.drawer').waitFor();
    assert.equal(await page.locator('.drawer-head h2').innerText(), '变更中心');
    const stagedCard = page.locator('.change-card', { hasText: ruleName });
    await stagedCard.waitFor();
    assert.match(await stagedCard.innerText(), /新增防火墙规则 #70/);
    const diff = await stagedCard.locator('.diff-block').innerText();
    assert.match(diff, /\+ set firewall ipv4 forward filter rule 70 action 'drop'/);
    assert.match(diff, /destination port '445'/);
    assert.match(diff, /\+ set firewall ipv4 forward filter rule 70 log/);
    await page.waitForTimeout(340);
    await shot('smoke-change-drawer.png');

    await stagedCard.getByRole('button', { name: '应用更改' }).click();
    const inlineConfirm = stagedCard.locator('#change-inline-confirm');
    await inlineConfirm.waitFor();
    assert.equal(await page.locator('.modal').count(), 0, 'inline apply must not stack a secondary modal above the drawer');
    assert.equal(await stagedCard.locator('.diff-block').count(), 1, 'the diff is shown once in its change card, not repeated in a confirmation modal');
    assert.match(await stagedCard.locator('.diff-block').innerText(), /rule 70/);
    assert.match(await inlineConfirm.innerText(), /应用此变更？/);
    assert.match(await inlineConfirm.innerText(), /90 秒提交确认保护/);
    await page.waitForTimeout(280);
    await shot('smoke-apply-modal.png');
    await inlineConfirm.getByRole('button', { name: '确认应用' }).click();
    await page.locator('.drawer').waitFor({ state: 'detached' });

    const banner = page.locator('.confirm-banner');
    await banner.waitFor();
    assert.match(await banner.innerText(), /更改已生效，等待确认保留/);
    assert.match(await banner.locator('.confirm-countdown').innerText(), /^\d{2}:\d{2}$/);
    const newRow = page.locator('.fw-table tbody tr', { hasText: ruleName });
    await newRow.waitFor();
    assert.match(await newRow.innerText(), /#70/);
    assert.match(await newRow.innerText(), /丢弃/);
    await clearToasts();
    assert.equal(await banner.isVisible(), true, 'banner must remain visible after transient toasts dismiss');
    await shot('smoke-pending-confirm.png');

    await banner.getByRole('button', { name: '保留更改' }).click();
    await banner.waitFor({ state: 'detached' });
    await page.waitForTimeout(350);
    assert.equal(await newRow.count(), 1, 'confirmed rule remains after banner closes');

    await clearToasts();
    await page.getByRole('button', { name: '打开变更中心' }).click();
    await page.locator('.drawer').waitFor();
    await page.locator('.drawer').getByRole('tab', { name: /历史记录/ }).click();
    const historyCard = page.locator('.history-card', { hasText: ruleName });
    await historyCard.waitFor();
    assert.match(await historyCard.innerText(), /已应用/);
    await page.locator('.drawer').getByRole('button', { name: '关闭侧栏' }).click();
    await page.locator('.drawer').waitFor({ state: 'detached' });
  });

  const applyAndKeep = async () => {
    await page.locator('.change-dock').waitFor();
    await page.locator('.change-dock').getByRole('button', { name: '应用更改' }).click();
    const inline = page.locator('#change-inline-confirm');
    await inline.waitFor();
    assert.equal(await page.locator('.modal').count(), 0, 'dock apply opens the drawer with inline confirmation only');
    assert.match(await inline.innerText(), /应用此变更？/);
    await inline.getByRole('button', { name: '确认应用' }).click();
    await inline.waitFor({ state: 'detached' });
    const banner = page.locator('.confirm-banner');
    await banner.waitFor();
    await banner.getByRole('button', { name: '保留更改' }).click();
    await banner.waitFor({ state: 'detached' });
  };

  await step('security event: isolate client through staged firewall change and confirm', async () => {
    await clearToasts();
    await page.goto(`${base}/security?event=evt-003`, { waitUntil: 'networkidle' });
    await page.locator('.drawer').waitFor();
    assert.equal(await page.locator('.drawer-head h2').innerText(), '内网主机发起端口扫描');
    assert.match(await page.locator('.drawer').innerText(), /处置建议/);
    await page.locator('.drawer').getByRole('button', { name: '隔离关联终端' }).click();
    await page.locator('.drawer').waitFor({ state: 'detached' });
    await page.locator('.change-dock').waitFor();
    assert.match(await page.locator('.change-dock').innerText(), /隔离终端 访客 iPhone 15/);
    await clearToasts();
    await applyAndKeep();

    await page.goto(`${base}/clients`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.client-card');
    const guestCard = page.locator('.client-card', { hasText: '访客 iPhone 15' });
    await guestCard.locator('.badge', { hasText: '已拉黑' }).waitFor();
    assert.match(await page.locator('.metric-tile', { hasText: '已拉黑终端' }).innerText(), /1\s*台/);
    await shot('smoke-clients-isolated.png');

    await guestCard.click();
    await page.locator('.drawer').waitFor();
    await page.locator('.drawer').getByRole('button', { name: '解除拉黑' }).waitFor();
    await page.locator('.drawer').getByRole('button', { name: '解除拉黑' }).click();
    await page.locator('.modal').getByRole('button', { name: '解除拉黑' }).click();
    await page.locator('.drawer').waitFor({ state: 'detached' });
    await clearToasts();
    await applyAndKeep();
    await guestCard.locator('.badge', { hasText: '已拉黑' }).waitFor({ state: 'detached' });
    assert.match(await page.locator('.metric-tile', { hasText: '已拉黑终端' }).innerText(), /0\s*台/);
  });

  await step('traffic audit: search, session drawer, CSV export with BOM, insights and policy save', async () => {
    await clearToasts();
    await page.goto(`${base}/traffic`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.flow-table tbody tr');
    await page.locator('.flow-search input').fill('nx-sync.example');
    const flowRow = page.locator('.flow-table tbody tr', { hasText: 'nx-sync.example' }).first();
    await flowRow.waitFor({ timeout: 6000 });
    assert.match(await flowRow.innerText(), /未知 TLS 隧道/);
    await flowRow.click();
    await page.waitForURL((url) => url.searchParams.has('flow'));
    await page.locator('.drawer').waitFor();
    assert.match(await page.locator('.drawer').innerText(), /风险判定说明/);
    assert.match(await page.locator('.drawer').innerText(), /nx-sync\.example/);
    await page.locator('.drawer').getByRole('button', { name: '隔离终端' }).waitFor();
    await page.waitForTimeout(320);
    await shot('smoke-flow-drawer.png');
    await page.locator('.drawer').getByRole('button', { name: '关闭侧栏' }).click();
    await page.locator('.drawer').waitFor({ state: 'detached' });

    const downloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: /导出 CSV/ }).click();
    const download = await downloadPromise;
    assert.match(download.suggestedFilename(), /^vantage-audit-\d+\.csv$/);
    const csvPath = await download.path();
    const bytes = fs.readFileSync(csvPath);
    assert.deepEqual([...bytes.subarray(0, 3)], [0xef, 0xbb, 0xbf], 'CSV must start with a UTF-8 BOM for Excel');
    const csv = bytes.toString('utf8');
    assert.match(csv, /时间 \(UTC\),终端,源 IP/);
    assert.match(csv, /nx-sync\.example/);
    assert.ok(csv.trim().split('\r\n').length > 2);

    await clearToasts();
    await page.locator('.traffic-tab-row').getByRole('tab', { name: '应用洞察' }).click();
    await page.locator('.donut-chart').waitFor();
    assert.match(await page.locator('.traffic-page').innerText(), /流量类别分布/);
    assert.ok((await page.locator('.insight-app-row').count()) >= 1);
    await page.locator('.traffic-tab-row').getByRole('tab', { name: '审计策略' }).click();
    await page.locator('.collector-item').first().waitFor();
    assert.match(await page.locator('.collector-card').innerText(), /NetFlow v5/);
    await page.locator('.policy-select').selectOption('90');
    await page.getByRole('button', { name: '保存策略' }).click();
    await page.locator('.toast', { hasText: '策略已保存' }).waitFor();
    assert.equal(await page.locator('.policy-select').inputValue(), '90');
  });

  await step('system page: audit trail, running config view and download', async () => {
    await clearToasts();
    await page.goto(`${base}/system`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.audit-table tbody tr');
    const auditText = await page.locator('.audit-table').innerText();
    assert.match(auditText, /确认保留/);
    assert.match(auditText, /暂存变更/);
    await page.locator('.system-log-head').getByRole('tab', { name: '运行配置' }).click();
    await page.waitForSelector('.config-code');
    const configText = await page.locator('.config-code').innerText();
    assert.match(configText, /set system host-name 'edge-gw-01'/);
    assert.match(configText, new RegExp(ruleName));
    assert.match(configText, /set firewall ipv4 forward filter rule 70 action 'drop'/);
    await page.waitForTimeout(200);
    await shot('smoke-system-config.png');
    const configDownloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: /下载 \.conf/ }).click();
    const configDownload = await configDownloadPromise;
    assert.match(configDownload.suggestedFilename(), /^edge-gw-01-running\.conf$/);
    const downloaded = fs.readFileSync(await configDownload.path(), 'utf8');
    assert.match(downloaded, /E2E 阻断测试规则/);
  });

  await step('hostile telemetry categories render safely across overview, traffic, insights and client drawer', async () => {
    await clearToasts();
    const now = Date.now();
    const categories = ['constructor', '__proto__', 'toString', 'hasOwnProperty'];
    const flows = categories.map((category, index) => ({
      ts: now - 1000 + index,
      clientId: 'dev-lin-mbp',
      clientName: '林晓的 MacBook Pro',
      srcIp: '10.10.10.36',
      srcPort: 51000 + index,
      dstIp: '198.51.100.80',
      dstPort: 443,
      protocol: 'TCP',
      domain: `proto-${index}.example`,
      app: `E2E-App-${category}`,
      category,
      uploadBytes: 1024,
      downloadBytes: 250_000 + index,
      packets: 20,
      durationMs: 500,
      action: 'allow',
      risk: 'low',
      riskReason: `E2E category ${category}`,
    }));
    const ingested = await fetch(`${base}/api/ingest/flows`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ingestToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ flows }),
    });
    assert.equal(ingested.status, 202, 'ingest step requires INGEST_TOKEN to match E2E_INGEST_TOKEN');
    assert.equal((await ingested.json()).accepted, categories.length);

    const assertHealthy = async (selector) => {
      await page.waitForSelector(selector);
      assert.equal(await page.locator('.boot-screen[role="alert"]').count(), 0, 'error boundary must not be needed for handled telemetry');
      assert.ok((await page.locator('#root').innerText()).length > 50);
    };
    await page.goto(`${base}/`, { waitUntil: 'networkidle' });
    await assertHealthy('.stat-card');
    await page.goto(`${base}/traffic`, { waitUntil: 'networkidle' });
    await assertHealthy('.flow-table tbody tr');
    const trafficText = await page.locator('.traffic-page').innerText();
    for (const category of categories) assert.ok(trafficText.includes(`E2E-App-${category}`), `ingested category ${category} should render as plain data`);
    await page.locator('.traffic-tab-row').getByRole('tab', { name: '应用洞察' }).click();
    await assertHealthy('.donut-chart');
    await page.goto(`${base}/clients`, { waitUntil: 'networkidle' });
    await assertHealthy('.client-card');
    await page.getByRole('button', { name: '查看终端 林晓的 MacBook Pro' }).click();
    await assertHealthy('.client-drawer');
    await page.waitForSelector('.client-flow-row');
    assert.equal(await page.locator('.boot-screen[role="alert"]').count(), 0);
    await page.locator('.drawer-close').click();
    await page.waitForFunction(() => !document.querySelector('.drawer-backdrop'));
  });

  await step('post-login redirects reject external paths and preserve internal deep links', async () => {
    await clearToasts();
    await page.locator('.profile-logout').click();
    await page.waitForURL((url) => url.pathname === '/login');
    await page.goto(`${base}//evil.example/path`, { waitUntil: 'networkidle' });
    await page.waitForURL((url) => url.pathname === '/login');
    await page.getByTestId('demo-login-admin').click();
    await page.waitForURL((url) => url.origin === new URL(base).origin && url.pathname === '/');
    await page.waitForSelector('.stat-card');
    assert.equal(await page.locator('.boot-screen[role="alert"]').count(), 0);

    await page.locator('.profile-logout').click();
    await page.waitForURL((url) => url.pathname === '/login');
    await page.goto(`${base}/traffic?q=E2E_KEEP`, { waitUntil: 'networkidle' });
    await page.waitForURL((url) => url.pathname === '/login');
    await page.getByTestId('demo-login-admin').click();
    await page.waitForURL((url) => url.pathname === '/traffic' && url.searchParams.get('q') === 'E2E_KEEP');
    await page.waitForSelector('.flow-table tbody tr');
    assert.equal(await page.locator('.boot-screen[role="alert"]').count(), 0);
  });

  await step('firewall objects, alias-referenced TCP+UDP rule and network diagnostics center', async () => {
    await clearToasts();
    await page.goto(`${base}/firewall/objects`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.object-card');
    assert.equal(await page.locator('.object-card').count(), 4);
    assert.match(await page.locator('.objects-page').innerText(), /OFFICE_NETS/);
    await page.getByRole('button', { name: '新建对象', exact: true }).click();
    await page.locator('#firewall-object-form').waitFor();
    await page.getByPlaceholder('例如 OFFICE_NETS').fill('E2E_PORT_OBJECT');
    await page.locator('#firewall-object-form select').selectOption('port');
    await page.getByPlaceholder('说明哪些规则或业务使用该对象').fill('E2E 服务端口对象');
    await page.locator('.object-members-input').fill('8080\n8443-8450');
    await page.locator('.modal').getByRole('button', { name: '暂存新建' }).click();
    await page.locator('.modal').waitFor({ state: 'detached' });
    const stagedObject = await page.evaluate(async () => (await fetch('/api/changes', { credentials: 'same-origin' })).json());
    const objectChange = stagedObject.staged.find((item) => item.title.includes('E2E_PORT_OBJECT'));
    assert.ok(objectChange, 'object creation should enter the staged change queue');
    assert.match(objectChange.diff, /\+ set firewall group port-group E2E_PORT_OBJECT port '8443-8450'/);
    const objectApply = await page.evaluate(async (id) => {
      const first = await fetch(`/api/changes/${id}/apply`, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Vantage-Client': 'web' }, body: '{}' });
      const second = await fetch(`/api/changes/${id}/confirm`, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Vantage-Client': 'web' }, body: '{}' });
      return { apply: first.status, confirm: second.status };
    }, objectChange.id);
    assert.deepEqual(objectApply, { apply: 200, confirm: 200 });

    await page.goto(`${base}/firewall/objects`, { waitUntil: 'networkidle' });
    const objectCard = page.locator('[data-object="E2E_PORT_OBJECT"]');
    await objectCard.waitFor();
    assert.match(await objectCard.innerText(), /8080/);
    assert.match(await objectCard.innerText(), /8443-8450/);
    assert.match(await objectCard.innerText(), /尚未引用/);
    await shot('smoke-firewall-objects.png');

    await page.goto(`${base}/firewall`, { waitUntil: 'networkidle' });
    await page.getByRole('button', { name: '新建规则', exact: true }).click();
    await page.locator('#firewall-add-form').waitFor();
    assert.equal(await page.locator('.fw-advanced').evaluate((element) => element.hasAttribute('open')), false, 'advanced matching fields start collapsed for a new rule');
    await page.locator('.fw-advanced-toggle').click();
    assert.equal(await page.locator('.fw-advanced').evaluate((element) => element.hasAttribute('open')), true);
    await page.getByPlaceholder('例如：禁止访客访问办公网管理端口').fill('E2E 对象引用规则');
    const objectRuleSelects = page.locator('#firewall-add-form select');
    await objectRuleSelects.nth(2).selectOption('tcp_udp');
    await objectRuleSelects.nth(3).selectOption('OFFICE_NETS');
    await objectRuleSelects.nth(5).selectOption('E2E_PORT_OBJECT');
    await page.locator('.modal').getByRole('button', { name: '暂存更改' }).click();
    await page.locator('.modal').waitFor({ state: 'detached' });
    const stagedRuleState = await page.evaluate(async () => (await fetch('/api/changes', { credentials: 'same-origin' })).json());
    const ruleChange = stagedRuleState.staged.find((item) => item.diff.includes('E2E 对象引用规则'));
    assert.ok(ruleChange, 'alias-backed rule should be staged');
    assert.match(ruleChange.diff, /protocol 'tcp_udp'/);
    assert.match(ruleChange.diff, /source group network-group 'OFFICE_NETS'/);
    assert.match(ruleChange.diff, /destination group port-group 'E2E_PORT_OBJECT'/);
    const ruleApply = await page.evaluate(async (id) => {
      const first = await fetch(`/api/changes/${id}/apply`, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Vantage-Client': 'web' }, body: '{}' });
      const second = await fetch(`/api/changes/${id}/confirm`, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Vantage-Client': 'web' }, body: '{}' });
      return { apply: first.status, confirm: second.status };
    }, ruleChange.id);
    assert.deepEqual(ruleApply, { apply: 200, confirm: 200 });

    await page.goto(`${base}/firewall`, { waitUntil: 'networkidle' });
    const objectRuleRow = page.locator('.fw-table tbody tr', { hasText: 'E2E 对象引用规则' });
    await objectRuleRow.waitFor();
    const objectRuleText = await objectRuleRow.innerText();
    assert.match(objectRuleText, /@OFFICE_NETS/);
    assert.match(objectRuleText, /@E2E_PORT_OBJECT/);
    assert.match(objectRuleText, /TCP_UDP/);
    assert.equal(await objectRuleRow.getByRole('button', { name: /编辑防火墙规则/ }).isEnabled(), true);
    assert.equal(await objectRuleRow.getByRole('button', { name: /复制防火墙规则/ }).isEnabled(), true);
    await shot('smoke-firewall-alias-rule.png');

    await page.goto(`${base}/firewall/objects`, { waitUntil: 'networkidle' });
    await page.locator('[data-object="E2E_PORT_OBJECT"]').waitFor();
    assert.match(await page.locator('[data-object="E2E_PORT_OBJECT"]').innerText(), /被 1 条规则引用/);

    await page.goto(`${base}/diagnostics`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.diag-tool-card');
    assert.equal(await page.locator('.diag-tool-card').count(), 4);
    await page.getByLabel('诊断目标').fill('192.0.2.10');
    await page.getByRole('button', { name: '开始 Ping' }).click();
    await page.locator('[data-diag-result="ok"]').waitFor();
    assert.match(await page.locator('[data-diag-result="ok"]').innerText(), /平均 RTT/);
    assert.match(await page.locator('.diag-output').innerText(), /icmp_seq=1/);
  assert.equal(/演示模拟|演示模式|模拟数据/.test(await page.locator('.diag-output').innerText()), false, 'probe output does not repeat the global environment mode');
    await page.locator('.diag-tool-card', { hasText: 'DNS 记录解析' }).click();
    await page.getByLabel('诊断目标').fill('nas.finance.example');
    await page.getByRole('button', { name: '查询 DNS' }).click();
    await page.locator('[data-diag-result="ok"]').waitFor();
    assert.match(await page.locator('.diag-output').innerText(), /203\.0\.113\.\d+/);
    await page.locator('.diag-tool-card', { hasText: 'TCP 端口连通性' }).click();
    await page.getByLabel('诊断目标').fill('192.0.2.10');
    await page.getByRole('button', { name: '测试连接' }).click();
    await page.locator('[data-diag-result="ok"]').waitFor();
    assert.match(await page.locator('[data-diag-result="ok"]').innerText(), /可以建立 TCP 连接/);
    await page.getByLabel('唤醒目标 MAC').fill('A8:60:B6:1C:4E:21');
    await page.getByRole('button', { name: '发送魔术包' }).click();
    await page.locator('.diag-wol-result').waitFor();
    assert.match(await page.locator('.diag-wol-result').innerText(), /已生成发往 .* 的 102 字节魔术包/);
  assert.equal(/演示模拟|演示模式|模拟数据/.test(await page.locator('.diag-wol-result').innerText()), false);
    assert.match(await page.locator('.diag-wol-result').innerText(), /A8:60:B6:1C:4E:21/);
    await page.locator('.diag-wol-result').scrollIntoViewIfNeeded();
    await shot('smoke-diagnostics.png');
  });

  await step('Docker Store: image readiness and health, install File Browser, stop/start, pull image and inspect Podman resources', async () => {
    await clearToasts();
    await page.goto(`${base}/apps`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.apps-installed-card');
    assert.equal(await page.locator('.apps-installed-card').count(), 3);
    assert.match(await page.locator('.apps-page').innerText(), /Docker 商店/);
    assert.match(await page.locator('.apps-installed-card[data-app="adguard"]').innerText(), /健康/);
    assert.match(await page.locator('.apps-installed-card[data-app="nginx-proxy"]').innerText(), /离线/);
    await page.locator('.store-tabs-row').getByRole('tab', { name: /模板商店/ }).click();
    assert.match(await page.locator('[data-template="adguard-home"]').innerText(), /镜像已就绪/);
    const fileTemplate = page.locator('[data-template="filebrowser"]');
    await fileTemplate.waitFor();
    assert.equal(await page.locator('[data-template="tailscale"]').count(), 1);
    assert.equal(await page.locator('.apps-page .apps-metrics').count(), 0, 'store has no large KPI cards');
    assert.equal(await page.locator('.apps-page .apps-facts-note').count(), 0, 'no repeated per-card simulated-data disclaimers');
    assert.ok(await page.locator('.apps-page .store-app-meta').count() >= 3, 'image/CPU/memory appear as compact inline metadata');
    const storeWorkspaceText = await page.locator('.apps-page').innerText();
    assert.equal(/演示模式|模拟数据|模拟引擎/.test(storeWorkspaceText), false, 'environment mode is shown only once in the top bar');
    await fileTemplate.getByRole('button', { name: /安装|再装一个/ }).click();
    await page.locator('#app-install-form').waitFor();
    assert.equal(await page.locator('#app-bind-ip-preset').inputValue(), '127.0.0.1', 'new installs default to loopback-only publishing');
    await page.locator('#app-bind-ip-preset').selectOption('0.0.0.0');
    await page.locator('.apps-bind-warning').waitFor();
    assert.match(await page.locator('.apps-bind-warning').innerText(), /PREROUTING DNAT/);
    assert.match(await page.locator('.apps-bind-warning').innerText(), /VyOS INPUT 防火墙/);
    await page.locator('#app-bind-ip-preset').selectOption('127.0.0.1');
    await page.waitForFunction(() => !document.querySelector('.apps-bind-warning'));
    await page.getByPlaceholder('例如 adguard-2').fill('files-e2e');
    await page.locator('.modal').getByRole('button', { name: '安装并启动' }).click();
    await page.locator('#app-install-form').waitFor({ state: 'detached' });
    const filesCard = page.locator('[data-app="files-e2e"]');
    await filesCard.waitFor();
    assert.match(await filesCard.innerText(), /File Browser/);
    assert.match(await filesCard.innerText(), /8082/);
    assert.match(await filesCard.innerText(), /127\.0\.0\.1:8082/, 'published port reports loopback binding');
    await filesCard.getByRole('button', { name: /停止/ }).click();
    await page.waitForFunction(() => /已停止/.test(document.querySelector('[data-app="files-e2e"] .apps-installed-status')?.textContent ?? ''));
    await filesCard.locator('.apps-control-start').click();
    await page.waitForFunction(() => !/已停止/.test(document.querySelector('[data-app="files-e2e"] .apps-installed-status')?.textContent ?? ''));
    assert.equal(await filesCard.locator('.apps-control-start').isDisabled(), true, 'running app cannot be started twice');
    await filesCard.getByRole('button', { name: /卸载/ }).click();
    await page.locator('.modal').getByRole('button', { name: /卸载并保留卷/ }).click();
    await filesCard.waitFor({ state: 'detached' });

    await page.goto(`${base}/containers`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.ctr-item');
    const containerText = await page.locator('.ctr-page').innerText();
    assert.match(containerText, /Podman 管理/);
    assert.match(containerText, /Podman 兼容引擎/);
    assert.match(containerText, /vantage-adguard/);
    assert.equal(/演示模式|模拟数据|模拟引擎|模拟占用/.test(containerText), false, 'Podman workspace does not repeat the global environment indicator');
    assert.equal(await page.locator('.ctr-usage-card').isVisible(), false, 'storage breakdown starts collapsed so tables remain in the first screen');
    await page.locator('.ctr-storage-toggle').click();
    await page.locator('.ctr-usage-card').waitFor({ state: 'visible' });
    assert.equal(await page.locator('.ctr-storage-toggle').getAttribute('aria-expanded'), 'true');
    const usageText = await page.locator('.ctr-usage-card').innerText();
    assert.match(usageText, /存储占用/);
    assert.match(usageText, /已知占用合计/);
    assert.match(usageText, /引擎估算/);
    assert.match(usageText, /镜像/);
    assert.match(usageText, /可写层/);
    assert.match(usageText, /存储卷/);
    assert.match(await page.locator('[data-container="vantage-adguard"]').innerText(), /健康/);
    await page.getByRole('button', { name: '查看容器 vantage-adguard 的日志' }).click();
    const logPre = page.locator('[aria-label="容器日志内容"]');
    await logPre.waitFor();
    assert.match(await logPre.innerText(), /vantage-demo/);
    assert.match(await page.locator('.ctr-logs').innerText(), /引擎日志/);
    await page.locator('.modal').getByRole('button', { name: '关闭', exact: true }).click();
    await page.locator('.modal').waitFor({ state: 'detached' });

    const tabs = page.locator('.ctr-tabs-row');
    await tabs.getByText('网络', { exact: true }).click();
    await page.getByRole('button', { name: '新建网络', exact: true }).click();
    await page.locator('#ctr-network-form').waitFor();
    await page.getByPlaceholder('例如 app-backend').fill('e2e-app-net');
    await page.getByPlaceholder('172.30.0.0/24').fill('172.31.0.0/24');
    await page.getByPlaceholder('172.30.0.1').fill('172.31.0.1');
    await page.locator('.modal').getByRole('button', { name: '创建网络', exact: true }).click();
    await page.locator('#ctr-network-form').waitFor({ state: 'detached' });
    const networkCard = page.locator('[data-network="e2e-app-net"]');
    await networkCard.waitFor();
    assert.match(await networkCard.innerText(), /172\.31\.0\.0\/24/);
    await networkCard.getByRole('button', { name: '删除', exact: true }).click();
    await page.locator('.modal').getByRole('button', { name: '删除网络', exact: true }).click();
    await networkCard.waitFor({ state: 'detached' });

    await tabs.getByText('存储卷', { exact: true }).click();
    await page.getByRole('button', { name: '新建卷', exact: true }).click();
    await page.locator('#ctr-volume-form').waitFor();
    await page.getByPlaceholder('例如 app-data').fill('e2e-volume-test');
    await page.locator('.modal').getByRole('button', { name: '创建存储卷', exact: true }).click();
    await page.locator('#ctr-volume-form').waitFor({ state: 'detached' });
    const newVolume = page.getByRole('button', { name: '删除存储卷 e2e-volume-test' });
    await newVolume.waitFor();
    assert.match(await page.locator('.ctr-page').innerText(), /e2e-volume-test/);
    await newVolume.click();
    await page.locator('.modal').getByRole('button', { name: '删除存储卷', exact: true }).click();
    await newVolume.waitFor({ state: 'detached' });
    await tabs.getByText('镜像', { exact: true }).click();
    const imageList = page.locator('.ctr-table-card[aria-label="镜像列表"]');
    await imageList.waitFor();
    assert.match(await imageList.innerText(), /ghcr\.io\/tailscale\/tailscale/);
    await page.getByRole('button', { name: '拉取镜像', exact: true }).first().click();
    await page.locator('#container-pull-form').waitFor();
    await page.locator('#container-pull-form input').fill('redis:7-alpine');
    await page.locator('.modal').getByRole('button', { name: '开始拉取', exact: true }).click();
    const pullResult = page.locator('.modal .pull-result');
    await pullResult.waitFor({ timeout: 10000 });
    assert.match(await pullResult.innerText(), /镜像已下载到本机镜像库/);
    assert.match(await page.locator('.modal .pull-progress').innerText(), /已完成/);
    assert.match(await page.locator('.modal .pull-progress').innerText(), /镜像拉取/);
    await page.waitForFunction(() => /redis:7-alpine/.test(document.querySelector('.ctr-table-card[aria-label="镜像列表"]')?.textContent ?? ''));
    await shot('smoke-image-pull-done.png');
    await page.locator('.modal').getByRole('button', { name: '关闭', exact: true }).click();
    await page.locator('.modal').waitFor({ state: 'detached' });
    assert.match(await imageList.innerText(), /redis:7-alpine/);
    await shot('smoke-containers.png');
  });

  await step('Podman Compose: validate and deploy two-service stack, verify health, stop/start, redeploy port and down preserving named volume', async () => {
    await clearToasts();
    const composeYaml = [
      'services:',
      '  cache:',
      '    image: redis:7-alpine',
      '    restart: unless-stopped',
      '    volumes:',
      '      - cache_data:/data',
      '    healthcheck:',
      '      test: ["CMD", "redis-cli", "ping"]',
      '      interval: 10s',
      '      timeout: 3s',
      '      retries: 3',
      '  web:',
      '    image: nginx:1.27-alpine',
      '    depends_on:',
      '      - cache',
      '    ports:',
      '      - "18090:80"',
      'volumes:',
      '  cache_data: {}',
    ].join('\n');
    await page.goto(`${base}/containers`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.ctr-engine-strip');
    assert.equal(await page.locator('.compose-metrics').count(), 0, 'Compose overview uses a compact count line instead of large KPI cards');
    assert.equal(await page.locator('.ctr-usage-card').isVisible(), false, 'Compose list is directly reachable without scrolling past storage cards');
    const tabs = page.locator('.ctr-tabs-row');
    await tabs.getByText('Compose 栈', { exact: true }).click();
    await page.waitForSelector('.compose-panel');
    await page.locator('.compose-toolbar').getByRole('button', { name: /部署 Compose 栈/ }).click();
    await page.locator('#compose-editor-form').waitFor();
    await page.getByPlaceholder('例如 n8n-postgres').fill('e2e-compose');
    await page.getByPlaceholder('说明这个栈的用途，最多 160 个字符').fill('E2E 两服务编排');
    const editor = page.locator('[aria-label="Compose YAML"]');
    await editor.fill(composeYaml);
    await page.locator('.modal').getByRole('button', { name: '校验 YAML', exact: true }).click();
    const validBox = page.locator('.compose-validation.is-valid');
    await validBox.waitFor();
    assert.match(await validBox.innerText(), /cache/);
    assert.match(await validBox.innerText(), /web/);
    assert.match(await validBox.innerText(), /cache_data/);
    await page.locator('.modal').getByRole('button', { name: '部署并启动', exact: true }).click();
    await page.locator('#compose-editor-form').waitFor({ state: 'detached', timeout: 15000 });
    let stackCard = page.locator('[data-stack="e2e-compose"]');
    await stackCard.waitFor();
    let cardText = await stackCard.innerText();
    assert.match(cardText, /2\s*\/\s*2 服务在线/);
    assert.match(cardText, /cache/);
    assert.match(cardText, /web/);
    assert.match(cardText, /18090/);
    assert.match(cardText, /vantage-stack-e2e-compose-cache_data/);
    assert.match(await stackCard.locator('[data-service="cache"]').innerText(), /健康/);
    assert.equal(await page.locator('.ctr-page').innerText().then((text) => text.includes('e2e-compose')), true);
    await shot('smoke-compose-stack.png');

    await stackCard.getByRole('button', { name: /^停止$/ }).click();
    await page.waitForFunction(() => /0\s*\/\s*2 服务在线/.test(document.querySelector('[data-stack="e2e-compose"]')?.textContent ?? ''));
    assert.match(await stackCard.innerText(), /已停止|离线/);
    await stackCard.getByRole('button', { name: /^启动$/ }).click();
    await page.waitForFunction(() => /2\s*\/\s*2 服务在线/.test(document.querySelector('[data-stack="e2e-compose"]')?.textContent ?? ''));
    assert.match(await stackCard.locator('[data-service="cache"]').innerText(), /健康/);

    await stackCard.getByRole('button', { name: /编辑 \/ 重新部署/ }).click();
    await page.locator('#compose-editor-form').waitFor();
    assert.equal(await page.getByPlaceholder('例如 n8n-postgres').isDisabled(), true, 'stack name is immutable during redeploy');
    assert.match(await page.locator('[aria-label="Compose YAML"]').inputValue(), /18090:80/);
    await page.locator('[aria-label="Compose YAML"]').fill(composeYaml.replace('18090:80', '18091:80'));
    await page.locator('.modal').getByRole('button', { name: '保存并重新部署', exact: true }).click();
    await page.locator('#compose-editor-form').waitFor({ state: 'detached', timeout: 15000 });
    await page.waitForFunction(() => /18091/.test(document.querySelector('[data-stack="e2e-compose"]')?.textContent ?? ''));
    stackCard = page.locator('[data-stack="e2e-compose"]');
    assert.match(await stackCard.innerText(), /2\s*\/\s*2 服务在线/);
    assert.match(await stackCard.innerText(), /18091/);
    assert.doesNotMatch(await stackCard.innerText(), /18090/);

    await stackCard.getByRole('button', { name: /^下线$/ }).click();
    const downModal = page.locator('.modal');
    await downModal.waitFor();
    assert.match(await downModal.innerText(), /下线并保留卷/);
    await downModal.getByRole('button', { name: '下线并保留卷', exact: true }).click();
    await stackCard.waitFor({ state: 'detached', timeout: 15000 });
    const dockerState = await page.evaluate(async () => (await fetch('/api/containers', { credentials: 'same-origin' })).json());
    assert.equal(dockerState.containers.some((item) => item.labels['vantage.stack'] === 'e2e-compose'), false);
    assert.equal(dockerState.networks.some((item) => item.name === 'vantage-stack-e2e-compose-default'), false);
    const keptVolume = dockerState.volumes.find((item) => item.name === 'vantage-stack-e2e-compose-cache_data');
    assert.ok(keptVolume && keptVolume.inUse === false, 'down without removeVolumes retains stack named volumes');
    await shot('smoke-compose-after-down.png');
  });

  await step('Remote access: stage WireGuard peer through change center, verify Tailscale read-only visibility', async () => {
    await clearToasts();
    await page.goto(`${base}/vpn`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.vpn-panel');
    assert.match(await page.locator('.vpn-page').innerText(), /laptop-chen/);
    await page.getByRole('button', { name: /添加对等端/ }).first().click();
    await page.locator('#vpn-peer-form').waitFor();
    await page.getByPlaceholder('例如 laptop-chen').fill('e2e-phone');
    await page.getByPlaceholder('例如：陈工的移动办公笔记本').fill('E2E 移动设备');
    await page.getByPlaceholder('粘贴客户端生成的 Base64 公钥').fill('BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=');
    await page.getByPlaceholder(/10\.88\.0\.2\/32/).fill('10.88.0.20/32');
    await page.getByPlaceholder('25', { exact: true }).fill('25');
    await page.locator('.modal').getByRole('button', { name: '暂存新建' }).click();
    await page.locator('#vpn-peer-form').waitFor({ state: 'detached' });
    await page.locator('.change-dock').waitFor();
    const stagedState = await page.evaluate(async () => (await fetch('/api/changes', { credentials: 'same-origin' })).json());
    const peerChange = stagedState.staged.find((item) => item.diff.includes('e2e-phone'));
    assert.ok(peerChange, 'WireGuard peer should be staged, not written directly');
    assert.match(peerChange.diff, /interfaces wireguard wg0 peer e2e-phone public-key/);
    assert.match(peerChange.diff, /allowed-ips '10\.88\.0\.20\/32'/);
    assert.match(peerChange.diff, /persistent-keepalive '25'/);
    assert.equal(await page.locator('.vpn-page').innerText().then((text) => text.includes('@e2e-phone')), false, 'staging must not expose the peer as applied');
    const peerApply = await page.evaluate(async (id) => {
      const first = await fetch(`/api/changes/${id}/apply`, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Vantage-Client': 'web' }, body: '{}' });
      const second = await fetch(`/api/changes/${id}/confirm`, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Vantage-Client': 'web' }, body: '{}' });
      return { apply: first.status, confirm: second.status };
    }, peerChange.id);
    assert.deepEqual(peerApply, { apply: 200, confirm: 200 });
    await page.goto(`${base}/vpn`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.vpn-panel');
    assert.match(await page.locator('.vpn-page').innerText(), /e2e-phone/);
    assert.match(await page.locator('.vpn-page').innerText(), /10\.88\.0\.20\/32/);
    await shot('smoke-vpn-wireguard.png');

    await page.locator('.vpn-tabs').getByText('Tailscale', { exact: true }).click();
    await page.waitForSelector('.vpn-panel[aria-label="Tailscale 只读状态"]');
    const tsText = await page.locator('.vpn-panel[aria-label="Tailscale 只读状态"]').innerText();
    assert.match(tsText, /已连接 · 运行中/);
    assert.match(tsText, /lab-vantage\.ts\.net/);
    assert.match(tsText, /laptop-chen/);
    assert.equal(await page.locator('.vpn-page').innerText().then((text) => text.includes('演示模式') || text.includes('模拟数据')), false, 'environment state is shown once in the global top bar, not repeated inside the VPN workspace');
    assert.equal(await page.locator('.mode-pill').count(), 1);
    assert.equal(await page.locator('.vpn-page').getByRole('button', { name: /退出|断开|登录 Tailscale/ }).count(), 0, 'Tailscale integration is intentionally read-only');
    await shot('smoke-vpn-tailscale.png');
  });

  await step('Phase 2 security: encrypted write-only secrets vault, TOTP enrollment/login, MFA-protected VyOS apply and session-bound confirm', async () => {
    await clearToasts();
    const vaultValue = 'E2E-Only-Vault-Secret-2026!';
    await page.goto(`${base}/admin/secrets`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.secrets-page');
    assert.equal(await page.locator('.secret-row').count(), 0);
    await page.locator('#secret-name').fill('e2e_db_password');
    await page.locator('#secret-value').fill(vaultValue);
    await page.locator('#secret-form').getByRole('button', { name: '保存密钥', exact: true }).click();
    const secretRow = page.locator('.secret-row[data-secret="e2e_db_password"]');
    await secretRow.waitFor({ timeout: 10000 });
    assert.equal((await page.locator('.secrets-page').innerText()).includes(vaultValue), false, 'write-only secret value is never rendered');
    const vaultListText = await page.evaluate(async () => (await fetch('/api/admin/secrets', { credentials: 'same-origin' })).text());
    assert.match(vaultListText, /e2e_db_password/);
    assert.equal(vaultListText.includes(vaultValue), false, 'vault list API returns metadata only');
    const validation = await page.evaluate(async () => {
      const yaml = 'services:\n  redis:\n    image: redis:7-alpine\n    environment:\n      DB_PASSWORD: ${SECRET:e2e_db_password}\n';
      const response = await fetch('/api/stacks/validate', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Vantage-Client': 'web' }, body: JSON.stringify({ name: 'e2e-secret-ref', composeYaml: yaml }) });
      return response.json();
    });
    assert.equal(validation.valid, true, validation.error ?? '');
    assert.deepEqual(validation.secretRefs, ['e2e_db_password']);

    // Multiline PEM material is entered through the write-only textarea and cleared immediately after saving.
    const pemValue = '-----BEGIN ' + 'PRIVATE KEY-----\nE2E-Only-Multiline-Body-2026\n-----END ' + 'PRIVATE KEY-----\n';
    assert.equal(await page.locator('#secret-value').evaluate((element) => element.tagName), 'TEXTAREA');
    await page.locator('#secret-name').fill('e2e_tls_pem');
    await page.locator('#secret-value').fill(pemValue);
    assert.equal(await page.locator('#secret-value').inputValue(), pemValue, 'textarea preserves embedded and trailing newlines');
    await page.locator('#secret-form').getByRole('button', { name: '保存密钥', exact: true }).click();
    await page.locator('.secret-row[data-secret="e2e_tls_pem"]').waitFor({ timeout: 10000 });
    assert.equal(await page.locator('#secret-value').inputValue(), '', 'multiline value cleared from form immediately after save');
    const vaultAfterPem = await page.locator('.secrets-page').innerText();
    assert.equal(vaultAfterPem.includes('Multiline-Body'), false, 'multiline PEM body is never rendered back');
    assert.equal((await page.evaluate(async () => (await fetch('/api/admin/secrets', { credentials: 'same-origin' })).text())).includes('Multiline-Body'), false);
    await clearToasts();
    await shot('smoke-secrets-vault.png');
    await clearToasts();

    const mfaAdminPassword = 'MfaAdmin-Test-2026!';
    const createMfaAdmin = await page.evaluate(async (password) => {
      const response = await fetch('/api/admin/users', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Vantage-Client': 'web' }, body: JSON.stringify({ username: 'mfa-admin', displayName: 'MFA 管理员', password, role: 'admin' }) });
      return { status: response.status, body: await response.json() };
    }, mfaAdminPassword);
    assert.equal(createMfaAdmin.status, 201);
    assert.equal(createMfaAdmin.body.mfaEnabled, false);

    await page.locator('.profile-logout').click();
    await page.waitForURL((url) => url.pathname === '/login');
    await page.locator('.login-form input[name="username"]').fill('mfa-admin');
    await page.locator('.login-form input[name="password"]').fill(mfaAdminPassword);
    await page.getByRole('button', { name: '安全登录', exact: true }).click();
    await page.waitForURL((url) => url.pathname !== '/login');
    await page.goto(`${base}/account/security`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.account-security-page');
    await page.locator('.account-security-page').getByRole('button', { name: '生成绑定密钥', exact: true }).click();
    const secretNode = page.locator('.mfa-secret-value');
    await secretNode.waitFor();
    const totpSecret = (await secretNode.innerText()).replace(/\s+/g, '');
    assert.ok(totpSecret.length >= 32, 'Base32 setup secret shown once');
    // Enable with the previous still-valid window so current/future windows remain available for login/apply.
    await page.locator('#mfa-setup-code').fill(totpCode(totpSecret, Date.now() - 30_000));
    await page.locator('.account-security-page').getByRole('button', { name: '确认启用 MFA', exact: true }).click();
    await page.waitForFunction(() => /双因素认证已启用/.test(document.querySelector('.account-security-page')?.textContent ?? ''), null, { timeout: 10000 });
    assert.equal(await page.locator('.mfa-secret-value').count(), 0, 'setup secret is cleared from page after enrollment');
    await clearToasts();

    await page.locator('.profile-logout').click();
    await page.waitForURL((url) => url.pathname === '/login');
    await page.locator('.login-form input[name="username"]').fill('mfa-admin');
    await page.locator('.login-form input[name="password"]').fill(mfaAdminPassword);
    await page.getByRole('button', { name: '安全登录', exact: true }).click();
    const totpInput = page.locator('#login-totp-code');
    await totpInput.waitFor();
    assert.match(await page.locator('.login-box').innerText(), /双因素验证/);
    assert.equal((await page.evaluate(async () => (await fetch('/api/auth/me')).json())).user, null, 'password stage alone creates no authenticated session');
    await totpInput.fill(totpCode(totpSecret, Date.now()));
    await page.getByRole('button', { name: '验证并登录', exact: true }).click();
    await page.waitForURL((url) => url.pathname !== '/login', { timeout: 10000 });
    await page.waitForSelector('.profile-logout');
    const meAfterMfa = await page.evaluate(async () => (await fetch('/api/auth/me')).json());
    assert.equal(meAfterMfa.user.mfaEnabled, true);
    await shot('smoke-account-security-enabled.png');

    const stagedMfa = await page.evaluate(async () => {
      const response = await fetch('/api/changes', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Vantage-Client': 'web' }, body: JSON.stringify({ type: 'interface.description.set', payload: { name: 'eth2', description: 'MFA E2E protected change' } }) });
      return { status: response.status, body: await response.json() };
    });
    assert.equal(stagedMfa.status, 201, JSON.stringify(stagedMfa.body));
    await clearToasts();
    // The change was staged via raw API in this step; reload so ChangesContext fetches the queue.
    await page.goto(`${base}/`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.stat-card');
    const dock = page.locator('.change-dock');
    await dock.waitFor({ timeout: 10000 });
    await dock.getByRole('button', { name: '应用更改' }).click();
    const mfaModal = page.locator('#change-inline-confirm');
    await mfaModal.waitFor();
    assert.equal(await page.locator('.modal').count(), 0, 'MFA apply uses inline confirmation without a duplicate modal');
    assert.match(await mfaModal.innerText(), /高风险操作 · 验证并应用/);
    assert.match(await mfaModal.innerText(), /身份验证器动态码/);
    await mfaModal.locator('#changes-mfa-code').fill(totpCode(totpSecret, Date.now() + 30_000));
    await mfaModal.getByRole('button', { name: '验证并应用', exact: true }).click();
    await page.locator('.drawer').waitFor({ state: 'detached', timeout: 10000 });
    const mfaBanner = page.locator('.confirm-banner');
    await mfaBanner.waitFor({ timeout: 10000 });
    assert.match(await mfaBanner.innerText(), /更改已生效，等待确认保留/);
    await mfaBanner.getByRole('button', { name: '保留更改' }).click();
    await mfaBanner.waitFor({ state: 'detached' });
    const eth2Description = await page.evaluate(async () => {
      const rows = await (await fetch('/api/interfaces', { credentials: 'same-origin' })).json();
      return rows.find((item) => item.name === 'eth2')?.description;
    });
    assert.equal(eth2Description, 'MFA E2E protected change', 'TOTP-protected apply really changed router state and confirm needed no second code');
    await clearToasts();
  });

  await step('Phase 3 identity: passkey enrollment/rename on localhost, recovery codes one-time login, passwordless passkey login and passkey step-up Apply', async () => {
    await clearToasts();
    const passkeyPassword = 'PasskeyAdmin-Test-2026!';
    const createdPasskeyAdmin = await page.evaluate(async (password) => {
      const response = await fetch('/api/admin/users', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Vantage-Client': 'web' }, body: JSON.stringify({ username: 'passkey-admin', displayName: 'Passkey 管理员', password, role: 'admin' }) });
      return { status: response.status, body: await response.json() };
    }, passkeyPassword);
    assert.equal(createdPasskeyAdmin.status, 201, JSON.stringify(createdPasskeyAdmin.body));

    const passkeyBase = base.replace('://127.0.0.1', '://localhost');
    const pkContext = await browser.newContext({ viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 1, locale: 'zh-CN' });
    const pkPage = await pkContext.newPage();
    pkPage.on('console', (msg) => { if (msg.type() === 'error') issues.push(`passkey console: ${msg.text().slice(0, 300)}`); });
    pkPage.on('pageerror', (err) => issues.push(`passkey pageerror: ${err.message}`));
    pkPage.on('response', (res) => { if (res.status() >= 400) issues.push(`passkey http ${res.status()} ${res.url()}`); });
    const cdp = await pkContext.newCDPSession(pkPage);
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
    assert.ok(authenticatorId);

    await pkPage.goto(`${passkeyBase}/login`, { waitUntil: 'networkidle' });
    await pkPage.waitForSelector('.login-passkey-button');
    assert.ok(await pkPage.locator('.login-passkey-button').isEnabled());
    await pkPage.locator('.login-form input[name="username"]').fill('passkey-admin');
    await pkPage.locator('.login-form input[name="password"]').fill(passkeyPassword);
    await pkPage.getByRole('button', { name: '安全登录', exact: true }).click();
    await pkPage.waitForURL((url) => url.pathname !== '/login');
    await pkPage.goto(`${passkeyBase}/account/security`, { waitUntil: 'networkidle' });
    await pkPage.waitForSelector('.account-security-page');
    await pkPage.locator('#passkey-name').fill('办公电脑');
    await pkPage.getByRole('button', { name: '添加通行密钥', exact: true }).click();
    const passkeyRow = pkPage.locator('.passkey-row').first();
    await passkeyRow.waitFor({ timeout: 15000 });
    assert.match(await passkeyRow.innerText(), /办公电脑/);
    const recoveryValues = pkPage.locator('.recovery-code-value');
    await recoveryValues.first().waitFor();
    assert.equal(await recoveryValues.count(), 10, 'first primary factor enrollment issues ten one-time recovery codes');
    const recoveryCodes = (await recoveryValues.allInnerTexts()).map((value) => value.trim());
    assert.ok(recoveryCodes.every((code) => /^[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(code)));
    const recoveryStorage = await pkPage.evaluate(() => JSON.stringify({ local: { ...localStorage }, session: { ...sessionStorage } }));
    assert.equal(recoveryCodes.some((code) => recoveryStorage.includes(code)), false, 'recovery codes are never persisted in browser storage');
    await pkPage.getByRole('button', { name: '我已保存恢复码', exact: true }).click();
    await pkPage.waitForFunction(() => document.querySelectorAll('.recovery-code-value').length === 0);
    await pkPage.screenshot({ path: path.join(artifacts, 'smoke-passkey-security.png') });

    await pkPage.getByRole('button', { name: '重命名通行密钥 办公电脑', exact: true }).click();
    await pkPage.locator('#passkey-rename-input').fill('办公电脑 Passkey');
    await pkPage.getByRole('button', { name: '保存名称', exact: true }).click();
    await pkPage.waitForFunction(() => /办公电脑 Passkey/.test(document.querySelector('.passkey-row')?.textContent ?? ''));
    const pkStatus = await pkPage.evaluate(async () => (await fetch('/api/auth/mfa', { headers: { Accept: 'application/json' } })).json());
    assert.equal(pkStatus.enabled, true);
    assert.equal(pkStatus.totpEnabled, false);
    assert.equal(pkStatus.passkeyCount, 1);
    assert.equal(pkStatus.recoveryCodesRemaining, 10);

    // Passwordless discoverable passkey sign-in (no username or password).
    await pkPage.locator('.profile-logout').click();
    await pkPage.waitForURL((url) => url.pathname === '/login');
    await pkPage.locator('.login-passkey-button').click();
    await pkPage.waitForURL((url) => url.pathname !== '/login', { timeout: 15000 });
    const pkMe = await pkPage.evaluate(async () => (await fetch('/api/auth/me')).json());
    assert.equal(pkMe.user.username, 'passkey-admin');
    assert.equal(pkMe.user.mfaEnabled, true);

    // Passkey-only admin stages a change and completes WebAuthn step-up for high-risk apply.
    const pkStaged = await pkPage.evaluate(async () => {
      const response = await fetch('/api/changes', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Vantage-Client': 'web' }, body: JSON.stringify({ type: 'interface.description.set', payload: { name: 'eth3', description: 'Passkey E2E protected change' } }) });
      return { status: response.status, body: await response.json() };
    });
    assert.equal(pkStaged.status, 201, JSON.stringify(pkStaged.body));
    await pkPage.goto(`${passkeyBase}/`, { waitUntil: 'networkidle' });
    await pkPage.waitForSelector('.stat-card');
    const pkDock = pkPage.locator('.change-dock');
    await pkDock.waitFor({ timeout: 10000 });
    await pkDock.getByRole('button', { name: '应用更改' }).click();
    const pkModal = pkPage.locator('#change-inline-confirm');
    await pkModal.waitFor();
    assert.equal(await pkPage.locator('.modal').count(), 0, 'passkey step-up confirmation stays inline in the change drawer');
    assert.match(await pkModal.innerText(), /高风险操作 · 验证并应用/);
    assert.equal(await pkModal.locator('#changes-mfa-code').count(), 0, 'passkey-only account is not forced into TOTP input');
    const pkButton = pkModal.locator('#changes-mfa-passkey-button');
    await pkButton.waitFor();
    await pkButton.click();
    await pkPage.locator('.drawer').waitFor({ state: 'detached', timeout: 20000 });
    const pkBanner = pkPage.locator('.confirm-banner');
    await pkBanner.waitFor({ timeout: 10000 });
    await pkBanner.getByRole('button', { name: '保留更改' }).click();
    await pkBanner.waitFor({ state: 'detached' });
    const eth3Description = await pkPage.evaluate(async () => {
      const rows = await (await fetch('/api/interfaces', { credentials: 'same-origin' })).json();
      return rows.find((item) => item.name === 'eth3')?.description;
    });
    assert.equal(eth3Description, 'Passkey E2E protected change', 'WebAuthn step-up action token authorized real high-risk apply');

    // One-time recovery code fallback on the password challenge; once consumed it is unusable and remaining decrements.
    await pkPage.locator('.profile-logout').click();
    await pkPage.waitForURL((url) => url.pathname === '/login');
    await pkPage.locator('.login-form input[name="username"]').fill('passkey-admin');
    await pkPage.locator('.login-form input[name="password"]').fill(passkeyPassword);
    await pkPage.getByRole('button', { name: '安全登录', exact: true }).click();
    await pkPage.waitForFunction(() => /双因素验证/.test(document.querySelector('.login-heading h2')?.textContent ?? ''));
    // For a passkey-only account with recovery codes remaining, the recovery option is already selected.
    await pkPage.locator('#login-recovery-code').waitFor();
    assert.match(await pkPage.locator('.identity-mfa-method-tags').innerText(), /恢复码/);
    await pkPage.locator('#login-recovery-code').fill(recoveryCodes[0]);
    await pkPage.getByRole('button', { name: '使用恢复码登录', exact: true }).click();
    await pkPage.waitForURL((url) => url.pathname !== '/login', { timeout: 10000 });
    const statusAfterRecovery = await pkPage.evaluate(async () => (await fetch('/api/auth/mfa', { headers: { Accept: 'application/json' } })).json());
    assert.equal(statusAfterRecovery.recoveryCodesRemaining, 9);
    await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
    await pkContext.close();
  });

  await step('user administration: admin creates a least-privilege viewer, grant takes effect immediately, non-admin is denied the admin page', async () => {
    await clearToasts();
    await page.goto(`${base}/admin/users`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.user-card');
    assert.equal(await page.locator('.user-card').count(), 5, 'three seeded accounts plus TOTP and Passkey admins');
    assert.match(await page.locator('.user-card[data-user="mfa-admin"]').innerText(), /已启用 MFA/);
    assert.match(await page.locator('.user-card[data-user="passkey-admin"]').innerText(), /已启用 MFA/);
    assert.match(await page.locator('.users-page').innerText(), /用户与权限/);
    await page.getByRole('button', { name: /新建用户/ }).first().click();
    await page.locator('#user-create-form').waitFor();
    await page.locator('#user-create-username').fill('audit-viewer');
    await page.locator('#user-create-display-name').fill('审计临时访客');
    await page.locator('#user-create-password').fill('AuditViewer-Test-2026!');
    await page.locator('#user-create-role').selectOption('viewer');
    const managedPerm = page.locator('#user-create-perm-containers-managed-operate');
    assert.equal(await managedPerm.isChecked(), false, 'viewer defaults to no permissions');
    await managedPerm.check();
    assert.equal(await page.locator('#user-create-perm-containers-unmanaged-admin').isDisabled(), true, 'viewer cannot be granted unmanaged admin');
    await page.locator('.modal').getByRole('button', { name: '创建用户', exact: true }).click();
    await page.locator('#user-create-form').waitFor({ state: 'detached', timeout: 10000 });
    const createdCard = page.locator('.user-card[data-user="audit-viewer"]');
    await createdCard.waitFor();
    assert.match(await createdCard.innerText(), /只读访客/);
    assert.match(await createdCard.innerText(), /容器操作|托管容器/);
    await shot('smoke-users-rbac.png');
    await clearToasts();

    await page.locator('.profile-logout').click();
    await page.waitForURL((url) => url.pathname === '/login');
    await page.locator('.login-form input[name="username"]').fill('audit-viewer');
    await page.locator('.login-form input[name="password"]').fill('AuditViewer-Test-2026!');
    await page.getByRole('button', { name: '安全登录', exact: true }).click();
    await page.waitForURL((url) => url.pathname !== '/login');
    await page.locator('.users-denied').waitFor();
    assert.match(await page.locator('.users-denied').innerText(), /403/);
    await page.goto(`${base}/containers`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.ctr-item');
    const adguardRow = page.locator('.ctr-item[data-container="vantage-adguard"]');
    const logAdguard = page.getByRole('button', { name: '查看容器 vantage-adguard 的日志' });
    assert.equal(await logAdguard.isEnabled(), true, 'explicitly granted viewer can read managed logs');
    const stopAdguard = page.getByRole('button', { name: '停止容器 vantage-adguard' });
    assert.equal(await stopAdguard.isEnabled(), true, 'explicitly granted viewer can operate managed containers');
    const deleteAdguard = page.getByRole('button', { name: '删除容器 vantage-adguard' });
    assert.ok((await deleteAdguard.count()) === 0 || await deleteAdguard.isDisabled(), 'managed deletion remains admin-only');
    await stopAdguard.click();
    await page.waitForFunction(() => /已停止/.test(document.querySelector('.ctr-item[data-container="vantage-adguard"]')?.textContent ?? ''));
    const startAdguard = page.getByRole('button', { name: '启动容器 vantage-adguard' });
    assert.equal(await startAdguard.isEnabled(), true);
    await startAdguard.click();
    await page.waitForFunction(() => !/已停止/.test(document.querySelector('.ctr-item[data-container="vantage-adguard"]')?.textContent ?? ''));
    await shot('smoke-granted-viewer-containers.png');
    await clearToasts();
  });

  await step('viewer role is read-only in the UI', async () => {
    await clearToasts();
    await page.locator('.profile-logout').click();
    await page.waitForURL((url) => url.pathname === '/login');
    await page.getByTestId('demo-login-viewer').click();
    // After logout the login page may return the user to the page they were viewing.
    await page.waitForURL((url) => url.pathname !== '/login');
    await page.waitForSelector('.page-title');
    await page.goto(`${base}/firewall`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.fw-table tbody tr');
    assert.equal(await page.getByRole('button', { name: '新建规则', exact: true }).isDisabled(), true);
    const switches = page.locator('.fw-table [role="switch"]');
    assert.ok((await switches.count()) > 0);
    for (let i = 0; i < (await switches.count()); i += 1) assert.equal(await switches.nth(i).isDisabled(), true);
    assert.equal(await page.locator('.fw-table .danger-hover').first().isDisabled(), true);
    await page.goto(`${base}/system`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.page-title');
    assert.match(await page.locator('.system-log-card').innerText(), /仅对管理员开放/);
    assert.equal(await page.locator('.system-log-head [role="tab"]').count(), 0, 'viewer must not see the admin-only audit/config tabs');
    assert.equal(await page.locator('.config-code').count(), 0);
    // Server-side 401/403 enforcement for these two routes is covered by tests/security.test.ts.
  });

  await step('responsive mobile shell: no page overflow across routes and drawer navigation works', async () => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(`${base}/`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.stat-card');
    assert.equal(await page.locator('.topbar-menu').isVisible(), true);
    const mobileRoutes = [
      ['/', '.stat-card'],
      ['/interfaces', '.iface-card'],
      ['/routing', '.routes-table tbody tr'],
      ['/nat', '.nat-table tbody tr'],
      ['/dhcp', '.leases-table tbody tr'],
      ['/clients', '.client-card'],
      ['/traffic', '.flow-table tbody tr'],
      ['/firewall', '.fw-table tbody tr'],
      ['/firewall/objects', '.object-card'],
      ['/security', '.events-table tbody tr'],
      ['/apps', '.apps-installed-card'],
      ['/containers', '.ctr-item'],
      ['/vpn', '.vpn-panel'],
      ['/diagnostics', '.diag-tool-card'],
      ['/system', '.system-log-card'],
      ['/account/security', '.account-security-page'],
      ['/admin/users', '.users-denied'],
      ['/admin/secrets', '.secrets-denied'],
    ];
    const overflow = [];
    const copyViolations = [];
    for (const [route, selector] of mobileRoutes) {
      await page.goto(`${base}${route}`, { waitUntil: 'networkidle' });
      await page.waitForSelector(selector);
      const metrics = await page.evaluate(() => {
        const text = document.querySelector('.main-content')?.innerText ?? document.body.innerText;
        const modeWords = text.match(/演示模式|演示模拟|模拟数据|模拟引擎|模拟占用|模拟日志|模拟拉取|模拟结果/g) ?? [];
        const eyebrows = [...document.querySelectorAll('.eyebrow')].filter((node) => { const rect = node.getBoundingClientRect(); return rect.width > 0 && rect.height > 0; }).length;
        const main = document.querySelector('.main-content') ?? document.body;
        const desc = main.querySelector('.page-desc');
        const descText = desc?.textContent?.trim() ?? '';
        const cjk = (descText.match(/[\u3400-\u9fff]/g) ?? []).length;
        return { scrollWidth: document.documentElement.scrollWidth, clientWidth: document.documentElement.clientWidth, modeWords, eyebrows, cjk };
      });
      if (metrics.scrollWidth > metrics.clientWidth + 1) overflow.push(`${route}:${metrics.scrollWidth}>${metrics.clientWidth}`);
      if (metrics.modeWords.length > 1) copyViolations.push(`${route}: repeated environment wording ${metrics.modeWords.join(',')}`);
      if (metrics.eyebrows > 0) copyViolations.push(`${route}: visible decorative eyebrow`);
      if (metrics.cjk > 20) copyViolations.push(`${route}: overlong page description (${metrics.cjk} CJK characters)`);
    }
    assert.deepEqual(overflow, [], `mobile horizontal overflow on ${overflow.join(', ')}`);
    assert.deepEqual(copyViolations, [], `UI copy guardrails: ${copyViolations.join('; ')}`);
    await page.goto(`${base}/`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.stat-card');
    await shot('smoke-mobile-overview.png');
    await page.getByRole('button', { name: '打开导航' }).click();
    await page.locator('.sidebar.is-open').waitFor();
    await page.waitForTimeout(380);
    const sidebarBox = await page.locator('.sidebar.is-open').boundingBox();
    assert.ok(sidebarBox && Math.abs(sidebarBox.x) < 1 && sidebarBox.width > 240, 'mobile drawer must slide fully into view');
    await shot('smoke-mobile-menu.png');
    await page.locator('.sidebar-mobile-close').click();
    await page.waitForFunction(() => !document.querySelector('.sidebar')?.classList.contains('is-open'));
  });

  if (issues.length > 0) throw new Error(`Browser reported errors:\n${issues.join('\n')}`);
  console.log(`\nE2E PASSED: ${passed.length} steps, 0 console/page/HTTP errors.`);
} finally {
  if (browser) await browser.close();
  if (ownedServer && ownedServer.exitCode === null) {
    ownedServer.kill();
    await Promise.race([new Promise((resolve) => ownedServer.once('exit', resolve)), sleep(3000)]);
  }
  if (tempDataDir) {
    try { fs.rmSync(tempDataDir, { recursive: true, force: true }); } catch { /* best-effort cleanup of the temporary demo database */ }
  }
}
