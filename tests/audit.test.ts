import test from 'node:test';
import assert from 'node:assert/strict';
import { parseNetFlowV5, normalizeNetFlowV5, isAcceptableNetFlowTimestamp } from '../server/audit/netflow';
import { ipv4ToInt } from '../server/net';
import { startTestApp } from './helpers';
import type { AuditSettings, Flow, FlowInsights, FlowPage } from '../shared/types';

function buildNetFlowV5Packet(nowMs: number): Buffer {
  const packet = Buffer.alloc(24 + 48);
  packet.writeUInt16BE(5, 0);
  packet.writeUInt16BE(1, 2);
  packet.writeUInt32BE(1_500_000, 4);
  packet.writeUInt32BE(Math.floor(nowMs / 1000), 8);
  packet.writeUInt32BE(0, 12);
  packet.writeUInt32BE(42, 16);
  const offset = 24;
  packet.writeUInt32BE(ipv4ToInt('10.10.10.36')!, offset);
  packet.writeUInt32BE(ipv4ToInt('203.0.113.10')!, offset + 4);
  packet.writeUInt32BE(ipv4ToInt('10.10.10.1')!, offset + 8);
  packet.writeUInt16BE(2, offset + 12);
  packet.writeUInt16BE(3, offset + 14);
  packet.writeUInt32BE(12, offset + 16);
  packet.writeUInt32BE(48_210, offset + 20);
  packet.writeUInt32BE(890_000, offset + 24);
  packet.writeUInt32BE(892_500, offset + 28);
  packet.writeUInt16BE(51_822, offset + 32);
  packet.writeUInt16BE(443, offset + 34);
  packet.writeUInt8(0x18, offset + 37);
  packet.writeUInt8(6, offset + 38);
  packet.writeUInt8(0, offset + 39);
  packet.writeUInt16BE(64500, offset + 40);
  packet.writeUInt16BE(64503, offset + 42);
  packet.writeUInt8(24, offset + 44);
  packet.writeUInt8(24, offset + 45);
  return packet;
}

test('NetFlow v5 parser: decodes records into normalized flow records', () => {
  const now = 1_797_000_000_000;
  const records = parseNetFlowV5(buildNetFlowV5Packet(now));
  assert.equal(records.length, 1);
  const record = records[0];
  assert.equal(record.srcIp, '10.10.10.36');
  assert.equal(record.dstIp, '203.0.113.10');
  assert.equal(record.srcPort, 51_822);
  assert.equal(record.dstPort, 443);
  assert.equal(record.protocol, 'TCP');
  assert.equal(record.octets, 48_210);
  assert.equal(record.packets, 12);
  assert.equal(record.timestamp, Math.floor(now / 1000) * 1000);
  assert.equal(record.durationMs, 2_500);

  const flow = normalizeNetFlowV5(record);
  assert.equal(flow.app, 'HTTPS 加密流量');
  assert.equal(flow.category, '网页浏览');
  assert.equal(flow.downloadBytes, 48_210);
  assert.equal(flow.uploadBytes, 0);
  assert.equal(flow.packets, 12);
  assert.equal(flow.action, 'allow');
  assert.equal(flow.risk, 'low');
  assert.equal(flow.domain, null);

  const wrongVersion = buildNetFlowV5Packet(now);
  wrongVersion.writeUInt16BE(9, 0);
  assert.throws(() => parseNetFlowV5(wrongVersion), /不支持的 NetFlow 版本/);
  assert.throws(() => parseNetFlowV5(Buffer.alloc(10)), /过短/);
  assert.throws(() => parseNetFlowV5(buildNetFlowV5Packet(now).subarray(0, 40)), /截断/);
  assert.equal(isAcceptableNetFlowTimestamp(now, now), true);
  assert.equal(isAcceptableNetFlowTimestamp(now - 366 * 86_400_000 + 1, now), true);
  assert.equal(isAcceptableNetFlowTimestamp(now + 300_001, now), false, 'future-dated exporter timestamps are dropped');
  assert.equal(isAcceptableNetFlowTimestamp(now - 366 * 86_400_000 - 1, now), false, 'stale exporter timestamps are dropped');
  assert.equal(isAcceptableNetFlowTimestamp(Number.NaN, now), false);
});

test('flow audit API: pagination, search, filters, insights and CSV export', async () => {
  const app = await startTestApp({ DEMO_SEED_FLOWS: 'true' });
  try {
    const admin = await app.login();
    const page1 = await admin.get<FlowPage>('/audit/flows?range=3h&page=1&pageSize=5');
    assert.equal(page1.status, 200);
    assert.ok(page1.body.total > 100);
    assert.equal(page1.body.items.length, 5);
    assert.equal(page1.body.pageSize, 5);
    assert.ok(page1.body.items.every((flow, index, items) => index === 0 || items[index - 1].ts >= flow.ts));
    const page2 = await admin.get<FlowPage>('/audit/flows?range=3h&page=2&pageSize=5');
    assert.deepEqual(page1.body.items.map((item) => item.id).filter((id) => page2.body.items.some((other) => other.id === id)), []);

    const nx = await admin.get<FlowPage>('/audit/flows?range=24h&q=nx-sync.example&pageSize=50');
    assert.ok(nx.body.total >= 3);
    assert.ok(nx.body.items.every((flow) => (flow.domain ?? '').includes('nx-sync.example') || (flow.riskReason ?? '').includes('nx-sync.example')));

    const combined = await admin.get<FlowPage>('/audit/flows?range=24h&category=可疑流量&risk=high&action=block&pageSize=100');
    assert.ok(combined.body.total > 0);
    for (const flow of combined.body.items) {
      assert.equal(flow.category, '可疑流量');
      assert.ok(['high', 'critical'].includes(flow.risk));
      assert.equal(flow.action, 'block');
    }
    const wildcard = await admin.get<FlowPage>('/audit/flows?range=24h&q=%25');
    assert.equal(wildcard.body.total, 0, 'LIKE wildcards must be treated literally');
    const byClient = await admin.get<FlowPage>('/audit/flows?range=24h&clientId=lab-01&pageSize=100');
    assert.ok(byClient.body.items.every((flow) => flow.clientId === 'lab-01'));

    const single = await admin.get<Flow>(`/audit/flows/${nx.body.items[0].id}`);
    assert.equal(single.status, 200);
    assert.equal(single.body.id, nx.body.items[0].id);
    assert.equal((await admin.get('/audit/flows/99999999')).status, 404);

    const insights = await admin.get<FlowInsights>('/audit/insights?range=24h');
    assert.ok(insights.body.totals.sessions > 0);
    assert.equal(
      insights.body.categories.reduce((sum, item) => sum + item.bytes, 0),
      insights.body.totals.bytesUp + insights.body.totals.bytesDown,
    );
    assert.ok(insights.body.apps.length > 0);
    assert.ok(insights.body.topDomains.length > 0);
    assert.ok(insights.body.topDomains.every((item) => item.domain.length > 0 && item.bytes > 0));
    assert.ok(insights.body.topDomains.some((item) => item.domain === 'www.bilibili.com'));
    assert.ok(insights.body.topClients.length > 0);
    assert.ok(insights.body.topClients.every((item) => item.sessions > 0 && item.bytesUp + item.bytesDown > 0));
    assert.ok(insights.body.topClients.some((item) => item.clientId === 'nas-finance'));

    const exported = await admin.get('/audit/flows/export?range=24h&q=nx-sync.example');
    assert.equal(exported.status, 200);
    assert.match(exported.headers.get('content-type') ?? '', /text\/csv/);
    assert.match(exported.headers.get('content-disposition') ?? '', /attachment; filename="vantage-audit-\d+\.csv"/);
    // fetch() decodes UTF-8 and strips the BOM; the export itself prepends \uFEFF for Excel.
    assert.ok(exported.text.startsWith('时间 (UTC),终端,源 IP'));
    assert.equal(Number(exported.headers.get('x-export-count')), nx.body.total);
    assert.equal(exported.text.trim().split('\r\n').length, nx.body.total + 1);
    assert.match(exported.text, /nx-sync\.example/);

    const trail = await admin.get('/admin/audit?pageSize=20');
    assert.ok(trail.body.items.some((entry: any) => entry.action === 'flows.exported' && entry.actorName === '陈默'));
  } finally {
    await app.close();
  }
});

test('HTTP ingestion: bearer auth, CSV formula protection and domain-capture policy', async () => {
  const app = await startTestApp({ INGEST_TOKEN: 'test-ingest-token-0123456789', DEMO_SEED_FLOWS: 'false' });
  try {
    const anonymous = app.client();
    const unauthorized = await anonymous.post('/ingest/flows', { flows: [] });
    assert.equal(unauthorized.status, 401);
    const forbidden = await anonymous.request('/ingest/flows', {
      method: 'POST',
      headers: { Authorization: 'Bearer wrong-token' },
      body: { flows: [] },
    });
    assert.equal(forbidden.status, 401);

    const now = Date.now();
    const flows = [
      {
        ts: now - 120_000,
        clientName: "+SUM(1,2)",
        srcIp: '10.10.10.36',
        srcPort: 51822,
        dstIp: '203.0.113.10',
        dstPort: 443,
        protocol: 'TCP',
        domain: "=cmd|' /C calc'!A0",
        app: '测试应用',
        category: '其他',
        uploadBytes: 100,
        downloadBytes: 200,
        packets: 4,
        durationMs: 950,
        action: 'allow',
        risk: 'low',
      },
      {
        ts: now - 8 * 86_400_000,
        clientName: 'retention-old',
        srcIp: '10.10.10.37',
        dstIp: '203.0.113.11',
        dstPort: 80,
        app: 'OLD-UNIQUE',
        category: '其他',
        downloadBytes: 50,
        packets: 1,
      },
    ];
    const ingested = await anonymous.request('/ingest/flows', {
      method: 'POST',
      headers: { Authorization: 'Bearer test-ingest-token-0123456789' },
      body: { flows },
    });
    assert.equal(ingested.status, 202);
    assert.equal(ingested.body.accepted, 2);

    const admin = await app.login();
    const found = await admin.get<FlowPage>('/audit/flows?range=24h&q=测试应用');
    assert.equal(found.body.total, 1);
    const flow = found.body.items[0];
    assert.equal(flow.clientName, '+SUM(1,2)');
    assert.equal(flow.domain, "=cmd|' /C calc'!A0");
    assert.equal(flow.downloadBytes, 200);
    assert.equal(flow.uploadBytes, 100);
    assert.equal(flow.app, '测试应用');

    const csv = await admin.get('/audit/flows/export?range=24h&q=测试应用');
    assert.ok(csv.text.includes('"\'+SUM(1,2)"'), 'formula-like client name must be neutralised in CSV');
    assert.ok(csv.text.includes("'=cmd|' /C calc'!A0"), 'formula-like domain must be prefixed in CSV');

    const invalidTimestamp = await anonymous.request('/ingest/flows', {
      method: 'POST',
      headers: { Authorization: 'Bearer test-ingest-token-0123456789' },
      body: { flows: [{ srcIp: '10.0.0.1', dstIp: '10.0.0.2', dstPort: 80, ts: now + 3_600_000 }] },
    });
    assert.equal(invalidTimestamp.status, 400);

    const viewer = await app.login('viewer', 'view-demo');
    assert.equal((await viewer.put('/audit/settings', { retentionDays: 7 })).status, 403);
    const invalidSetting = await admin.put('/audit/settings', { retentionDays: 15 });
    assert.equal(invalidSetting.status, 400);

    const oldCount = () => Number((app.application.db.prepare("SELECT COUNT(*) AS n FROM flows WHERE app = 'OLD-UNIQUE'").get() as { n: number }).n);
    assert.equal(oldCount(), 1);

    const updated = await admin.put<AuditSettings>('/audit/settings', { retentionDays: 7, captureDomains: false });
    assert.equal(updated.status, 200);
    assert.equal(updated.body.retentionDays, 7);
    assert.equal(updated.body.captureDomains, false);
    assert.equal(updated.body.collector.netflow.enabled, false);
    assert.equal(updated.body.collector.httpIngestEnabled, true);

    const privateIngest = await anonymous.request('/ingest/flows', {
      method: 'POST',
      headers: { Authorization: 'Bearer test-ingest-token-0123456789' },
      body: {
        flows: [
          {
            ts: now - 30_000,
            clientName: 'private-client',
            srcIp: '10.10.10.36',
            dstIp: '203.0.113.20',
            dstPort: 8443,
            app: 'PRIVATE-APP',
            category: '网页浏览',
            domain: 'secret.example',
            risk: 'medium',
            riskReason: '命中 secret.example 的规则',
            downloadBytes: 10,
          },
        ],
      },
    });
    assert.equal(privateIngest.status, 202);

    const privateFlow = await admin.get<FlowPage>('/audit/flows?range=24h&q=PRIVATE-APP');
    assert.equal(privateFlow.body.total, 1);
    assert.equal(privateFlow.body.items[0].domain, null);
    assert.equal(privateFlow.body.items[0].riskReason, '命中 [域名已隐藏] 的规则');
    assert.equal((await admin.get<FlowPage>('/audit/flows?range=24h&q=secret.example')).body.total, 0);

    assert.equal(oldCount(), 0, 'lowering retention immediately removes records older than the new window');

    const trail = await admin.get('/admin/audit?pageSize=30');
    assert.ok(trail.body.items.some((entry: any) => entry.action === 'audit.settings.updated'));
  } finally {
    await app.close();
  }
});
