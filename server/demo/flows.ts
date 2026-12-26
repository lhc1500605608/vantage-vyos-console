import type { ClientDevice, FlowAction } from '../../shared/types';
import type { FlowInsert } from '../audit/service';

const KB = 1024;
const MB = 1024 ** 2;

interface FlowTemplate {
  app: string;
  category: string;
  domain: string | null;
  protocol: 'TCP' | 'UDP' | 'ICMP';
  port: number;
  weight: number;
  up: [number, number];
  down: [number, number];
  duration: [number, number];
  risk?: 'low' | 'medium' | 'high' | 'critical';
  action?: FlowAction;
  reason?: string;
  rule?: string;
  dstIp?: string;
  country?: string;
  asn?: string;
  clientId?: string;
  randomDstPort?: boolean;
  domains?: string[];
}

const TEMPLATES: FlowTemplate[] = [
  {
    app: '腾讯会议',
    category: '视频会议',
    domain: 'meeting.tencent.com',
    protocol: 'TCP',
    port: 443,
    weight: 18,
    up: [1.5 * MB, 8 * MB],
    down: [8 * MB, 45 * MB],
    duration: [300_000, 3_600_000],
    country: '中国',
    asn: 'AS64500 EXAMPLE-TELECOM',
  },
  {
    app: 'Bilibili',
    category: '影音娱乐',
    domain: 'www.bilibili.com',
    protocol: 'TCP',
    port: 443,
    weight: 16,
    up: [0.2 * MB, 1.5 * MB],
    down: [20 * MB, 180 * MB],
    duration: [180_000, 5_400_000],
    country: '中国',
    asn: 'AS64501 EXAMPLE-CDN',
  },
  {
    app: '飞书',
    category: '办公协作',
    domain: 'open.feishu.cn',
    protocol: 'TCP',
    port: 443,
    weight: 12,
    up: [0.3 * MB, 3 * MB],
    down: [1 * MB, 18 * MB],
    duration: [60_000, 1_800_000],
    country: '中国',
    asn: 'AS64502 EXAMPLE-CLOUD',
  },
  {
    app: 'GitHub',
    category: '办公协作',
    domain: 'github.com',
    protocol: 'TCP',
    port: 443,
    weight: 8,
    up: [0.1 * MB, 2 * MB],
    down: [0.5 * MB, 20 * MB],
    duration: [10_000, 600_000],
    country: '日本',
    asn: 'AS64503 EXAMPLE-HOSTING',
  },
  {
    app: 'iCloud',
    category: '云盘备份',
    domain: 'gateway.icloud.com',
    protocol: 'TCP',
    port: 443,
    weight: 8,
    up: [1 * MB, 20 * MB],
    down: [2 * MB, 40 * MB],
    duration: [30_000, 900_000],
    country: '新加坡',
    asn: 'AS64504 EXAMPLE-STORAGE',
  },
  {
    app: 'Microsoft 365',
    category: '办公协作',
    domain: 'outlook.office.com',
    protocol: 'TCP',
    port: 443,
    weight: 7,
    up: [0.3 * MB, 4 * MB],
    down: [1 * MB, 25 * MB],
    duration: [20_000, 1_200_000],
    country: '新加坡',
    asn: 'AS64505 EXAMPLE-CLOUD',
  },
  {
    app: '阿里云盘',
    category: '云盘备份',
    domain: 'www.alipan.com',
    protocol: 'TCP',
    port: 443,
    weight: 6,
    up: [2 * MB, 30 * MB],
    down: [5 * MB, 60 * MB],
    duration: [60_000, 1_800_000],
    country: '中国',
    asn: 'AS64502 EXAMPLE-CLOUD',
  },
  {
    app: 'HTTPS 浏览',
    category: '网页浏览',
    domain: 'www.example.org',
    protocol: 'TCP',
    port: 443,
    weight: 14,
    up: [0.05 * MB, 0.8 * MB],
    down: [0.3 * MB, 8 * MB],
    duration: [2_000, 180_000],
    country: '中国',
    asn: 'AS64501 EXAMPLE-CDN',
  },
  {
    app: 'DNS 查询',
    category: '网络基础',
    domain: null,
    protocol: 'UDP',
    port: 53,
    weight: 10,
    up: [80, 420],
    down: [140, 1_600],
    duration: [4, 280],
    domains: ['www.baidu.com', 'github.com', 'open.feishu.cn', 'www.bilibili.com', 'gateway.icloud.com', 'www.example.org'],
    dstIp: '10.10.10.1',
  },
  {
    app: 'NTP 时间同步',
    category: '网络基础',
    domain: 'ntp.aliyun.com',
    protocol: 'UDP',
    port: 123,
    weight: 3,
    up: [90, 300],
    down: [90, 300],
    duration: [18, 120],
    country: '中国',
    asn: 'AS64500 EXAMPLE-TELECOM',
  },
  {
    app: 'SSH 管理',
    category: '网络基础',
    domain: null,
    protocol: 'TCP',
    port: 22,
    weight: 2,
    up: [2 * KB, 200 * KB],
    down: [5 * KB, 1 * MB],
    duration: [1_000, 300_000],
    dstIp: '10.10.10.5',
  },
  {
    app: '系统更新',
    category: '系统服务',
    domain: 'updates.example.net',
    protocol: 'TCP',
    port: 443,
    weight: 4,
    up: [0.1 * MB, 1 * MB],
    down: [10 * MB, 100 * MB],
    duration: [30_000, 600_000],
    country: '日本',
    asn: 'AS64503 EXAMPLE-HOSTING',
  },
  {
    app: '未知 TLS',
    category: '网页浏览',
    domain: null,
    protocol: 'TCP',
    port: 8443,
    weight: 3,
    up: [0.2 * MB, 2 * MB],
    down: [1 * MB, 12 * MB],
    duration: [5_000, 240_000],
    country: '美国',
    asn: 'AS64506 EXAMPLE-EDGE',
  },
  {
    app: '未知 TLS 隧道',
    category: '可疑流量',
    domain: 'nx-sync.example',
    protocol: 'TCP',
    port: 443,
    weight: 2.4,
    up: [2 * KB, 8 * KB],
    down: [1 * KB, 5 * KB],
    duration: [300, 1_200],
    risk: 'critical',
    action: 'block',
    reason: '目标域名命中威胁情报，且呈现周期性 Beacon 特征',
    rule: 'FORWARD-50',
    dstIp: '203.0.113.184',
    country: '荷兰',
    asn: 'AS64512 EXAMPLE-NET',
    clientId: 'lab-01',
  },
  {
    app: '矿池协议',
    category: '可疑流量',
    domain: 'pool.example',
    protocol: 'TCP',
    port: 3333,
    weight: 1.2,
    up: [1 * KB, 4 * KB],
    down: [1 * KB, 4 * KB],
    duration: [500, 4_000],
    risk: 'high',
    action: 'block',
    reason: '目标域名命中威胁情报（矿池）',
    rule: '威胁情报 · 矿池',
    dstIp: '203.0.113.219',
    country: '德国',
    asn: 'AS64513 EXAMPLE-HOST',
    clientId: 'iot-gw',
  },
  {
    app: 'DNS 隧道',
    category: '可疑流量',
    domain: 't.untrusted.example',
    protocol: 'UDP',
    port: 53,
    weight: 1.4,
    up: [220, 900],
    down: [160, 640],
    duration: [20, 600],
    risk: 'high',
    action: 'allow',
    reason: '高熵长子域名查询，疑似 DNS 隧道',
    rule: '审计引擎 · DNS 异常',
    dstIp: '10.10.10.1',
    clientId: 'iot-gw',
  },
  {
    app: '端口扫描',
    category: '可疑流量',
    domain: null,
    protocol: 'TCP',
    port: 445,
    weight: 1.2,
    up: [60, 180],
    down: [0, 120],
    duration: [1, 30],
    risk: 'high',
    action: 'block',
    reason: '短时间探测多个端口，疑似横向扫描',
    rule: 'FORWARD-30',
    dstIp: '10.10.10.20',
    clientId: 'guest-iphone',
    randomDstPort: true,
  },
  {
    app: '对象存储上传',
    category: '云盘备份',
    domain: 'backup.example',
    protocol: 'TCP',
    port: 443,
    weight: 1.0,
    up: [80 * MB, 600 * MB],
    down: [1 * MB, 10 * MB],
    duration: [300_000, 1_800_000],
    risk: 'medium',
    action: 'allow',
    reason: '非工作时段大流量上传，超出终端历史基线',
    rule: '审计引擎 · 流量基线',
    dstIp: '203.0.113.200',
    country: '新加坡',
    asn: 'AS64514 EXAMPLE-CLOUD',
    clientId: 'nas-finance',
  },
  {
    app: 'SMB 文件共享',
    category: '网络基础',
    domain: null,
    protocol: 'TCP',
    port: 445,
    weight: 1.2,
    up: [200, 4 * KB],
    down: [0, 2 * KB],
    duration: [20, 2_000],
    risk: 'medium',
    action: 'block',
    reason: '访客网访问办公网敏感端口',
    rule: 'FORWARD-30',
    dstIp: '10.10.10.20',
    clientId: 'guest-android',
  },
];

const CLIENT_WEIGHTS: Record<string, number> = {
  'dev-lin-mbp': 12,
  'dev-designer': 10,
  'nas-finance': 5,
  'tv-meeting': 6,
  'printer-01': 1,
  'cam-03': 2,
  'guest-iphone': 7,
  'iot-gw': 4,
  'dev-zhou': 9,
  'guest-android': 4,
  'lab-01': 6,
  'tablet-meeting': 4,
};

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pickWeighted<T extends { weight: number }>(items: T[], rand: () => number): T {
  const total = items.reduce((sum, item) => sum + item.weight, 0);
  let roll = rand() * total;
  for (const item of items) {
    roll -= item.weight;
    if (roll <= 0) return item;
  }
  return items[items.length - 1];
}

function randInt(rand: () => number, min: number, max: number): number {
  return Math.floor(min + rand() * (max - min + 1));
}

function pickClient(clients: ClientDevice[], rand: () => number): ClientDevice {
  const candidates = clients.filter((client) => CLIENT_WEIGHTS[client.id] !== undefined);
  return pickWeighted(
    candidates.map((client) => ({ ...client, weight: CLIENT_WEIGHTS[client.id] })),
    rand,
  );
}

function buildFlow(template: FlowTemplate, clients: ClientDevice[], ts: number, rand: () => number): FlowInsert {
  const client = template.clientId
    ? clients.find((item) => item.id === template.clientId) ?? pickClient(clients, rand)
    : pickClient(clients, rand);
  const uploadBytes = randInt(rand, template.up[0], template.up[1]);
  const downloadBytes = randInt(rand, template.down[0], template.down[1]);
  const domain = template.domains ? template.domains[randInt(rand, 0, template.domains.length - 1)] : template.domain;
  const dstIp =
    template.dstIp ??
    (template.country === '中国' ? `198.51.100.${randInt(rand, 20, 230)}` : `203.0.113.${randInt(rand, 20, 230)}`);
  const dstPort = template.randomDstPort ? randInt(rand, 1, 10_000) : template.port;
  const packets = Math.max(2, Math.round((uploadBytes + downloadBytes) / 1_180));
  return {
    ts,
    clientId: client.id,
    clientName: client.name,
    srcIp: client.ip,
    srcPort: randInt(rand, 32_768, 60_999),
    dstIp,
    dstPort,
    protocol: template.protocol,
    domain,
    app: template.app,
    category: template.category,
    uploadBytes,
    downloadBytes,
    packets,
    durationMs: randInt(rand, template.duration[0], template.duration[1]),
    action: template.action ?? 'allow',
    risk: template.risk ?? 'low',
    riskReason: template.reason ?? null,
    rule: template.rule ?? (client.ip.startsWith('10.20.30.') ? 'FORWARD-20' : 'FORWARD-10'),
    country: template.country ?? null,
    asn: template.asn ?? null,
  };
}

export function generateSeedFlows(clients: ClientDevice[], now: number, count = 1400): FlowInsert[] {
  const rand = mulberry32(0x5a17c0de);
  const flows: FlowInsert[] = [];
  for (let i = 0; i < count; i += 1) {
    const template = pickWeighted(TEMPLATES, rand);
    const ts = now - Math.floor(rand() * 86_400_000);
    flows.push(buildFlow(template, clients, ts, rand));
  }
  // Anchor a handful of recent records to the seeded security story.
  const anchors: [string, number][] = [
    ['nx-sync.example', now - 4 * 60_000],
    ['nx-sync.example', now - 4 * 60_000 - 45_000],
    ['nx-sync.example', now - 5 * 60_000],
    ['pool.example', now - 34 * 60_000],
    ['t.untrusted.example', now - 52 * 60_000],
    ['backup.example', now - 125 * 60_000],
  ];
  for (const [domain, ts] of anchors) {
    const template = TEMPLATES.find((item) => item.domain === domain);
    if (template) flows.push(buildFlow(template, clients, ts, rand));
  }
  return flows;
}

export function generateLiveFlow(clients: ClientDevice[], now: number, rand: () => number = Math.random): FlowInsert {
  const template = pickWeighted(TEMPLATES, rand);
  return buildFlow(template, clients, now, rand);
}
