import dgram from 'node:dgram';
import type { FlowInsert } from './service';
import { intToIpv4 } from '../net';

export interface NetFlowV5Record {
  srcIp: string;
  dstIp: string;
  srcPort: number;
  dstPort: number;
  protocol: 'TCP' | 'UDP' | 'ICMP' | 'OTHER';
  octets: number;
  packets: number;
  timestamp: number;
  durationMs: number;
}

const PROTOCOL_NAMES: Record<number, NetFlowV5Record['protocol']> = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' };

/** Parse an RFC-compatible NetFlow v5 packet (header 24 bytes, 48-byte records). */
export function parseNetFlowV5(buffer: Buffer): NetFlowV5Record[] {
  if (buffer.length < 24) throw new Error('NetFlow v5 数据包过短。');
  const version = buffer.readUInt16BE(0);
  if (version !== 5) throw new Error(`不支持的 NetFlow 版本：${version}`);
  const count = buffer.readUInt16BE(2);
  if (count < 1 || count > 100) throw new Error('NetFlow v5 记录数量无效。');
  if (buffer.length < 24 + count * 48) throw new Error('NetFlow v5 数据包被截断。');
  const unixSecs = buffer.readUInt32BE(8);
  const unixNsecs = buffer.readUInt32BE(12);
  const baseTs = unixSecs * 1000 + Math.floor(unixNsecs / 1_000_000);
  const records: NetFlowV5Record[] = [];
  for (let i = 0; i < count; i += 1) {
    const offset = 24 + i * 48;
    const srcIp = intToIpv4(buffer.readUInt32BE(offset));
    const dstIp = intToIpv4(buffer.readUInt32BE(offset + 4));
    const packets = buffer.readUInt32BE(offset + 16);
    const octets = buffer.readUInt32BE(offset + 20);
    const first = buffer.readUInt32BE(offset + 24);
    const last = buffer.readUInt32BE(offset + 28);
    const srcPort = buffer.readUInt16BE(offset + 32);
    const dstPort = buffer.readUInt16BE(offset + 34);
    const protocolNumber = buffer.readUInt8(offset + 38);
    const duration = last >= first ? last - first : 0;
    records.push({
      srcIp,
      dstIp,
      srcPort,
      dstPort,
      protocol: PROTOCOL_NAMES[protocolNumber] ?? 'OTHER',
      octets,
      packets,
      timestamp: baseTs,
      durationMs: duration,
    });
  }
  return records;
}

const PORT_APPS: Record<string, { app: string; category: string }> = {
  '22': { app: 'SSH 管理', category: '网络基础' },
  '53': { app: 'DNS 查询', category: '网络基础' },
  '67': { app: 'DHCP', category: '网络基础' },
  '80': { app: 'HTTP 浏览', category: '网页浏览' },
  '123': { app: 'NTP 时间同步', category: '网络基础' },
  '443': { app: 'HTTPS 加密流量', category: '网页浏览' },
  '445': { app: 'SMB 文件共享', category: '网络基础' },
  '993': { app: 'IMAPS 邮件', category: '办公协作' },
  '3389': { app: 'RDP 远程桌面', category: '远程访问' },
  '51820': { app: 'WireGuard', category: '安全隧道' },
  '8443': { app: 'HTTPS 备用端口', category: '网页浏览' },
};

export function classifyByPort(protocol: string, dstPort: number): { app: string; category: string } {
  const known = PORT_APPS[String(dstPort)];
  if (known) return known;
  if (protocol === 'ICMP') return { app: 'ICMP 探测', category: '网络基础' };
  if (protocol === 'UDP' && dstPort >= 1024) return { app: 'UDP 加密/实时流量', category: '其他' };
  return { app: '未知 TCP 流量', category: '其他' };
}

export function normalizeNetFlowV5(record: NetFlowV5Record): FlowInsert {
  const classified = classifyByPort(record.protocol, record.dstPort);
  return {
    ts: record.timestamp,
    clientId: null,
    clientName: record.srcIp,
    srcIp: record.srcIp,
    srcPort: record.srcPort,
    dstIp: record.dstIp,
    dstPort: record.dstPort,
    protocol: record.protocol,
    domain: null,
    app: classified.app,
    category: classified.category,
    // NetFlow v5 counters are unidirectional and do not identify WAN direction.
    uploadBytes: 0,
    downloadBytes: record.octets,
    packets: record.packets,
    durationMs: record.durationMs,
    action: 'allow',
    risk: 'low',
    riskReason: null,
    rule: null,
    country: null,
    asn: null,
  };
}

export function isAcceptableNetFlowTimestamp(timestamp: number, now = Date.now()): boolean {
  return Number.isFinite(timestamp) && timestamp <= now + 300_000 && timestamp >= now - 366 * 86_400_000;
}

export interface NetflowCollectorOptions {
  host: string;
  port: number;
  /** When non-empty, datagrams from any other exporter address are dropped. */
  allowedSources?: string[];
  onRecords: (flows: FlowInsert[]) => void;
  onError?: (error: Error) => void;
}

const MAX_RECORDS_PER_SECOND = 1000;

export interface NetflowCollector {
  close(): Promise<void>;
}

export function startNetflowCollector(options: NetflowCollectorOptions): Promise<NetflowCollector> {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket('udp4');
    const allowed = new Set(options.allowedSources ?? []);
    let windowStart = 0;
    let admitted = 0;
    let closed = false;
    socket.on('message', (message, rinfo) => {
      try {
        if (allowed.size > 0 && !allowed.has(rinfo.address)) return;
        const records = parseNetFlowV5(message);
        const now = Date.now();
        if (now - windowStart >= 1000) {
          windowStart = now;
          admitted = 0;
        }
        const budget = Math.max(0, MAX_RECORDS_PER_SECOND - admitted);
        if (budget === 0) return;
        const batch = records.slice(0, budget);
        admitted += batch.length;
        const usable = batch.filter((record) => isAcceptableNetFlowTimestamp(record.timestamp, now));
        if (usable.length > 0) options.onRecords(usable.map(normalizeNetFlowV5));
      } catch (error) {
        options.onError?.(error instanceof Error ? error : new Error(String(error)));
      }
    });
    socket.on('error', (error) => {
      if (!closed) {
        closed = true;
        try {
          socket.close();
        } catch {
          // Socket already failed to bind.
        }
        reject(error);
      } else {
        options.onError?.(error);
      }
    });
    socket.bind(options.port, options.host, () => {
      resolve({
        close: () =>
          new Promise<void>((done) => {
            closed = true;
            try {
              socket.close(() => done());
            } catch {
              done();
            }
          }),
      });
    });
  });
}
