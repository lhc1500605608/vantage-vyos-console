import { createSocket } from 'node:dgram';
import { z } from 'zod';
import type { OperatingMode, WolResult } from '../../shared/types';
import { AppError } from '../errors';
import { ipv4ToInt, normalizeMac } from '../net';

const wolSchema = z.object({
  mac: z.string().trim().min(1).max(32),
  broadcast: z.string().trim().max(45).optional(),
}).strict();

/** Build the standard 102-byte Wake-on-LAN magic packet: six 0xFF bytes followed by the MAC repeated 16 times. */
export function buildMagicPacket(mac: string): Buffer {
  const normalized = normalizeMac(mac);
  if (!normalized) throw new AppError(400, 'VALIDATION_ERROR', 'MAC 地址无效：需要非零、非广播的单播 MAC。');
  const bytes = Buffer.from(normalized.split(':').map((part) => Number.parseInt(part, 16)));
  return Buffer.concat([Buffer.alloc(6, 0xff), ...Array.from({ length: 16 }, () => bytes)]);
}

const BROADCAST_ERROR = '广播地址必须是以 .255 结尾的 IPv4 定向广播地址（如 192.168.1.255 或 10.10.10.255）；仅 255.255.255.255 可作为受限广播，禁止使用组播/保留（224.0.0.0/4、240.0.0.0/4）、回环（127.0.0.0/8）、未指定（0.0.0.0/8）及链路本地（169.254.0.0/16）地址。';

/** Validates an IPv4 WoL broadcast target: limited broadcast or a directed .255 address outside special-use ranges. */
export function validateDirectedBroadcast(broadcast: string): void {
  const value = ipv4ToInt(broadcast);
  if (value === null || !broadcast.endsWith('.255')) throw new AppError(400, 'VALIDATION_ERROR', BROADCAST_ERROR);
  if (value === 0xffffffff) return;
  const firstOctet = value >>> 24;
  const linkLocal = (value >>> 16) === 0xa9fe;
  if (firstOctet >= 224 || firstOctet === 127 || firstOctet === 0 || linkLocal) {
    throw new AppError(400, 'VALIDATION_ERROR', BROADCAST_ERROR);
  }
}

export class WolService {
  constructor(private readonly mode: OperatingMode) {}

  async wake(input: unknown): Promise<WolResult> {
    const parsed = wolSchema.safeParse(input);
    if (!parsed.success) throw new AppError(400, 'VALIDATION_ERROR', parsed.error.issues[0]?.message ?? '唤醒请求无效。');
    const mac = normalizeMac(parsed.data.mac);
    if (!mac) throw new AppError(400, 'VALIDATION_ERROR', 'MAC 地址无效：需要非零、非广播的单播 MAC。');
    const broadcast = parsed.data.broadcast ?? '255.255.255.255';
    validateDirectedBroadcast(broadcast);
    const startedAt = Date.now();
    if (this.mode === 'demo') {
      return {
        mac, broadcast, port: 9, ok: true, simulated: true, bytesSent: 0, startedAt, durationMs: 12,
        summary: `演示模拟：已生成发往 ${broadcast}:9 的 102 字节魔术包（未发送真实网络包）。`,
        warning: '请确认目标网卡已启用 Wake-on-LAN，且演示结果不代表设备真实唤醒。',
      };
    }
    const packet = buildMagicPacket(mac);
    const bytesSent = await new Promise<number>((resolve, reject) => {
      const socket = createSocket({ type: 'udp4', reuseAddr: true });
      const timer = setTimeout(() => { socket.close(); reject(new AppError(504, 'WOL_TIMEOUT', '发送唤醒包超时。')); }, 3000);
      socket.once('error', (error) => { clearTimeout(timer); socket.close(); reject(new AppError(502, 'WOL_SEND_FAILED', `发送唤醒包失败：${error.message}`)); });
      socket.bind(0, () => {
        socket.setBroadcast(true);
        socket.send(packet, 9, broadcast, (error, bytes) => {
          clearTimeout(timer);
          socket.close();
          if (error) reject(new AppError(502, 'WOL_SEND_FAILED', `发送唤醒包失败：${error.message}`));
          else resolve(bytes);
        });
      });
    });
    return {
      mac, broadcast, port: 9, ok: true, simulated: false, bytesSent, startedAt, durationMs: Date.now() - startedAt,
      summary: `已向 ${broadcast}:9 发送 ${bytesSent} 字节 Wake-on-LAN 魔术包。`,
      warning: 'UDP 魔术包没有送达确认。仅当目标与 Vantage 主机位于同一二层广播域、且网卡/BIOS 已启用 WoL 时才可能唤醒。',
    };
  }
}
