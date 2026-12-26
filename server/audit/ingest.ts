import { isIP } from 'node:net';
import { z } from 'zod';
import { AppError } from '../errors';
import { classifyByPort } from './netflow';
import type { FlowInsert } from './service';

const ipSchema = z
  .string()
  .trim()
  .refine((value) => isIP(value) !== 0, '必须是有效的 IP 地址');

const flowSchema = z
  .object({
    ts: z.number().int().positive().optional(),
    clientId: z.string().trim().max(80).nullable().optional(),
    clientName: z.string().trim().min(1).max(120).optional(),
    srcIp: ipSchema,
    dstIp: ipSchema,
    srcPort: z.number().int().min(0).max(65535).optional(),
    dstPort: z.number().int().min(0).max(65535),
    protocol: z.enum(['TCP', 'UDP', 'ICMP', 'OTHER']).optional(),
    domain: z.string().trim().max(253).nullable().optional(),
    app: z.string().trim().min(1).max(80).optional(),
    category: z.string().trim().min(1).max(40).optional(),
    uploadBytes: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER).optional(),
    downloadBytes: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER).optional(),
    packets: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER).optional(),
    durationMs: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER).optional(),
    action: z.enum(['allow', 'block', 'reject']).optional(),
    risk: z.enum(['low', 'medium', 'high', 'critical']).optional(),
    riskReason: z.string().trim().max(300).nullable().optional(),
    rule: z.string().trim().max(120).nullable().optional(),
    country: z.string().trim().max(64).nullable().optional(),
    asn: z.string().trim().max(120).nullable().optional(),
  })
  .strict();

const ingestSchema = z.object({ flows: z.array(flowSchema).min(1).max(500) }).strict();

export function parseIngestBody(body: unknown, now = Date.now()): FlowInsert[] {
  const result = ingestSchema.safeParse(body);
  if (!result.success) {
    throw new AppError(400, 'VALIDATION_ERROR', result.error.issues[0]?.message ?? '流记录格式无效。');
  }
  return result.data.flows.map((flow) => {
    const ts = flow.ts ?? now;
    if (ts > now + 300_000) throw new AppError(400, 'VALIDATION_ERROR', '流记录时间戳不能晚于当前时间 5 分钟以上。');
    if (ts < now - 366 * 86_400_000) throw new AppError(400, 'VALIDATION_ERROR', '流记录时间戳超过一年，已拒绝。');
    const protocol = flow.protocol ?? 'OTHER';
    const classified = classifyByPort(protocol, flow.dstPort);
    return {
      ts,
      clientId: flow.clientId ?? null,
      clientName: flow.clientName ?? flow.srcIp,
      srcIp: flow.srcIp,
      srcPort: flow.srcPort ?? 0,
      dstIp: flow.dstIp,
      dstPort: flow.dstPort,
      protocol,
      domain: flow.domain ?? null,
      app: flow.app ?? classified.app,
      category: flow.category ?? classified.category,
      uploadBytes: flow.uploadBytes ?? 0,
      downloadBytes: flow.downloadBytes ?? 0,
      packets: flow.packets ?? 0,
      durationMs: flow.durationMs ?? 0,
      action: flow.action ?? 'allow',
      risk: flow.risk ?? 'low',
      riskReason: flow.riskReason ?? null,
      rule: flow.rule ?? null,
      country: flow.country ?? null,
      asn: flow.asn ?? null,
    };
  });
}
