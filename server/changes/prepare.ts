import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import type {
  ClientDevice,
  DhcpLease,
  DhcpPool,
  DhcpReservation,
  FirewallAlias,
  FirewallAliasRef,
  FirewallAliasType,
  FirewallChain,
  FirewallChainState,
  FirewallRule,
  FirewallRuleDraft,
  InterfaceInfo,
  NatRule,
  OperatingMode,
  StaticRoute,
} from '../../shared/types';
import { AppError } from '../errors';
import {
  intToIpv4,
  ipv4InCidr,
  ipv4ToInt,
  isValidHostAddress,
  isValidIpv4,
  isValidNextHop,
  normalizeIpv4Cidr,
  normalizeMac,
  parseIpv4Cidr,
} from '../net';
import { CHAIN_LABELS, FIREWALL_ALIAS_VYOS, diffForAction, operationsForAction } from './operations';
import type { ActionFirewallRule, ChangeAction, PreparedChange } from './types';

export interface PrepareContext {
  mode: OperatingMode;
  interfaces: InterfaceInfo[];
  firewall: Record<FirewallChain, FirewallChainState>;
  firewallAliases: FirewallAlias[];
  natRules: NatRule[];
  routes: StaticRoute[];
  clients: ClientDevice[];
  dhcp: { pools: DhcpPool[]; leases: DhcpLease[]; reservations: DhcpReservation[] };
  /** IDs or destinations present in the running config that the UI cannot represent but must never overwrite. */
  reserved?: {
    firewallRules?: Partial<Record<FirewallChain, number[]>>;
    natRuleIds?: number[];
    routeDestinations?: string[];
  };
}

const chainSchema = z.enum(['forward', 'input', 'output']);
const noControl = /^[^\u0000-\u001f\u007f]+$/;
const noControlAllowEmpty = /^[^\u0000-\u001f\u007f]*$/;

const descriptionSchema = z
  .string()
  .trim()
  .min(1, '请输入规则名称')
  .max(60, '名称不能超过 60 个字符')
  .regex(noControl, '名称不能包含控制字符');

const portInput = z
  .union([z.string(), z.number()])
  .optional()
  .transform((value) => (value === undefined ? '' : String(value).trim()));

const aliasNameInput = z
  .string()
  .trim()
  .min(1, '请输入对象名称')
  .max(40, '对象名称不能超过 40 个字符')
  .regex(/^[A-Za-z][A-Za-z0-9_.-]{0,39}$/, '对象名称须以字母开头，仅可包含字母、数字、下划线、连字符和点');
const hostAliasRefSchema = z.object({ type: z.enum(['address', 'network', 'mac']), name: aliasNameInput }).strict().nullable().optional();
const portAliasRefSchema = z.object({ type: z.literal('port'), name: aliasNameInput }).strict().nullable().optional();
const firewallDraftSchema = z
  .object({
    chain: chainSchema,
    description: descriptionSchema,
    action: z.enum(['accept', 'drop', 'reject']),
    protocol: z.enum(['any', 'tcp', 'udp', 'tcp_udp', 'icmp']),
    source: z.string().trim().max(64).optional(),
    destination: z.string().trim().max(64).optional(),
    destinationPort: portInput,
    sourcePort: portInput,
    sourceGroup: hostAliasRefSchema,
    destinationGroup: hostAliasRefSchema,
    sourcePortGroup: portAliasRefSchema,
    destinationPortGroup: portAliasRefSchema,
    log: z.boolean(),
  })
  .strict();

const aliasDraftSchema = z
  .object({
    name: aliasNameInput,
    type: z.enum(['address', 'network', 'port', 'mac']),
    description: z.string().trim().max(80, '对象描述不能超过 80 个字符').regex(noControlAllowEmpty, '描述不能包含控制字符').optional(),
    members: z.array(z.string().trim().min(1).max(80)).min(1, '至少需要一个成员').max(128, '单个对象最多 128 个成员'),
  })
  .strict();

const natDraftSchema = z
  .object({
    description: descriptionSchema,
    protocol: z.enum(['tcp', 'udp']),
    inboundInterface: z.string().trim().min(1, '请选择入站接口').max(24),
    externalPort: z.number().int('外部端口必须是整数').min(1, '端口范围为 1–65535').max(65535, '端口范围为 1–65535'),
    internalAddress: z.string().trim().min(1, '请输入内部地址'),
    internalPort: z.number().int('内部端口必须是整数').min(1, '端口范围为 1–65535').max(65535, '端口范围为 1–65535'),
    sourceCidr: z.string().trim().max(64).optional(),
  })
  .strict();

const routeDraftSchema = z
  .object({
    destination: z.string().trim().min(1, '请输入目标网段'),
    nextHop: z.string().trim().min(1, '请输入下一跳地址'),
    description: z.string().trim().max(60, '描述不能超过 60 个字符').regex(noControlAllowEmpty, '描述不能包含控制字符').optional(),
  })
  .strict();

function parse<T>(schema: z.ZodType<T>, value: unknown): T {
  const result = schema.safeParse(value);
  if (!result.success) {
    throw new AppError(400, 'VALIDATION_ERROR', result.error.issues[0]?.message ?? '输入参数无效。');
  }
  return result.data;
}

/** Firewall ports accept one port, start-end ranges, or a comma-separated list (VyOS port-multi). */
function parsePort(value: string, label: string): string | null {
  if (!value) return null;
  const parts = value.split(',').map((part) => part.trim());
  if (parts.length > 16) throw new AppError(400, 'VALIDATION_ERROR', `${label}最多包含 16 个端口或范围。`);
  const normalized: string[] = [];
  for (const part of parts) {
    const match = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(part);
    if (!match) throw new AppError(400, 'VALIDATION_ERROR', `${label}必须是 1–65535 的端口、start-end 范围或逗号分隔列表。`);
    const start = Number(match[1]);
    const end = match[2] === undefined ? start : Number(match[2]);
    if (start < 1 || start > 65535 || end < 1 || end > 65535 || end < start) {
      throw new AppError(400, 'VALIDATION_ERROR', `${label}范围无效：端口须在 1–65535 且范围起点不大于终点。`);
    }
    const item = start === end ? String(start) : `${start}-${end}`;
    if (!normalized.includes(item)) normalized.push(item);
  }
  return normalized.join(',');
}

function normalizeAliasMembers(type: FirewallAliasType, values: string[]): string[] {
  const normalized: string[] = [];
  for (const raw of values) {
    const value = raw.trim();
    let member: string | null = null;
    if (type === 'address') {
      if (value.includes('-')) {
        const [startRaw, endRaw, ...extra] = value.split('-').map((part) => part.trim());
        const start = ipv4ToInt(startRaw);
        const end = ipv4ToInt(endRaw);
        if (extra.length === 0 && start !== null && end !== null && start <= end) member = `${intToIpv4(start)}-${intToIpv4(end)}`;
      } else if (isValidIpv4(value)) {
        member = intToIpv4(ipv4ToInt(value)!);
      }
      if (!member) throw new AppError(400, 'VALIDATION_ERROR', `地址对象成员“${raw}”无效，请输入 IPv4 地址或起止范围（如 10.0.0.1-10.0.0.20）。`);
    } else if (type === 'network') {
      member = normalizeIpv4Cidr(value);
      if (!member) throw new AppError(400, 'VALIDATION_ERROR', `网段对象成员“${raw}”无效，请输入 IPv4 CIDR（如 10.10.10.0/24）。`);
    } else if (type === 'port') {
      member = parsePort(value, `端口对象成员“${raw}”`);
      if (member?.includes(',')) throw new AppError(400, 'VALIDATION_ERROR', `端口对象成员“${raw}”请拆分为多个成员；每个成员为端口或 start-end 范围。`);
    } else {
      member = normalizeMac(value);
      if (!member) throw new AppError(400, 'VALIDATION_ERROR', `MAC 对象成员“${raw}”无效，请输入单播 MAC 地址。`);
    }
    if (!member) throw new AppError(400, 'VALIDATION_ERROR', `对象成员“${raw}”无效。`);
    if (!normalized.includes(member)) normalized.push(member);
  }
  return normalized;
}

function aliasUsageCount(firewall: Record<FirewallChain, FirewallChainState>, name: string): number {
  let count = 0;
  for (const chain of ['forward', 'input', 'output'] as FirewallChain[]) {
    for (const rule of firewall[chain].rules) {
      if ([rule.sourceGroup, rule.destinationGroup, rule.sourcePortGroup, rule.destinationPortGroup].some((ref) => ref?.name === name)) count += 1;
    }
  }
  return count;
}

function requireAlias(ctx: PrepareContext, ref: FirewallAliasRef | null | undefined, types: FirewallAliasType[], label: string): FirewallAliasRef | null {
  if (!ref) return null;
  const alias = ctx.firewallAliases.find((item) => item.name === ref.name);
  if (!alias) throw new AppError(400, 'VALIDATION_ERROR', `${label}引用的对象 ${ref.name} 不存在。`);
  if (!types.includes(alias.type) || alias.type !== ref.type) throw new AppError(400, 'VALIDATION_ERROR', `${label}引用的对象 ${ref.name} 类型不匹配。`);
  return { type: alias.type, name: alias.name };
}

function normalizeHost(value: string | undefined, label: string): string | null {
  const trimmed = (value ?? '').trim();
  if (!trimmed) return null;
  if (!isValidHostAddress(trimmed)) {
    throw new AppError(400, 'VALIDATION_ERROR', `${label}必须是有效的 IPv4 地址或 CIDR 网段。`);
  }
  return trimmed.includes('/') ? normalizeIpv4Cidr(trimmed)! : trimmed;
}

function nextRuleId(rules: FirewallRule[], reserved: number[] = []): number {
  const used = new Set([...rules.map((rule) => rule.id), ...reserved]);
  for (let id = 10; id <= 999_990; id += 10) {
    if (!used.has(id)) return id;
  }
  throw new AppError(409, 'RULE_LIMIT', '当前规则链已没有可用的规则编号。');
}

function nextNatId(rules: NatRule[], reserved: number[] = []): number {
  const used = new Set([...rules.map((rule) => rule.id), ...reserved]);
  for (let id = 10; id <= 999_990; id += 10) {
    if (!used.has(id)) return id;
  }
  throw new AppError(409, 'RULE_LIMIT', '端口转发规则编号已用尽。');
}

function finish(action: ChangeAction, meta: Pick<PreparedChange, 'title' | 'summary' | 'risk'>): PreparedChange {
  const operations = operationsForAction(action);
  return {
    kind: action.type,
    ...meta,
    diff: diffForAction(action),
    operations,
    action,
  };
}

function findRule(ctx: PrepareContext, chain: FirewallChain, id: number): FirewallRule {
  const rule = ctx.firewall[chain].rules.find((item) => item.id === id);
  if (!rule) throw new AppError(404, 'NOT_FOUND', `未找到${CHAIN_LABELS[chain]}规则 #${id}。`);
  return rule;
}

function makeRule(
  now: number,
  id: number,
  chain: FirewallChain,
  fields: Pick<FirewallRule, 'description' | 'action'> & Partial<FirewallRule>,
): ActionFirewallRule {
  return {
    id,
    chain,
    description: fields.description,
    action: fields.action,
    protocol: fields.protocol ?? null,
    source: fields.source ?? null,
    sourcePort: fields.sourcePort ?? null,
    destination: fields.destination ?? null,
    destinationPort: fields.destinationPort ?? null,
    sourceGroup: fields.sourceGroup ?? null,
    destinationGroup: fields.destinationGroup ?? null,
    sourcePortGroup: fields.sourcePortGroup ?? null,
    destinationPortGroup: fields.destinationPortGroup ?? null,
    enabled: fields.enabled ?? true,
    log: fields.log ?? false,
    hits: 0,
    bytes: 0,
    lastHitAt: null,
    createdAt: now,
    managedBy: fields.managedBy ?? null,
    clientId: fields.clientId ?? null,
    groupId: fields.groupId ?? null,
  };
}

function ruleFromDraft(ctx: PrepareContext, draft: FirewallRuleDraft, now: number, id: number, enabled = true): ActionFirewallRule {
  const source = normalizeHost(draft.source, '源地址');
  const destination = normalizeHost(draft.destination, '目的地址');
  const portProtocol = draft.protocol === 'tcp' || draft.protocol === 'udp' || draft.protocol === 'tcp_udp';
  const hasDirectPorts = Boolean(draft.destinationPort || draft.sourcePort);
  if (!portProtocol && (hasDirectPorts || draft.destinationPortGroup || draft.sourcePortGroup)) {
    throw new AppError(400, 'VALIDATION_ERROR', '只有 TCP、UDP 或 TCP+UDP 规则可以指定端口或端口对象。');
  }
  const destinationPort = portProtocol ? parsePort(draft.destinationPort ?? '', '目的端口') : null;
  const sourcePort = portProtocol ? parsePort(draft.sourcePort ?? '', '源端口') : null;
  return makeRule(now, id, draft.chain, {
    description: draft.description,
    action: draft.action,
    protocol: draft.protocol === 'any' ? null : draft.protocol,
    source,
    sourcePort,
    destination,
    destinationPort,
    sourceGroup: requireAlias(ctx, draft.sourceGroup, ['address', 'network', 'mac'], '来源对象'),
    destinationGroup: requireAlias(ctx, draft.destinationGroup, ['address', 'network', 'mac'], '目的对象'),
    sourcePortGroup: requireAlias(ctx, draft.sourcePortGroup, ['port'], '源端口对象'),
    destinationPortGroup: requireAlias(ctx, draft.destinationPortGroup, ['port'], '目的端口对象'),
    log: draft.log,
    enabled,
  });
}

export function prepareChange(input: unknown, ctx: PrepareContext, now = Date.now()): PreparedChange {
  if (!input || typeof input !== 'object') throw new AppError(400, 'VALIDATION_ERROR', '变更请求格式无效。');
  const { type, payload } = input as { type?: unknown; payload?: unknown };
  if (typeof type !== 'string') throw new AppError(400, 'VALIDATION_ERROR', '缺少变更类型。');
  const body = payload ?? {};

  switch (type) {
    case 'firewall.rule.add': {
      const draft = parse(firewallDraftSchema, body);
      const rules = ctx.firewall[draft.chain].rules;
      const id = nextRuleId(rules, ctx.reserved?.firewallRules?.[draft.chain]);
      const rule = ruleFromDraft(ctx, draft, now, id);
      const action: ChangeAction = { type: 'firewall.rule.add', payload: { rule } };
      return finish(action, {
        title: `新增防火墙规则 #${id}`,
        summary: `${CHAIN_LABELS[draft.chain]} · ${draft.description} · ${draft.action}`,
        risk: draft.action === 'accept' ? 'low' : 'medium',
      });
    }

    case 'firewall.rule.edit': {
      const draft = parse(firewallDraftSchema.extend({ id: z.number().int().positive().max(999_999) }), body);
      const existing = findRule(ctx, draft.chain, draft.id);
      if (existing.managedBy) {
        throw new AppError(409, 'MANAGED_RULE', '该规则由终端隔离或安全封禁托管，请先在对应页面解除后再编辑。');
      }
      const rule = ruleFromDraft(ctx, draft, now, draft.id, existing.enabled);
      rule.createdAt = existing.createdAt ?? now;
      rule.hits = existing.hits;
      rule.bytes = existing.bytes;
      rule.lastHitAt = existing.lastHitAt;
      const previous: ActionFirewallRule = { ...existing, chain: draft.chain };
      const action: ChangeAction = { type: 'firewall.rule.edit', payload: { rule, previous } };
      return finish(action, {
        title: `修改防火墙规则 #${draft.id}`,
        summary: `${CHAIN_LABELS[draft.chain]} · ${existing.description} → ${rule.description}`,
        risk: rule.action === 'accept' ? 'low' : 'medium',
      });
    }

    case 'firewall.chain.default.set': {
      const draft = parse(z.object({ chain: chainSchema, defaultAction: z.enum(['accept', 'drop']) }).strict(), body);
      const current = ctx.firewall[draft.chain].defaultAction;
      if (current === draft.defaultAction) throw new AppError(409, 'NO_CHANGE', `${CHAIN_LABELS[draft.chain]}链默认动作已经是 ${draft.defaultAction}。`);
      const action: ChangeAction = { type: 'firewall.chain.default.set', payload: draft };
      return finish(action, {
        title: `修改${CHAIN_LABELS[draft.chain]}链默认动作`,
        summary: `${current} → ${draft.defaultAction}`,
        risk: draft.defaultAction === 'drop' ? 'high' : 'medium',
      });
    }

    case 'firewall.alias.add': {
      const draft = parse(aliasDraftSchema, body);
      if (ctx.firewallAliases.some((item) => item.name.toLowerCase() === draft.name.toLowerCase())) {
        throw new AppError(409, 'ALIAS_EXISTS', `防火墙对象 ${draft.name} 已存在。`);
      }
      const alias: FirewallAlias = {
        name: draft.name,
        type: draft.type,
        description: draft.description ?? '',
        members: normalizeAliasMembers(draft.type, draft.members),
        usedBy: 0,
        createdAt: now,
      };
      const action: ChangeAction = { type: 'firewall.alias.add', payload: { alias } };
      return finish(action, {
        title: `新建防火墙对象 ${alias.name}`,
        summary: `${FIREWALL_ALIAS_VYOS[alias.type].label} · ${alias.members.length} 个成员`,
        risk: 'low',
      });
    }

    case 'firewall.alias.update': {
      const draft = parse(aliasDraftSchema, body);
      const existing = ctx.firewallAliases.find((item) => item.name === draft.name);
      if (!existing) throw new AppError(404, 'NOT_FOUND', `未找到防火墙对象 ${draft.name}。`);
      if (existing.type !== draft.type) throw new AppError(400, 'VALIDATION_ERROR', '对象类型不可修改，请新建对象后迁移引用。');
      const alias: FirewallAlias = {
        ...existing,
        description: draft.description ?? '',
        members: normalizeAliasMembers(draft.type, draft.members),
        usedBy: aliasUsageCount(ctx.firewall, existing.name),
      };
      if (alias.description === existing.description && alias.members.join('\n') === existing.members.join('\n')) {
        throw new AppError(409, 'NO_CHANGE', '对象描述与成员均未变化。');
      }
      const action: ChangeAction = { type: 'firewall.alias.update', payload: { alias, previous: existing } };
      return finish(action, {
        title: `更新防火墙对象 ${alias.name}`,
        summary: `${FIREWALL_ALIAS_VYOS[alias.type].label} · ${existing.members.length} → ${alias.members.length} 个成员`,
        risk: existing.usedBy > 0 ? 'medium' : 'low',
      });
    }

    case 'firewall.alias.delete': {
      const draft = parse(z.object({ name: aliasNameInput }).strict(), body);
      const existing = ctx.firewallAliases.find((item) => item.name === draft.name);
      if (!existing) throw new AppError(404, 'NOT_FOUND', `未找到防火墙对象 ${draft.name}。`);
      const usedBy = aliasUsageCount(ctx.firewall, existing.name);
      if (usedBy > 0) throw new AppError(409, 'ALIAS_IN_USE', `对象 ${existing.name} 正被 ${usedBy} 条规则引用，请先修改或删除引用它的规则。`);
      const action: ChangeAction = { type: 'firewall.alias.delete', payload: { alias: { ...existing, usedBy } } };
      return finish(action, { title: `删除防火墙对象 ${existing.name}`, summary: `${FIREWALL_ALIAS_VYOS[existing.type].label} · ${existing.members.length} 个成员`, risk: 'medium' });
    }

    case 'firewall.rule.toggle': {
      const draft = parse(
        z.object({ chain: chainSchema, id: z.number().int().positive().max(999_999), enabled: z.boolean() }).strict(),
        body,
      );
      const rule = findRule(ctx, draft.chain, draft.id);
      if (rule.enabled === draft.enabled) {
        throw new AppError(409, 'NO_CHANGE', `规则 #${draft.id} 已处于${draft.enabled ? '启用' : '禁用'}状态。`);
      }
      const action: ChangeAction = { type: 'firewall.rule.toggle', payload: draft };
      return finish(action, {
        title: `${draft.enabled ? '启用' : '禁用'}防火墙规则 #${draft.id}`,
        summary: `${CHAIN_LABELS[draft.chain]} · ${rule.description}`,
        risk: 'medium',
      });
    }

    case 'firewall.rule.delete': {
      const draft = parse(z.object({ chain: chainSchema, id: z.number().int().positive().max(999_999) }).strict(), body);
      const rule = findRule(ctx, draft.chain, draft.id);
      const action: ChangeAction = { type: 'firewall.rule.delete', payload: draft };
      return finish(action, {
        title: `删除防火墙规则 #${draft.id}`,
        summary: `${CHAIN_LABELS[draft.chain]} · ${rule.description}`,
        risk: 'medium',
      });
    }

    case 'nat.rule.add': {
      const draft = parse(natDraftSchema, body);
      if (!isValidIpv4(draft.internalAddress)) {
        throw new AppError(400, 'VALIDATION_ERROR', '内部地址必须是有效的 IPv4 地址。');
      }
      if (!ctx.interfaces.some((iface) => iface.name === draft.inboundInterface)) {
        throw new AppError(400, 'VALIDATION_ERROR', `入站接口 ${draft.inboundInterface} 不存在。`);
      }
      let sourceCidr: string | null = null;
      if (draft.sourceCidr) {
        sourceCidr = normalizeIpv4Cidr(draft.sourceCidr);
        if (!sourceCidr) throw new AppError(400, 'VALIDATION_ERROR', '来源网段必须是有效的 IPv4 CIDR。');
      }
      const conflict = ctx.natRules.find(
        (rule) => rule.enabled && rule.protocol === draft.protocol && rule.externalPort === draft.externalPort,
      );
      if (conflict) {
        throw new AppError(409, 'PORT_CONFLICT', `外部端口 ${draft.externalPort}/${draft.protocol.toUpperCase()} 已被规则 #${conflict.id} 使用。`);
      }
      const id = nextNatId(ctx.natRules, ctx.reserved?.natRuleIds);
      const rule: NatRule = {
        id,
        description: draft.description,
        protocol: draft.protocol,
        inboundInterface: draft.inboundInterface,
        externalPort: draft.externalPort,
        internalAddress: draft.internalAddress,
        internalPort: draft.internalPort,
        sourceCidr,
        enabled: true,
        hits: 0,
        bytes: 0,
        createdAt: now,
      };
      const action: ChangeAction = { type: 'nat.rule.add', payload: { rule } };
      return finish(action, {
        title: `新增端口转发 #${id}`,
        summary: `${draft.inboundInterface} :${draft.externalPort}/${draft.protocol.toUpperCase()} → ${draft.internalAddress}:${draft.internalPort}`,
        risk: 'low',
      });
    }

    case 'nat.rule.toggle': {
      const draft = parse(z.object({ id: z.number().int().positive().max(999_999), enabled: z.boolean() }).strict(), body);
      const rule = ctx.natRules.find((item) => item.id === draft.id);
      if (!rule) throw new AppError(404, 'NOT_FOUND', `未找到端口转发规则 #${draft.id}。`);
      if (rule.enabled === draft.enabled) {
        throw new AppError(409, 'NO_CHANGE', `端口转发规则 #${draft.id} 已处于${draft.enabled ? '启用' : '禁用'}状态。`);
      }
      const action: ChangeAction = { type: 'nat.rule.toggle', payload: draft };
      return finish(action, {
        title: `${draft.enabled ? '启用' : '禁用'}端口转发 #${draft.id}`,
        summary: rule.description,
        risk: 'medium',
      });
    }

    case 'nat.rule.delete': {
      const draft = parse(z.object({ id: z.number().int().positive().max(999_999) }).strict(), body);
      const rule = ctx.natRules.find((item) => item.id === draft.id);
      if (!rule) throw new AppError(404, 'NOT_FOUND', `未找到端口转发规则 #${draft.id}。`);
      const action: ChangeAction = { type: 'nat.rule.delete', payload: draft };
      return finish(action, { title: `删除端口转发 #${draft.id}`, summary: rule.description, risk: 'medium' });
    }

    case 'route.add': {
      const draft = parse(routeDraftSchema, body);
      const destination = normalizeIpv4Cidr(draft.destination);
      if (!destination) throw new AppError(400, 'VALIDATION_ERROR', '目标网段必须是有效的 IPv4 CIDR，例如 10.20.0.0/16。');
      if (!isValidNextHop(draft.nextHop)) throw new AppError(400, 'VALIDATION_ERROR', '下一跳必须是有效的单播 IPv4 地址。');
      if (ctx.routes.some((route) => route.destination === destination) || ctx.reserved?.routeDestinations?.includes(destination)) {
        throw new AppError(409, 'ROUTE_EXISTS', `目标网段 ${destination} 已存在静态路由或由其他静态路由类型占用。`);
      }
      const route: StaticRoute = {
        destination,
        nextHop: draft.nextHop,
        description: draft.description || '静态路由',
        enabled: true,
        createdAt: now,
      };
      const action: ChangeAction = { type: 'route.add', payload: { route } };
      return finish(action, {
        title: `新增静态路由 ${destination}`,
        summary: `下一跳 ${route.nextHop} · ${route.description}`,
        risk: 'low',
      });
    }

    case 'route.toggle': {
      const draft = parse(z.object({ destination: z.string().trim().min(1), enabled: z.boolean() }).strict(), body);
      const route = ctx.routes.find((item) => item.destination === draft.destination);
      if (!route) throw new AppError(404, 'NOT_FOUND', `未找到静态路由 ${draft.destination}。`);
      if (route.enabled === draft.enabled) {
        throw new AppError(409, 'NO_CHANGE', `静态路由 ${draft.destination} 已处于${draft.enabled ? '启用' : '禁用'}状态。`);
      }
      const action: ChangeAction = { type: 'route.toggle', payload: draft };
      return finish(action, {
        title: `${draft.enabled ? '启用' : '禁用'}静态路由 ${draft.destination}`,
        summary: route.description,
        risk: 'medium',
      });
    }

    case 'route.delete': {
      const draft = parse(z.object({ destination: z.string().trim().min(1) }).strict(), body);
      const route = ctx.routes.find((item) => item.destination === draft.destination);
      if (!route) throw new AppError(404, 'NOT_FOUND', `未找到静态路由 ${draft.destination}。`);
      const action: ChangeAction = { type: 'route.delete', payload: draft };
      return finish(action, {
        title: `删除静态路由 ${draft.destination}`,
        summary: `下一跳 ${route.nextHop} · ${route.description}`,
        risk: 'medium',
      });
    }

    case 'interface.description.set': {
      const draft = parse(
        z
          .object({
            name: z.string().trim().min(1).max(24),
            description: z.string().trim().max(80, '接口描述不能超过 80 个字符').regex(noControlAllowEmpty, '描述不能包含控制字符'),
          })
          .strict(),
        body,
      );
      const iface = ctx.interfaces.find((item) => item.name === draft.name);
      if (!iface) throw new AppError(404, 'NOT_FOUND', `未找到接口 ${draft.name}。`);
      if (iface.description === draft.description) throw new AppError(409, 'NO_CHANGE', '接口描述没有变化。');
      const action: ChangeAction = {
        type: 'interface.description.set',
        payload: { name: iface.name, type: iface.type, description: draft.description },
      };
      return finish(action, {
        title: `修改接口 ${iface.name} 描述`,
        summary: draft.description ? `更新为「${draft.description}」` : '清空接口描述',
        risk: 'low',
      });
    }

    case 'client.block': {
      if (ctx.mode === 'live') {
        throw new AppError(400, 'LIVE_UNSUPPORTED', '实时模式的终端隔离需要先接入终端识别数据源。');
      }
      const draft = parse(z.object({ clientId: z.string().trim().min(1).max(80) }).strict(), body);
      const client = ctx.clients.find((item) => item.id === draft.clientId);
      if (!client) throw new AppError(404, 'NOT_FOUND', '未找到该终端。');
      const existing = ctx.firewall.forward.rules.find(
        (rule) => rule.managedBy === 'client' && rule.clientId === client.id && rule.enabled,
      );
      if (existing) throw new AppError(409, 'ALREADY_BLOCKED', `该终端已处于隔离状态（规则 #${existing.id}）。`);
      const id = nextRuleId(ctx.firewall.forward.rules, ctx.reserved?.firewallRules?.forward);
      const rule = makeRule(now, id, 'forward', {
        description: `隔离终端 · ${client.name}`.slice(0, 80),
        action: 'drop',
        source: client.ip,
        log: true,
        managedBy: 'client',
        clientId: client.id,
      });
      const action: ChangeAction = { type: 'client.block', payload: { clientId: client.id, rule } };
      return finish(action, {
        title: `隔离终端 ${client.name}`,
        summary: `在转发链丢弃来自 ${client.ip} 的全部流量`,
        risk: 'medium',
      });
    }

    case 'client.unblock': {
      if (ctx.mode === 'live') {
        throw new AppError(400, 'LIVE_UNSUPPORTED', '实时模式的终端隔离需要先接入终端识别数据源。');
      }
      const draft = parse(z.object({ clientId: z.string().trim().min(1).max(80) }).strict(), body);
      const client = ctx.clients.find((item) => item.id === draft.clientId);
      if (!client) throw new AppError(404, 'NOT_FOUND', '未找到该终端。');
      const rule = ctx.firewall.forward.rules.find(
        (item) => item.managedBy === 'client' && item.clientId === client.id && item.enabled,
      );
      if (!rule) throw new AppError(409, 'NOT_BLOCKED', '该终端当前没有被隔离。');
      const action: ChangeAction = { type: 'client.unblock', payload: { clientId: client.id, ruleId: rule.id } };
      return finish(action, {
        title: `解除终端隔离 ${client.name}`,
        summary: `移除转发链隔离规则 #${rule.id}`,
        risk: 'low',
      });
    }

    case 'security.block_source': {
      const draft = parse(
        z
          .object({
            ip: z.string().trim().min(1, '请输入要封禁的 IP 地址'),
            reason: z.string().trim().min(1, '请输入封禁原因').max(40, '封禁原因不能超过 40 个字符').regex(noControl, '原因不能包含控制字符'),
            eventId: z.string().trim().max(80).optional(),
          })
          .strict(),
        body,
      );
      if (!isValidIpv4(draft.ip)) throw new AppError(400, 'VALIDATION_ERROR', '当前仅支持封禁单个 IPv4 地址。');
      const existing = [...ctx.firewall.forward.rules, ...ctx.firewall.input.rules].find(
        (rule) => rule.managedBy === 'security' && rule.source === draft.ip && rule.enabled,
      );
      if (existing) throw new AppError(409, 'ALREADY_BLOCKED', `${draft.ip} 已在封禁列表中。`);
      const groupId = `sec-${randomUUID().slice(0, 8)}`;
      const description = `安全封禁 · ${draft.reason}`.slice(0, 80);
      const forwardRule = makeRule(now, nextRuleId(ctx.firewall.forward.rules, ctx.reserved?.firewallRules?.forward), 'forward', {
        description,
        action: 'drop',
        source: draft.ip,
        log: true,
        managedBy: 'security',
        groupId,
      });
      const inputRule = makeRule(now, nextRuleId(ctx.firewall.input.rules, ctx.reserved?.firewallRules?.input), 'input', {
        description,
        action: 'drop',
        source: draft.ip,
        log: true,
        managedBy: 'security',
        groupId,
      });
      const action: ChangeAction = {
        type: 'security.block_source',
        payload: { ip: draft.ip, reason: draft.reason, eventId: draft.eventId, groupId, rules: [forwardRule, inputRule] },
      };
      return finish(action, {
        title: `封禁威胁源 ${draft.ip}`,
        summary: `在转发链与管理面入站链同时丢弃该来源 · ${draft.reason}`,
        risk: 'medium',
      });
    }

    case 'security.unblock_source': {
      const draft = parse(z.object({ groupId: z.string().trim().min(1).max(80) }).strict(), body);
      const rules: { chain: FirewallChain; id: number }[] = [];
      for (const chain of ['forward', 'input', 'output'] as FirewallChain[]) {
        for (const rule of ctx.firewall[chain].rules) {
          if (rule.managedBy === 'security' && rule.groupId === draft.groupId) rules.push({ chain, id: rule.id });
        }
      }
      if (rules.length === 0) throw new AppError(404, 'NOT_FOUND', '未找到对应的封禁规则组。');
      const ip =
        [...ctx.firewall.forward.rules, ...ctx.firewall.input.rules].find((rule) => rule.groupId === draft.groupId)?.source ?? '';
      const action: ChangeAction = { type: 'security.unblock_source', payload: { groupId: draft.groupId, ip, rules } };
      return finish(action, {
        title: `解除封禁 ${ip}`,
        summary: `移除 ${rules.length} 条关联封禁规则`,
        risk: 'medium',
      });
    }

    case 'dhcp.reservation.add': {
      const draft = parse(
        z
          .object({
            hostname: z
              .string()
              .trim()
              .min(1, '请输入主机名')
              .max(32, '主机名不能超过 32 个字符')
              .regex(/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,30}[a-zA-Z0-9])?$/, '主机名只能包含字母、数字和连字符'),
            ip: z.string().trim().min(1, '请输入 IP 地址'),
            mac: z.string().trim().min(1, '请输入 MAC 地址'),
            networkName: z.string().trim().min(1).max(64),
            subnet: z.string().trim().min(1).max(32),
          })
          .strict(),
        body,
      );
      if (!isValidIpv4(draft.ip)) throw new AppError(400, 'VALIDATION_ERROR', 'IP 地址格式无效。');
      const mac = normalizeMac(draft.mac);
      if (!mac) throw new AppError(400, 'VALIDATION_ERROR', 'MAC 地址格式无效（示例：A8:60:B6:1C:4E:21）。');
      const pool = ctx.dhcp.pools.find((item) => item.networkName === draft.networkName && item.subnet === draft.subnet);
      if (!pool) throw new AppError(400, 'VALIDATION_ERROR', '所选 DHCP 地址池不存在。');
      const parsed = parseIpv4Cidr(pool.subnet)!;
      if (
        !ipv4InCidr(draft.ip, pool.subnet) ||
        draft.ip === pool.gateway ||
        draft.ip === intToIpv4(parsed.network) ||
        draft.ip === intToIpv4(parsed.broadcast)
      ) {
        throw new AppError(400, 'VALIDATION_ERROR', `IP 地址必须是 ${pool.subnet} 内可分配的主机地址，且不能是网关。`);
      }
      if (ctx.dhcp.reservations.some((item) => item.ip === draft.ip)) {
        throw new AppError(409, 'IP_RESERVED', `${draft.ip} 已被其他静态分配占用。`);
      }
      if (ctx.dhcp.reservations.some((item) => item.mac === mac)) {
        throw new AppError(409, 'MAC_RESERVED', `MAC 地址 ${mac} 已存在静态分配。`);
      }
      if (ctx.dhcp.reservations.some((item) => item.id.toLowerCase() === draft.hostname.toLowerCase() || item.hostname.toLowerCase() === draft.hostname.toLowerCase())) {
        throw new AppError(409, 'HOSTNAME_RESERVED', `主机名 ${draft.hostname} 已存在静态分配，请使用其他名称。`);
      }
      const activeLease = ctx.dhcp.leases.find((lease) => lease.ip === draft.ip && lease.status === 'active' && lease.mac !== mac);
      if (activeLease) {
        throw new AppError(409, 'LEASE_CONFLICT', `${draft.ip} 当前正被 ${activeLease.hostname} 使用，请先释放或选择其他地址。`);
      }
      const reservation: DhcpReservation = {
        // Live VyOS uses the static-mapping node name as the reservation's hostname.
        // Demo state needs an internal ID and keeps the display name separately.
        id: ctx.mode === 'live' ? draft.hostname : `res-${randomUUID().slice(0, 8)}`,
        hostname: draft.hostname,
        ip: draft.ip,
        mac,
        networkName: pool.networkName,
        subnet: pool.subnet,
        createdAt: now,
      };
      const action: ChangeAction = { type: 'dhcp.reservation.add', payload: { reservation } };
      return finish(action, {
        title: `添加静态地址分配 ${reservation.hostname}`,
        summary: `${reservation.ip} · ${reservation.mac} · ${pool.networkName}`,
        risk: 'low',
      });
    }

    case 'dhcp.reservation.delete': {
      const draft = parse(z.object({ id: z.string().trim().min(1).max(80) }).strict(), body);
      const reservation = ctx.dhcp.reservations.find((item) => item.id === draft.id);
      if (!reservation) throw new AppError(404, 'NOT_FOUND', '未找到该静态地址分配。');
      const action: ChangeAction = { type: 'dhcp.reservation.delete', payload: { reservation } };
      return finish(action, {
        title: `删除静态地址分配 ${reservation.hostname}`,
        summary: `${reservation.ip} · ${reservation.mac}`,
        risk: 'low',
      });
    }

    default:
      throw new AppError(400, 'UNSUPPORTED_CHANGE', `不支持的变更类型：${type}`);
  }
}
