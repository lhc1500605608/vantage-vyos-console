import type { FirewallChain, FirewallRule } from '../../shared/types';
import type { ChangeAction, VyosOp } from './types';

export const CHAIN_LABELS: Record<FirewallChain, string> = {
  forward: '转发过滤',
  input: '管理面入站',
  output: '路由器出站',
};

function q(value: string): string {
  return `'${value.replace(/'/g, "\\'")}'`;
}

function set(path: string[], value?: string): VyosOp {
  return value === undefined ? { op: 'set', path } : { op: 'set', path, value };
}

function del(path: string[]): VyosOp {
  return { op: 'delete', path };
}

/** Tags let the console recognise rules it owns after a restart or a config re-read. */
export function routerRuleDescription(rule: FirewallRule): string {
  if (rule.managedBy === 'security' && rule.groupId) return `[VP:sec:${rule.groupId}] ${rule.description}`;
  if (rule.managedBy === 'client' && rule.clientId) return `[VP:client:${rule.clientId}] ${rule.description}`;
  return rule.description;
}

function firewallRuleOps(chain: FirewallChain, rule: FirewallRule): VyosOp[] {
  const base = ['firewall', 'ipv4', chain, 'filter', 'rule', String(rule.id)];
  const ops: VyosOp[] = [
    set([...base, 'action'], rule.action),
    set([...base, 'description'], routerRuleDescription(rule)),
  ];
  if (rule.protocol) ops.push(set([...base, 'protocol'], rule.protocol));
  if (rule.source) ops.push(set([...base, 'source', 'address'], rule.source));
  if (rule.sourcePort) ops.push(set([...base, 'source', 'port'], rule.sourcePort));
  if (rule.destination) ops.push(set([...base, 'destination', 'address'], rule.destination));
  if (rule.destinationPort) ops.push(set([...base, 'destination', 'port'], rule.destinationPort));
  if (rule.log) ops.push(set([...base, 'log']));
  if (!rule.enabled) ops.push(set([...base, 'disable']));
  return ops;
}

function firewallRuleDiff(chain: FirewallChain, rule: FirewallRule): string[] {
  const base = `firewall ipv4 ${chain} filter rule ${rule.id}`;
  const lines = [`+ set ${base} action ${q(rule.action)}`, `+ set ${base} description ${q(rule.description)}`];
  if (rule.protocol) lines.push(`+ set ${base} protocol ${q(rule.protocol)}`);
  if (rule.source) lines.push(`+ set ${base} source address ${q(rule.source)}`);
  if (rule.sourcePort) lines.push(`+ set ${base} source port ${q(rule.sourcePort)}`);
  if (rule.destination) lines.push(`+ set ${base} destination address ${q(rule.destination)}`);
  if (rule.destinationPort) lines.push(`+ set ${base} destination port ${q(rule.destinationPort)}`);
  if (rule.log) lines.push(`+ set ${base} log`);
  if (!rule.enabled) lines.push(`+ set ${base} disable`);
  return lines;
}

export interface OperationDialect {
  /** VyOS 2026.x renamed the DHCP static-mapping MAC leaf to `mac`; older releases used `mac-address`. */
  dhcpMacLeaf?: 'mac' | 'mac-address';
}

export function operationsForAction(action: ChangeAction, dialect: OperationDialect = {}): VyosOp[] {
  const dhcpMacLeaf = dialect.dhcpMacLeaf ?? 'mac';
  switch (action.type) {
    case 'firewall.rule.add':
      return firewallRuleOps(action.payload.rule.chain, action.payload.rule);
    case 'firewall.rule.toggle': {
      const { chain, id, enabled } = action.payload;
      const path = ['firewall', 'ipv4', chain, 'filter', 'rule', String(id), 'disable'];
      return [enabled ? del(path) : set(path)];
    }
    case 'firewall.rule.delete':
      return [del(['firewall', 'ipv4', action.payload.chain, 'filter', 'rule', String(action.payload.id)])];
    case 'nat.rule.add': {
      const rule = action.payload.rule;
      const base = ['nat', 'destination', 'rule', String(rule.id)];
      const ops: VyosOp[] = [
        set([...base, 'description'], rule.description),
        set([...base, 'inbound-interface', 'name'], rule.inboundInterface),
        set([...base, 'protocol'], rule.protocol),
        set([...base, 'destination', 'port'], String(rule.externalPort)),
        set([...base, 'translation', 'address'], rule.internalAddress),
        set([...base, 'translation', 'port'], String(rule.internalPort)),
      ];
      if (rule.sourceCidr) ops.push(set([...base, 'source', 'address'], rule.sourceCidr));
      if (!rule.enabled) ops.push(set([...base, 'disable']));
      return ops;
    }
    case 'nat.rule.toggle': {
      const path = ['nat', 'destination', 'rule', String(action.payload.id), 'disable'];
      return [action.payload.enabled ? del(path) : set(path)];
    }
    case 'nat.rule.delete':
      return [del(['nat', 'destination', 'rule', String(action.payload.id)])];
    case 'route.add': {
      const route = action.payload.route;
      const base = ['protocols', 'static', 'route', route.destination];
      const ops: VyosOp[] = [set([...base, 'next-hop'], route.nextHop)];
      if (route.description) ops.push(set([...base, 'description'], route.description));
      if (!route.enabled) ops.push(set([...base, 'disable']));
      return ops;
    }
    case 'route.toggle': {
      const path = ['protocols', 'static', 'route', action.payload.destination, 'disable'];
      return [action.payload.enabled ? del(path) : set(path)];
    }
    case 'route.delete':
      return [del(['protocols', 'static', 'route', action.payload.destination])];
    case 'interface.description.set': {
      const { name, type, description } = action.payload;
      const path = ['interfaces', type, name, 'description'];
      return [description ? set(path, description) : del(path)];
    }
    case 'client.block':
      return firewallRuleOps('forward', action.payload.rule);
    case 'client.unblock':
      return [del(['firewall', 'ipv4', 'forward', 'filter', 'rule', String(action.payload.ruleId)])];
    case 'security.block_source':
      return action.payload.rules.flatMap((rule) => firewallRuleOps(rule.chain, rule));
    case 'security.unblock_source':
      return action.payload.rules.map((rule) => del(['firewall', 'ipv4', rule.chain, 'filter', 'rule', String(rule.id)]));
    case 'dhcp.reservation.add': {
      const reservation = action.payload.reservation;
      const base = [
        'service',
        'dhcp-server',
        'shared-network-name',
        reservation.networkName,
        'subnet',
        reservation.subnet,
        'static-mapping',
        reservation.id,
      ];
      return [set([...base, 'ip-address'], reservation.ip), set([...base, dhcpMacLeaf], reservation.mac)];
    }
    case 'dhcp.reservation.delete': {
      const reservation = action.payload.reservation;
      return [
        del([
          'service',
          'dhcp-server',
          'shared-network-name',
          reservation.networkName,
          'subnet',
          reservation.subnet,
          'static-mapping',
          reservation.id,
        ]),
      ];
    }
  }
}

export function diffForAction(action: ChangeAction, dialect: OperationDialect = {}): string {
  const dhcpMacLeaf = dialect.dhcpMacLeaf ?? 'mac';
  const lines: string[] = [];
  switch (action.type) {
    case 'firewall.rule.add':
      lines.push(...firewallRuleDiff(action.payload.rule.chain, action.payload.rule));
      break;
    case 'firewall.rule.toggle': {
      const { chain, id, enabled } = action.payload;
      lines.push(`~ ${enabled ? '启用' : '禁用'}防火墙规则 #${id}（${CHAIN_LABELS[chain]}）`);
      lines.push(`${enabled ? '-' : '+'} ${enabled ? 'delete' : 'set'} firewall ipv4 ${chain} filter rule ${id} disable`);
      break;
    }
    case 'firewall.rule.delete':
      lines.push(`- delete firewall ipv4 ${action.payload.chain} filter rule ${action.payload.id}`);
      break;
    case 'nat.rule.add': {
      const rule = action.payload.rule;
      const base = `nat destination rule ${rule.id}`;
      lines.push(`+ set ${base} description ${q(rule.description)}`);
      lines.push(`+ set ${base} inbound-interface name ${q(rule.inboundInterface)}`);
      lines.push(`+ set ${base} protocol ${q(rule.protocol)}`);
      lines.push(`+ set ${base} destination port ${q(String(rule.externalPort))}`);
      lines.push(`+ set ${base} translation address ${q(rule.internalAddress)}`);
      lines.push(`+ set ${base} translation port ${q(String(rule.internalPort))}`);
      if (rule.sourceCidr) lines.push(`+ set ${base} source address ${q(rule.sourceCidr)}`);
      break;
    }
    case 'nat.rule.toggle': {
      const { id, enabled } = action.payload;
      lines.push(`~ ${enabled ? '启用' : '禁用'}端口转发规则 #${id}`);
      lines.push(`${enabled ? '-' : '+'} ${enabled ? 'delete' : 'set'} nat destination rule ${id} disable`);
      break;
    }
    case 'nat.rule.delete':
      lines.push(`- delete nat destination rule ${action.payload.id}`);
      break;
    case 'route.add': {
      const route = action.payload.route;
      const base = `protocols static route ${route.destination}`;
      lines.push(`+ set ${base} next-hop ${q(route.nextHop)}`);
      if (route.description) lines.push(`+ set ${base} description ${q(route.description)}`);
      break;
    }
    case 'route.toggle': {
      const { destination, enabled } = action.payload;
      lines.push(`~ ${enabled ? '启用' : '禁用'}静态路由 ${destination}`);
      lines.push(`${enabled ? '-' : '+'} ${enabled ? 'delete' : 'set'} protocols static route ${destination} disable`);
      break;
    }
    case 'route.delete':
      lines.push(`- delete protocols static route ${action.payload.destination}`);
      break;
    case 'interface.description.set': {
      const { name, type, description } = action.payload;
      lines.push(
        description
          ? `~ set interfaces ${type} ${name} description ${q(description)}`
          : `- delete interfaces ${type} ${name} description`,
      );
      break;
    }
    case 'client.block':
      lines.push(...firewallRuleDiff('forward', action.payload.rule));
      break;
    case 'client.unblock':
      lines.push(`- delete firewall ipv4 forward filter rule ${action.payload.ruleId}`);
      break;
    case 'security.block_source':
      for (const rule of action.payload.rules) lines.push(...firewallRuleDiff(rule.chain, rule));
      break;
    case 'security.unblock_source':
      for (const rule of action.payload.rules) {
        lines.push(`- delete firewall ipv4 ${rule.chain} filter rule ${rule.id}`);
      }
      break;
    case 'dhcp.reservation.add': {
      const reservation = action.payload.reservation;
      const base = `service dhcp-server shared-network-name ${reservation.networkName} subnet ${reservation.subnet} static-mapping ${reservation.id}`;
      lines.push(`+ set ${base} ip-address ${q(reservation.ip)}`);
      lines.push(`+ set ${base} ${dhcpMacLeaf} ${q(reservation.mac)}`);
      break;
    }
    case 'dhcp.reservation.delete': {
      const reservation = action.payload.reservation;
      lines.push(
        `- delete service dhcp-server shared-network-name ${reservation.networkName} subnet ${reservation.subnet} static-mapping ${reservation.id}`,
      );
      break;
    }
  }
  return lines.join('\n');
}
