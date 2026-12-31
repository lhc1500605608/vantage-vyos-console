import { isIP } from 'node:net';
import type { FirewallAliasType, FirewallChain, FirewallRule, WireGuardPeer } from '../../shared/types';
import type { ChangeAction, VyosOp } from './types';

export const FIREWALL_ALIAS_VYOS: Record<FirewallAliasType, { group: string; member: string; label: string }> = {
  address: { group: 'address-group', member: 'address', label: '地址对象' },
  network: { group: 'network-group', member: 'network', label: '网段对象' },
  port: { group: 'port-group', member: 'port', label: '端口对象' },
  mac: { group: 'mac-group', member: 'mac-address', label: 'MAC 对象' },
};

export const CHAIN_LABELS: Record<FirewallChain, string> = {
  forward: '转发过滤',
  input: '管理面入站',
  output: '路由器出站',
};

function q(value: string): string {
  return `'${value.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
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
  if (rule.sourceGroup) ops.push(set([...base, 'source', 'group', FIREWALL_ALIAS_VYOS[rule.sourceGroup.type].group], rule.sourceGroup.name));
  if (rule.destinationGroup) ops.push(set([...base, 'destination', 'group', FIREWALL_ALIAS_VYOS[rule.destinationGroup.type].group], rule.destinationGroup.name));
  if (rule.sourcePortGroup) ops.push(set([...base, 'source', 'group', 'port-group'], rule.sourcePortGroup.name));
  if (rule.destinationPortGroup) ops.push(set([...base, 'destination', 'group', 'port-group'], rule.destinationPortGroup.name));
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
  if (rule.sourceGroup) lines.push(`+ set ${base} source group ${FIREWALL_ALIAS_VYOS[rule.sourceGroup.type].group} ${q(rule.sourceGroup.name)}`);
  if (rule.destinationGroup) lines.push(`+ set ${base} destination group ${FIREWALL_ALIAS_VYOS[rule.destinationGroup.type].group} ${q(rule.destinationGroup.name)}`);
  if (rule.sourcePortGroup) lines.push(`+ set ${base} source group port-group ${q(rule.sourcePortGroup.name)}`);
  if (rule.destinationPortGroup) lines.push(`+ set ${base} destination group port-group ${q(rule.destinationPortGroup.name)}`);
  if (rule.log) lines.push(`+ set ${base} log`);
  if (!rule.enabled) lines.push(`+ set ${base} disable`);
  return lines;
}

function wireGuardPeerBase(iface: string, name: string): string[] {
  return ['interfaces', 'wireguard', iface, 'peer', name];
}

function keepaliveValue(value: number | null): number | null {
  return value !== null && value > 0 ? value : null;
}

/**
 * VyOS 2026.x rolling stores a peer endpoint as split `address`/`host-name` + `port` leaves.
 * Older releases used a single `endpoint host:port` leaf; parsing accepts both, writes target the verified split schema.
 */
function wireGuardEndpointParts(endpoint: string): { leaf: 'address' | 'host-name'; host: string; port: string } {
  const bracketed = /^\[([^\]]+)\]:(\d+)$/.exec(endpoint);
  const host = bracketed ? bracketed[1] : endpoint.slice(0, endpoint.lastIndexOf(':'));
  const port = bracketed ? bracketed[2] : endpoint.slice(endpoint.lastIndexOf(':') + 1);
  return { leaf: isIP(host) !== 0 ? 'address' : 'host-name', host, port };
}

function wireGuardEndpointOps(base: string[], endpoint: string): VyosOp[] {
  const parts = wireGuardEndpointParts(endpoint);
  return [set([...base, parts.leaf], parts.host), set([...base, 'port'], parts.port)];
}

function wireGuardEndpointDeletes(base: string[], oldEndpoint: string, newEndpoint: string | null): VyosOp[] {
  if (!oldEndpoint || oldEndpoint === newEndpoint) return [];
  const parts = wireGuardEndpointParts(oldEndpoint);
  return [del([...base, parts.leaf]), del([...base, 'port'])];
}

function wireGuardPeerAddOps(iface: string, peer: WireGuardPeer): VyosOp[] {
  const base = wireGuardPeerBase(iface, peer.name);
  const ops: VyosOp[] = [set([...base, 'public-key'], peer.publicKey)];
  for (const cidr of peer.allowedIps) ops.push(set([...base, 'allowed-ips'], cidr));
  if (peer.description) ops.push(set([...base, 'description'], peer.description));
  if (peer.endpoint) ops.push(...wireGuardEndpointOps(base, peer.endpoint));
  const keepalive = keepaliveValue(peer.persistentKeepalive);
  if (keepalive !== null) ops.push(set([...base, 'persistent-keepalive'], String(keepalive)));
  return ops;
}

function wireGuardPeerEditOps(iface: string, peer: WireGuardPeer, previous: WireGuardPeer): VyosOp[] {
  const base = wireGuardPeerBase(iface, peer.name);
  const ops: VyosOp[] = [];
  const previousEndpoint = previous.endpoint || null;
  const nextEndpoint = peer.endpoint || null;
  const previousKeepalive = keepaliveValue(previous.persistentKeepalive);
  const nextKeepalive = keepaliveValue(peer.persistentKeepalive);
  if (previousEndpoint !== null) ops.push(...wireGuardEndpointDeletes(base, previousEndpoint, nextEndpoint));
  if (previousKeepalive !== null && previousKeepalive !== nextKeepalive) ops.push(del([...base, 'persistent-keepalive']));
  for (const cidr of previous.allowedIps) {
    if (!peer.allowedIps.includes(cidr)) ops.push(del([...base, 'allowed-ips', cidr]));
  }
  if (previous.publicKey !== peer.publicKey) ops.push(set([...base, 'public-key'], peer.publicKey));
  if (previous.description !== peer.description) {
    ops.push(peer.description ? set([...base, 'description'], peer.description) : del([...base, 'description']));
  }
  for (const cidr of peer.allowedIps) {
    if (!previous.allowedIps.includes(cidr)) ops.push(set([...base, 'allowed-ips'], cidr));
  }
  if (previousEndpoint !== nextEndpoint && nextEndpoint !== null) ops.push(...wireGuardEndpointOps(base, nextEndpoint));
  if (previousKeepalive !== nextKeepalive && nextKeepalive !== null) {
    ops.push(set([...base, 'persistent-keepalive'], String(nextKeepalive)));
  }
  return ops;
}

function wireGuardPeerAddDiff(iface: string, peer: WireGuardPeer): string[] {
  const base = `interfaces wireguard ${iface} peer ${peer.name}`;
  const lines = [`+ set ${base} public-key ${q(peer.publicKey)}`];
  for (const cidr of peer.allowedIps) lines.push(`+ set ${base} allowed-ips ${q(cidr)}`);
  if (peer.description) lines.push(`+ set ${base} description ${q(peer.description)}`);
  if (peer.endpoint) {
    const parts = wireGuardEndpointParts(peer.endpoint);
    lines.push(`+ set ${base} ${parts.leaf} ${q(parts.host)}`, `+ set ${base} port ${q(parts.port)}`);
  }
  const keepalive = keepaliveValue(peer.persistentKeepalive);
  if (keepalive !== null) lines.push(`+ set ${base} persistent-keepalive ${q(String(keepalive))}`);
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
    case 'firewall.rule.edit': {
      const { chain, id } = action.payload.rule;
      // Replacing one rule keeps its position/number: VyOS applies the delete+set batch atomically.
      return [del(['firewall', 'ipv4', chain, 'filter', 'rule', String(id)]), ...firewallRuleOps(chain, action.payload.rule)];
    }
    case 'firewall.chain.default.set':
      return [set(['firewall', 'ipv4', action.payload.chain, 'filter', 'default-action'], action.payload.defaultAction)];
    case 'firewall.alias.add': {
      const alias = action.payload.alias;
      const meta = FIREWALL_ALIAS_VYOS[alias.type];
      const base = ['firewall', 'group', meta.group, alias.name];
      const ops: VyosOp[] = [];
      if (alias.description) ops.push(set([...base, 'description'], alias.description));
      for (const member of alias.members) ops.push(set([...base, meta.member], member));
      return ops;
    }
    case 'firewall.alias.update': {
      const { alias, previous } = action.payload;
      const meta = FIREWALL_ALIAS_VYOS[alias.type];
      const base = ['firewall', 'group', meta.group, alias.name];
      const ops: VyosOp[] = [];
      if (alias.description !== previous.description) {
        ops.push(alias.description ? set([...base, 'description'], alias.description) : del([...base, 'description']));
      }
      for (const member of previous.members) if (!alias.members.includes(member)) ops.push(del([...base, meta.member, member]));
      for (const member of alias.members) if (!previous.members.includes(member)) ops.push(set([...base, meta.member], member));
      return ops;
    }
    case 'firewall.alias.delete': {
      const alias = action.payload.alias;
      return [del(['firewall', 'group', FIREWALL_ALIAS_VYOS[alias.type].group, alias.name])];
    }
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
    case 'wireguard.peer.add':
      return wireGuardPeerAddOps(action.payload.interface, action.payload.peer);
    case 'wireguard.peer.edit':
      return wireGuardPeerEditOps(action.payload.interface, action.payload.peer, action.payload.previous);
    case 'wireguard.peer.delete':
      return [del(wireGuardPeerBase(action.payload.interface, action.payload.peer.name))];
  }
}

export function diffForAction(action: ChangeAction, dialect: OperationDialect = {}): string {
  const dhcpMacLeaf = dialect.dhcpMacLeaf ?? 'mac';
  const lines: string[] = [];
  switch (action.type) {
    case 'firewall.rule.add':
      lines.push(...firewallRuleDiff(action.payload.rule.chain, action.payload.rule));
      break;
    case 'firewall.rule.edit': {
      const { rule } = action.payload;
      lines.push(`~ 修改防火墙规则 #${rule.id}（${CHAIN_LABELS[rule.chain]}，原地替换全部匹配条件）`);
      lines.push(...firewallRuleDiff(rule.chain, rule).map((line) => line.replace(/^\+ set /, '~ set ')));
      break;
    }
    case 'firewall.chain.default.set':
      lines.push(`~ 将${CHAIN_LABELS[action.payload.chain]}链默认动作设为 ${q(action.payload.defaultAction)}`);
      lines.push(`~ set firewall ipv4 ${action.payload.chain} filter default-action ${q(action.payload.defaultAction)}`);
      break;
    case 'firewall.alias.add': {
      const alias = action.payload.alias;
      const meta = FIREWALL_ALIAS_VYOS[alias.type];
      const base = `firewall group ${meta.group} ${alias.name}`;
      if (alias.description) lines.push(`+ set ${base} description ${q(alias.description)}`);
      for (const member of alias.members) lines.push(`+ set ${base} ${meta.member} ${q(member)}`);
      break;
    }
    case 'firewall.alias.update': {
      const { alias, previous } = action.payload;
      const meta = FIREWALL_ALIAS_VYOS[alias.type];
      const base = `firewall group ${meta.group} ${alias.name}`;
      lines.push(`~ 更新防火墙对象 ${alias.name}（${meta.label}）`);
      if (alias.description !== previous.description) {
        lines.push(alias.description ? `~ set ${base} description ${q(alias.description)}` : `- delete ${base} description`);
      }
      for (const member of previous.members) if (!alias.members.includes(member)) lines.push(`- delete ${base} ${meta.member} ${q(member)}`);
      for (const member of alias.members) if (!previous.members.includes(member)) lines.push(`+ set ${base} ${meta.member} ${q(member)}`);
      break;
    }
    case 'firewall.alias.delete': {
      const alias = action.payload.alias;
      const meta = FIREWALL_ALIAS_VYOS[alias.type];
      lines.push(`- delete firewall group ${meta.group} ${alias.name}`);
      break;
    }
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
    case 'wireguard.peer.add':
      lines.push(...wireGuardPeerAddDiff(action.payload.interface, action.payload.peer));
      break;
    case 'wireguard.peer.edit': {
      const { interface: iface, peer, previous } = action.payload;
      const base = `interfaces wireguard ${iface} peer ${peer.name}`;
      const previousEndpoint = previous.endpoint || null;
      const nextEndpoint = peer.endpoint || null;
      const previousKeepalive = keepaliveValue(previous.persistentKeepalive);
      const nextKeepalive = keepaliveValue(peer.persistentKeepalive);
      lines.push(`~ 修改 WireGuard 对等端 ${peer.name}（接口 ${iface}）`);
      if (previousEndpoint !== null && previousEndpoint !== nextEndpoint) {
        const parts = wireGuardEndpointParts(previousEndpoint);
        lines.push(`- delete ${base} ${parts.leaf}`, `- delete ${base} port`);
      }
      if (previousKeepalive !== null && previousKeepalive !== nextKeepalive) lines.push(`- delete ${base} persistent-keepalive`);
      for (const cidr of previous.allowedIps) {
        if (!peer.allowedIps.includes(cidr)) lines.push(`- delete ${base} allowed-ips ${q(cidr)}`);
      }
      if (previous.publicKey !== peer.publicKey) lines.push(`~ set ${base} public-key ${q(peer.publicKey)}`);
      if (previous.description !== peer.description) {
        lines.push(peer.description ? `~ set ${base} description ${q(peer.description)}` : `- delete ${base} description`);
      }
      for (const cidr of peer.allowedIps) {
        if (!previous.allowedIps.includes(cidr)) lines.push(`+ set ${base} allowed-ips ${q(cidr)}`);
      }
      if (previousEndpoint !== nextEndpoint && nextEndpoint !== null) {
        const parts = wireGuardEndpointParts(nextEndpoint);
        lines.push(`~ set ${base} ${parts.leaf} ${q(parts.host)}`, `~ set ${base} port ${q(parts.port)}`);
      }
      if (previousKeepalive !== nextKeepalive && nextKeepalive !== null) {
        lines.push(`~ set ${base} persistent-keepalive ${q(String(nextKeepalive))}`);
      }
      break;
    }
    case 'wireguard.peer.delete':
      lines.push(`- delete interfaces wireguard ${action.payload.interface} peer ${action.payload.peer.name}`);
      break;
  }
  return lines.join('\n');
}
