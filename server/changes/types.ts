import type {
  ChangeRecord,
  DhcpReservation,
  FirewallChain,
  FirewallRule,
  NatRule,
  StaticRoute,
} from '../../shared/types';

export interface VyosOp {
  op: 'set' | 'delete';
  path: string[];
  value?: string;
}

export type ActionFirewallRule = FirewallRule & { chain: FirewallChain };

export type ChangeAction =
  | { type: 'firewall.rule.add'; payload: { rule: ActionFirewallRule } }
  | { type: 'firewall.rule.toggle'; payload: { chain: FirewallChain; id: number; enabled: boolean } }
  | { type: 'firewall.rule.delete'; payload: { chain: FirewallChain; id: number } }
  | { type: 'nat.rule.add'; payload: { rule: NatRule } }
  | { type: 'nat.rule.toggle'; payload: { id: number; enabled: boolean } }
  | { type: 'nat.rule.delete'; payload: { id: number } }
  | { type: 'route.add'; payload: { route: StaticRoute } }
  | { type: 'route.toggle'; payload: { destination: string; enabled: boolean } }
  | { type: 'route.delete'; payload: { destination: string } }
  | { type: 'interface.description.set'; payload: { name: string; type: string; description: string } }
  | { type: 'client.block'; payload: { clientId: string; rule: ActionFirewallRule } }
  | { type: 'client.unblock'; payload: { clientId: string; ruleId: number } }
  | {
      type: 'security.block_source';
      payload: { ip: string; reason: string; eventId?: string; groupId: string; rules: ActionFirewallRule[] };
    }
  | { type: 'security.unblock_source'; payload: { groupId: string; ip: string; rules: { chain: FirewallChain; id: number }[] } }
  | { type: 'dhcp.reservation.add'; payload: { reservation: DhcpReservation } }
  | { type: 'dhcp.reservation.delete'; payload: { reservation: DhcpReservation } };

export interface StoredChange extends ChangeRecord {
  action: ChangeAction;
  snapshotJson: string | null;
}

export interface PreparedChange {
  kind: ChangeAction['type'];
  title: string;
  summary: string;
  risk: 'low' | 'medium' | 'high';
  diff: string;
  operations: VyosOp[];
  action: ChangeAction;
}
