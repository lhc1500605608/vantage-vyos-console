import { Fragment, useEffect, useMemo, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  ArrowDown,
  ArrowUp,
  Boxes,
  CheckCircle2,
  ChevronRight,
  Copy,
  FileText,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  Badge,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  LoadingState,
  Modal,
  Notice,
  PageHeader,
  Segmented,
  Spinner,
  Switch,
} from '../components/ui';
import { useApi } from '../hooks/useApi';
import { canWrite, useAuth } from '../context/AuthContext';
import { useChanges } from '../context/ChangesContext';
import { useToast } from '../context/ToastContext';
import { useDocumentTitle } from '../components/AppShell';
import { errorMessage } from '../api';
import {
  FIREWALL_ACTION_META,
  cx,
  formatBytes,
  formatCount,
  formatTime,
} from '../lib/format';
import type {
  FirewallAction,
  FirewallAlias,
  FirewallAliasRef,
  FirewallChain,
  FirewallData,
  FirewallFamily,
  FirewallProtocol,
  FirewallRule,
  FirewallRuleDraft,
  InterfaceInfo,
} from '../../shared/types';

const CHAIN_META: Record<FirewallChain, { label: string; short: string; summary: string }> = {
  forward: { label: '转发过滤', short: 'FORWARD', summary: '转发' },
  input: { label: '管理面入站', short: 'INPUT', summary: '入站' },
  output: { label: '路由器出站', short: 'OUTPUT', summary: '出站' },
};

const CHAINS: FirewallChain[] = ['forward', 'input', 'output'];

const DRAFT_PROTOCOLS: Record<FirewallFamily, { value: FirewallProtocol; label: string }[]> = {
  ipv4: [
    { value: 'any', label: '任意协议' },
    { value: 'tcp', label: 'TCP' },
    { value: 'udp', label: 'UDP' },
    { value: 'tcp_udp', label: 'TCP + UDP' },
    { value: 'icmp', label: 'ICMP' },
  ],
  ipv6: [
    { value: 'any', label: '任意协议' },
    { value: 'tcp', label: 'TCP' },
    { value: 'udp', label: 'UDP' },
    { value: 'tcp_udp', label: 'TCP + UDP' },
    { value: 'ipv6-icmp', label: 'ICMPv6' },
  ],
};

/** Non-nil protocols the lossless model can rebuild for stored rules. */
const WRITABLE_RULE_PROTOCOLS: Record<FirewallFamily, string[]> = {
  ipv4: ['tcp', 'udp', 'tcp_udp', 'icmp'],
  ipv6: ['tcp', 'udp', 'tcp_udp', 'ipv6-icmp'],
};

function isPortProtocol(protocol: string): boolean {
  return protocol === 'tcp' || protocol === 'udp' || protocol === 'tcp_udp';
}

function isIcmpProtocol(protocol: string): boolean {
  return protocol === 'icmp' || protocol === 'ipv6-icmp';
}

function normalizeRuleFamily(value: FirewallRule['family']): FirewallFamily | 'invalid' {
  if (value === undefined || value === null || value === '') return 'ipv4';
  if (value === 'ipv4' || value === 'ipv6') return value;
  return 'invalid';
}

function ruleProtocolForDraft(rule: FirewallRule, family: FirewallFamily): FirewallProtocol {
  const value = typeof rule.protocol === 'string' ? rule.protocol.trim() : '';
  if (!value) return 'any';
  return DRAFT_PROTOCOLS[family].some((option) => option.value === value) ? (value as FirewallProtocol) : 'any';
}

function protocolDisplay(protocol: string): string {
  return protocol === 'ipv6-icmp' ? 'ICMPv6' : protocol.toUpperCase();
}

function icmpLabel(protocol: string | null | undefined): string {
  return protocol === 'ipv6-icmp' ? 'ICMPv6' : 'ICMP';
}

function ruleUsesGroups(rule: FirewallRule): boolean {
  return Boolean(
    rule.sourceGroup ||
      rule.destinationGroup ||
      rule.sourcePortGroup ||
      rule.destinationPortGroup ||
      rule.inboundInterfaceGroup,
  );
}

interface RuleDraftState {
  chain: FirewallChain;
  family: FirewallFamily;
  description: string;
  action: FirewallAction;
  protocol: FirewallProtocol;
  source: string;
  sourcePort: string;
  destination: string;
  destinationPort: string;
  sourceGroup: string;
  destinationGroup: string;
  sourcePortGroup: string;
  destinationPortGroup: string;
  log: boolean;
  /** VyOS inbound-interface name (free input with actual interface names offered as suggestions). */
  inboundInterface: string;
  /** Existing inbound-interface group: preserved verbatim, never edited through the name input. */
  inboundInterfaceGroup: string;
  /** Existing lossless conditions preserved on edit/copy (the form does not rewrite them). */
  connectionState: string[];
  limitRate: string;
  limitBurst: string;
  icmpType: string;
  icmpCode: string;
  icmpTypeName: string;
}

const EMPTY_DRAFT: RuleDraftState = {
  chain: 'forward',
  family: 'ipv4',
  description: '',
  action: 'accept',
  protocol: 'any',
  source: '',
  sourcePort: '',
  destination: '',
  destinationPort: '',
  sourceGroup: '',
  destinationGroup: '',
  sourcePortGroup: '',
  destinationPortGroup: '',
  log: false,
  inboundInterface: '',
  inboundInterfaceGroup: '',
  connectionState: [],
  limitRate: '',
  limitBurst: '',
  icmpType: '',
  icmpCode: '',
  icmpTypeName: '',
};

const ADVANCED_FIELDS = ['sourceGroup', 'destinationGroup', 'sourcePort', 'sourcePortGroup', 'destinationPortGroup'] as const;
const ADVANCED_IPV6_FIELDS = ['sourcePort'] as const;

function advancedFieldCount(draft: RuleDraftState): number {
  const fields: readonly (typeof ADVANCED_FIELDS)[number][] = draft.family === 'ipv6' ? ADVANCED_IPV6_FIELDS : ADVANCED_FIELDS;
  return fields.filter((key) => Boolean(draft[key])).length;
}

function defaultActionTone(value: string): string {
  return value === 'drop' ? 'danger' : value === 'reject' ? 'warning' : 'success';
}

function defaultActionLabel(value: string): string {
  return value === 'drop' ? '默认丢弃' : value === 'reject' ? '默认拒绝' : value === 'accept' ? '默认允许' : value;
}

function defaultActionShort(value: string): string {
  return value === 'drop' ? '丢弃' : value === 'reject' ? '拒绝' : value === 'accept' ? '允许' : value;
}

/**
 * A rule is locked when the backend marks it read-only, lists attributes that
 * cannot be rebuilt losslessly, or its family/protocol/groups are outside the
 * writable subset for the active family. Legacy/demo records carry none of the
 * family or lock fields and stay editable as IPv4 rules.
 */
function ruleIsLocked(rule: FirewallRule, family: FirewallFamily): boolean {
  if (rule.readOnly === true) return true;
  if (Array.isArray(rule.unsupported) && rule.unsupported.length > 0) return true;
  const ruleFamily = normalizeRuleFamily(rule.family);
  if (ruleFamily === 'invalid' || ruleFamily !== family) return true;
  if (family === 'ipv6' && ruleUsesGroups(rule)) return true;
  const protocol = typeof rule.protocol === 'string' ? rule.protocol.trim() : '';
  if (protocol && !WRITABLE_RULE_PROTOCOLS[family].includes(protocol)) return true;
  return false;
}

function ruleLockReason(rule: FirewallRule, family: FirewallFamily): string {
  const reason = typeof rule.readOnlyReason === 'string' ? rule.readOnlyReason.trim() : '';
  if (reason) return reason;
  const ruleFamily = normalizeRuleFamily(rule.family);
  if (ruleFamily === 'invalid') return '规则地址族不受支持，已锁定。';
  if (ruleFamily !== family) return `规则属于 ${ruleFamily === 'ipv6' ? 'IPv6' : 'IPv4'}，与当前视图不一致，已锁定。`;
  if (family === 'ipv6' && ruleUsesGroups(rule)) return 'IPv6 规则暂不支持对象组或接口组，已锁定。';
  const protocol = typeof rule.protocol === 'string' ? rule.protocol.trim() : '';
  if (protocol && !WRITABLE_RULE_PROTOCOLS[family].includes(protocol)) return `协议 ${protocol} 不受支持，已锁定。`;
  const codes = Array.isArray(rule.unsupported) ? rule.unsupported : [];
  if (codes.length > 0) return `含不支持的条件（${codes.join('、')}），已锁定。`;
  if (rule.readOnly === true) return '该规则含不支持的条件，已锁定编辑。';
  return '';
}

function connectionStatesOf(rule: FirewallRule): string[] {
  return Array.isArray(rule.connectionState) ? rule.connectionState.filter((item): item is string => typeof item === 'string' && item.length > 0) : [];
}

function icmpConditionParts(rule: { icmpType?: string | null; icmpCode?: string | null; icmpTypeName?: string | null }): string[] {
  const parts: string[] = [];
  if (rule.icmpTypeName) parts.push(`type-name ${rule.icmpTypeName}`);
  if (rule.icmpType) parts.push(`type ${rule.icmpType}`);
  if (rule.icmpCode) parts.push(`code ${rule.icmpCode}`);
  return parts;
}

/** Key conditions shown in the delete confirmation so a real rule is never removed by mistake. */
function ruleConditionEntries(rule: FirewallRule): { label: string; value: string }[] {
  const entries: { label: string; value: string }[] = [];
  if (rule.inboundInterface) entries.push({ label: '入站接口', value: rule.inboundInterface });
  if (rule.inboundInterfaceGroup) entries.push({ label: '入站接口组', value: `@${rule.inboundInterfaceGroup}` });
  if (rule.source) entries.push({ label: '源地址', value: rule.source });
  if (rule.sourceGroup) entries.push({ label: '源对象', value: `@${rule.sourceGroup.name}` });
  if (rule.sourcePort) entries.push({ label: '源端口', value: rule.sourcePort });
  if (rule.sourcePortGroup) entries.push({ label: '源端口对象', value: `@${rule.sourcePortGroup.name}` });
  if (rule.destination) entries.push({ label: '目的地址', value: rule.destination });
  if (rule.destinationGroup) entries.push({ label: '目的对象', value: `@${rule.destinationGroup.name}` });
  if (rule.protocol) entries.push({ label: '协议', value: protocolDisplay(rule.protocol) });
  if (rule.destinationPort) entries.push({ label: '目的端口', value: rule.destinationPort });
  if (rule.destinationPortGroup) entries.push({ label: '目的端口对象', value: `@${rule.destinationPortGroup.name}` });
  const states = connectionStatesOf(rule);
  if (states.length > 0) entries.push({ label: '连接状态', value: states.join(', ') });
  if (rule.limitRate) {
    entries.push({ label: '限速', value: `${rule.limitRate}${rule.limitBurst !== null && rule.limitBurst !== undefined ? ` · burst ${rule.limitBurst}` : ''}` });
  }
  const icmp = icmpConditionParts(rule);
  if (icmp.length > 0) entries.push({ label: icmpLabel(rule.protocol), value: icmp.join(' · ') });
  entries.push({ label: '记录日志', value: rule.log ? '开启' : '关闭' });
  return entries;
}

function MatchConditions({ rule }: { rule: FirewallRule }) {
  const chips: { label: string; value: string }[] = [];
  if (rule.inboundInterface) chips.push({ label: '入站接口', value: rule.inboundInterface });
  if (rule.inboundInterfaceGroup) chips.push({ label: '入站接口组', value: `@${rule.inboundInterfaceGroup}` });
  if (rule.source) chips.push({ label: '源', value: rule.source });
  if (rule.sourceGroup) chips.push({ label: '源对象', value: `@${rule.sourceGroup.name}` });
  if (rule.sourcePort) chips.push({ label: '源端口', value: rule.sourcePort });
  if (rule.sourcePortGroup) chips.push({ label: '源端口对象', value: `@${rule.sourcePortGroup.name}` });
  if (rule.destination) chips.push({ label: '目的', value: rule.destination });
  if (rule.destinationGroup) chips.push({ label: '目的对象', value: `@${rule.destinationGroup.name}` });
  if (rule.protocol) {
    const protocolLabel = protocolDisplay(rule.protocol);
    chips.push({ label: '协议', value: rule.destinationPort ? `${protocolLabel} :${rule.destinationPort}` : protocolLabel });
  }
  if (rule.destinationPortGroup) chips.push({ label: '目的端口对象', value: `@${rule.destinationPortGroup.name}` });
  if (!rule.protocol && rule.destinationPort) chips.push({ label: '目的端口', value: rule.destinationPort });
  const states = connectionStatesOf(rule);
  if (states.length > 0) chips.push({ label: '连接状态', value: states.join(', ') });
  if (rule.limitRate) {
    chips.push({
      label: '限速',
      value: `${rule.limitRate}${rule.limitBurst !== null && rule.limitBurst !== undefined ? ` · burst ${rule.limitBurst}` : ''}`,
    });
  }
  const icmp = icmpConditionParts(rule);
  if (icmp.length > 0) chips.push({ label: icmpLabel(rule.protocol), value: icmp.join(' · ') });
  return (
    <div className="match-list">
      {chips.length === 0 ? (
        <span className="match-any">任意来源 · 任意目标 · 任意协议</span>
      ) : (
        chips.map((chip, index) => (
          <span key={`${chip.label}-${chip.value}-${index}`} className="match-chip">
            <span>{chip.label}</span>
            <code className="mono">{chip.value}</code>
          </span>
        ))
      )}
    </div>
  );
}

export function FirewallPage() {
  useDocumentTitle('防火墙');
  const { user } = useAuth();
  const changes = useChanges();
  const toast = useToast();
  const [searchParams, setSearchParams] = useSearchParams();
  const rawChain = searchParams.get('chain');
  const activeChain: FirewallChain = rawChain === 'input' || rawChain === 'output' ? rawChain : 'forward';
  const highlightParam = searchParams.get('highlight');
  const highlightId = highlightParam && /^\d+$/.test(highlightParam) ? Number(highlightParam) : null;
  const { data, error, loading, refreshing, refetch } = useApi<FirewallData>('/firewall', { refreshMs: 20000 });
  const editable = canWrite(user?.role);
  const [modalOpen, setModalOpen] = useState(false);
  const [draft, setDraft] = useState<RuleDraftState>(EMPTY_DRAFT);
  const [editTarget, setEditTarget] = useState<{ chain: FirewallChain; family: FirewallFamily; id: number; description: string } | null>(null);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [toggling, setToggling] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<{ chain: FirewallChain; family: FirewallFamily; rule: FirewallRule } | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [defaultBusy, setDefaultBusy] = useState(false);
  const [rawFamily, setRawFamily] = useState<FirewallFamily>('ipv4');
  // Actual interfaces for the inbound-interface suggestions; failure never blocks free input.
  const interfacesApi = useApi<InterfaceInfo[]>('/interfaces', { refreshMs: modalOpen ? 30000 : undefined });
  const interfaceOptions = useMemo(
    () => Array.from(new Set((interfacesApi.data ?? []).map((iface) => iface.name).filter(Boolean))).sort(),
    [interfacesApi.data],
  );

  const hasIPv6Model = useMemo(
    () => CHAINS.some((item) => Boolean(data?.chains[item]?.ipv6)),
    [data],
  );
  // Demo and legacy servers carry no IPv6 chain: always stay on the IPv4 view.
  const activeFamily: FirewallFamily = hasIPv6Model ? rawFamily : 'ipv4';

  useEffect(() => {
    if (highlightId === null || !data) return;
    const timer = window.setTimeout(() => {
      document.querySelector('[data-rule-highlight="true"]')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }, 180);
    return () => window.clearTimeout(timer);
  }, [highlightId, data, activeChain, activeFamily]);

  const setChain = (next: FirewallChain) => {
    const params = new URLSearchParams(searchParams);
    params.set('chain', next);
    params.delete('highlight');
    setSearchParams(params, { replace: true });
  };

  const totals = useMemo(() => {
    const chains = data?.chains;
    const ipv4 = { rules: 0, logRules: 0, locked: 0 };
    const ipv6 = { rules: 0, logRules: 0, locked: 0 };
    if (chains) {
      for (const chainName of CHAINS) {
        const state = chains[chainName];
        for (const rule of state.rules) {
          ipv4.rules += 1;
          if (rule.enabled && rule.log) ipv4.logRules += 1;
          if (ruleIsLocked(rule, 'ipv4')) ipv4.locked += 1;
        }
        const v6Rules = state.ipv6 && Array.isArray(state.ipv6.rules) ? state.ipv6.rules : [];
        for (const rule of v6Rules) {
          ipv6.rules += 1;
          if (rule.enabled && rule.log) ipv6.logRules += 1;
          if (ruleIsLocked(rule, 'ipv6')) ipv6.locked += 1;
        }
      }
    }
    return { ipv4, ipv6 };
  }, [data]);
  const activeTotals = activeFamily === 'ipv6' ? totals.ipv6 : totals.ipv4;
  // Legacy Node servers use strict draft schemas without a family field: only live models send it.
  const familyPayload = (family: FirewallFamily): { family?: FirewallFamily } => (hasIPv6Model ? { family } : {});

  const aliases = data?.aliases ?? [];
  const hostAliases = aliases.filter((alias) => alias.type !== 'port');
  const portAliases = aliases.filter((alias) => alias.type === 'port');

  const chain = data?.chains[activeChain];
  const ipv6Chain = chain?.ipv6 ?? null;
  const rules = activeFamily === 'ipv6' ? (ipv6Chain?.rules ?? []) : (chain?.rules ?? []);
  const currentDefaultAction = activeFamily === 'ipv6' ? (ipv6Chain?.defaultAction ?? 'accept') : (chain?.defaultAction ?? 'accept');

  const openModal = () => {
    setEditTarget(null);
    setDraft({ ...EMPTY_DRAFT, chain: activeChain, family: activeFamily });
    setAdvancedOpen(false);
    setFormError(null);
    setModalOpen(true);
  };

  const openFromRule = (rule: FirewallRule, editing: boolean) => {
    const family = activeFamily;
    if (ruleIsLocked(rule, family)) return;
    setEditTarget(editing ? { chain: activeChain, family, id: rule.id, description: rule.description } : null);
    const nextDraft: RuleDraftState = {
      chain: activeChain,
      family,
      description: editing ? rule.description : `${rule.description}（副本）`.slice(0, 60),
      action: rule.action,
      protocol: ruleProtocolForDraft(rule, family),
      source: rule.source ?? '',
      sourcePort: rule.sourcePort ?? '',
      destination: rule.destination ?? '',
      destinationPort: rule.destinationPort ?? '',
      // IPv6 has no object/inbound-interface group support in this phase: never carry stale group names.
      sourceGroup: family === 'ipv4' ? rule.sourceGroup?.name ?? '' : '',
      destinationGroup: family === 'ipv4' ? rule.destinationGroup?.name ?? '' : '',
      sourcePortGroup: family === 'ipv4' ? rule.sourcePortGroup?.name ?? '' : '',
      destinationPortGroup: family === 'ipv4' ? rule.destinationPortGroup?.name ?? '' : '',
      log: rule.log,
      inboundInterface: rule.inboundInterface ?? '',
      inboundInterfaceGroup: family === 'ipv4' ? rule.inboundInterfaceGroup ?? '' : '',
      // Lossless conditions are carried over verbatim so edit/copy never silently drops them.
      connectionState: connectionStatesOf(rule),
      limitRate: rule.limitRate ?? '',
      limitBurst: rule.limitBurst === null || rule.limitBurst === undefined ? '' : String(rule.limitBurst),
      icmpType: rule.icmpType ?? '',
      icmpCode: rule.icmpCode ?? '',
      icmpTypeName: rule.icmpTypeName ?? '',
    };
    setDraft(nextDraft);
    // Only existing rules auto-expand; populated copies start collapsed but show the set-field count.
    setAdvancedOpen(editing && advancedFieldCount(nextDraft) > 0);
    setFormError(null);
    setModalOpen(true);
  };

  const updateDraft = <K extends keyof RuleDraftState>(key: K, value: RuleDraftState[K]) => {
    setDraft((prev) => {
      const next = { ...prev, [key]: value };
      if (key === 'protocol') {
        const nextProtocol = String(value);
        if (!isPortProtocol(nextProtocol)) {
          next.destinationPort = '';
          next.sourcePort = '';
          next.destinationPortGroup = '';
          next.sourcePortGroup = '';
        }
        if (!isIcmpProtocol(nextProtocol)) {
          // icmp type/code only apply to ICMP/ICMPv6; the backend rejects them otherwise.
          next.icmpType = '';
          next.icmpCode = '';
          next.icmpTypeName = '';
        }
      }
      return next;
    });
  };

  const portEnabled = isPortProtocol(draft.protocol);
  const advancedCount = advancedFieldCount(draft);

  const preservedEntries: string[] = [];
  if (draft.family === 'ipv4' && draft.inboundInterfaceGroup) preservedEntries.push(`入站接口组 @${draft.inboundInterfaceGroup}`);
  if (draft.connectionState.length > 0) preservedEntries.push(`连接状态 ${draft.connectionState.join(', ')}`);
  if (draft.limitRate) preservedEntries.push(`限速 ${draft.limitRate}${draft.limitBurst ? ` · burst ${draft.limitBurst}` : ''}`);
  if (isIcmpProtocol(draft.protocol)) {
    const icmp = icmpConditionParts({ icmpType: draft.icmpType, icmpCode: draft.icmpCode, icmpTypeName: draft.icmpTypeName });
    if (icmp.length > 0) preservedEntries.push(`${icmpLabel(draft.protocol)} ${icmp.join(' · ')}`);
  }

  const resolveAlias = (name: string, allowed: FirewallAlias['type'][]): FirewallAliasRef | null => {
    if (!name) return null;
    const alias = aliases.find((item) => item.name === name);
    if (!alias || !allowed.includes(alias.type)) return null;
    return { type: alias.type, name: alias.name };
  };

  const handleAdd = async (event: FormEvent) => {
    event.preventDefault();
    if (!editable) return;
    if (!draft.description.trim()) {
      setFormError('请填写规则名称。');
      return;
    }
    const inboundGroup = draft.family === 'ipv4' ? draft.inboundInterfaceGroup : '';
    const inboundName = draft.inboundInterface.trim();
    if (!inboundGroup && inboundName && !/^[A-Za-z][A-Za-z0-9_.-]*$/.test(inboundName)) {
      setFormError('接口名需以字母开头，可含字母、数字、_ . -。');
      return;
    }
    setSaving(true);
    setFormError(null);
    try {
      const fields: FirewallRuleDraft = {
        chain: draft.chain,
        ...familyPayload(draft.family),
        description: draft.description.trim(),
        action: draft.action,
        protocol: draft.protocol,
        source: draft.source.trim() || undefined,
        sourcePort: portEnabled ? draft.sourcePort.trim() || undefined : undefined,
        destination: draft.destination.trim() || undefined,
        destinationPort: portEnabled ? draft.destinationPort.trim() || undefined : undefined,
        // IPv6 rejects object references in this phase, so group keys are omitted entirely.
        ...(draft.family === 'ipv4'
          ? {
              sourceGroup: resolveAlias(draft.sourceGroup, ['address', 'network', 'mac']),
              destinationGroup: resolveAlias(draft.destinationGroup, ['address', 'network', 'mac']),
              sourcePortGroup: portEnabled ? resolveAlias(draft.sourcePortGroup, ['port']) : null,
              destinationPortGroup: portEnabled ? resolveAlias(draft.destinationPortGroup, ['port']) : null,
            }
          : {}),
        log: draft.log,
      };
      // Lossless conditions are only sent when set. An edit is a full replacement, so omitting a
      // field still clears it on the Go backend, while legacy Node servers (which reject unknown
      // draft keys) keep working for classic IPv4 rules created without these conditions.
      if (!inboundGroup && inboundName) fields.inboundInterface = inboundName;
      if (inboundGroup) fields.inboundInterfaceGroup = inboundGroup;
      if (draft.connectionState.length > 0) fields.connectionState = draft.connectionState;
      if (draft.limitRate) fields.limitRate = draft.limitRate;
      if (draft.limitRate && draft.limitBurst.trim() !== '' && Number.isFinite(Number(draft.limitBurst))) {
        fields.limitBurst = Number(draft.limitBurst);
      }
      if (isIcmpProtocol(draft.protocol)) {
        if (draft.icmpType) fields.icmpType = draft.icmpType;
        if (draft.icmpCode) fields.icmpCode = draft.icmpCode;
        if (draft.icmpTypeName) fields.icmpTypeName = draft.icmpTypeName;
      }
      const change = await changes.stage(editTarget ? { type: 'firewall.rule.edit', payload: { ...fields, id: editTarget.id } } : { type: 'firewall.rule.add', payload: fields });
      toast.info(`“${change.title}”已暂存，请在页面底部应用。`, '已加入变更队列');
      setModalOpen(false);
      setEditTarget(null);
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleDefaultAction = async (next: 'accept' | 'drop') => {
    const current = activeFamily === 'ipv6' ? (ipv6Chain?.defaultAction ?? 'accept') : chain?.defaultAction;
    if (!editable || !current || current === next) return;
    setDefaultBusy(true);
    try {
      const change = await changes.stage({
        type: 'firewall.chain.default.set',
        payload: { chain: activeChain, defaultAction: next, ...familyPayload(activeFamily) },
      });
      toast.info(`“${change.title}”已暂存，请在页面底部应用。`, '已加入变更队列');
    } catch (err) {
      toast.error(errorMessage(err), '无法暂存默认动作');
    } finally {
      setDefaultBusy(false);
    }
  };

  const handleToggle = async (targetChain: FirewallChain, family: FirewallFamily, rule: FirewallRule, enabled: boolean) => {
    if (!editable || ruleIsLocked(rule, family)) return;
    const key = `${targetChain}-${family}-${rule.id}`;
    setToggling(key);
    try {
      const change = await changes.stage({
        type: 'firewall.rule.toggle',
        payload: { chain: targetChain, id: rule.id, enabled, ...familyPayload(family) },
      });
      toast.info(`“${change.title}”已暂存，请在页面底部应用。`, '已加入变更队列');
    } catch (err) {
      toast.error(errorMessage(err), '无法暂存更改');
    } finally {
      setToggling(null);
    }
  };

  const [swapping, setSwapping] = useState<string | null>(null);

  const handleSwap = async (first: FirewallRule, second: FirewallRule) => {
    if (!editable || ruleIsLocked(first, activeFamily) || ruleIsLocked(second, activeFamily)) return;
    const key = `${first.id}-${second.id}`;
    setSwapping(key);
    try {
      const change = await changes.stage({
        type: 'firewall.rule.swap',
        payload: { chain: activeChain, family: activeFamily, firstId: first.id, secondId: second.id },
      });
      toast.info(`“${change.title}”已暂存，请在页面底部应用。`, '已加入变更队列');
    } catch (err) {
      toast.error(errorMessage(err), '无法调整规则顺序');
    } finally {
      setSwapping(null);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget || ruleIsLocked(deleteTarget.rule, deleteTarget.family)) return;
    setDeleting(true);
    try {
      const change = await changes.stage({
        type: 'firewall.rule.delete',
        payload: { chain: deleteTarget.chain, id: deleteTarget.rule.id, ...familyPayload(deleteTarget.family) },
      });
      toast.info(`“${change.title}”已暂存，请在页面底部应用。`, '已加入变更队列');
      setDeleteTarget(null);
    } catch (err) {
      toast.error(errorMessage(err), '无法暂存删除');
    } finally {
      setDeleting(false);
    }
  };

  const actionableNotices = (data?.notices ?? []).filter((notice) => /未展示|无效|锁定|无法|不支持|失败|不可用/.test(notice));

  return (
    <div className="page firewall-page">
      <PageHeader
        title="防火墙"
        description="管理转发、入站与出站过滤规则"
        actions={
          <>
            <Link to="/firewall/objects" className="btn btn-secondary">
              <Boxes size={15} /> 对象库 <span className="badge tone-neutral">{aliases.length}</span>
            </Link>
            <button type="button" className="btn btn-secondary" onClick={refetch} disabled={refreshing}>
              <RefreshCw size={15} className={refreshing ? 'spin' : undefined} />
              刷新
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={openModal}
              disabled={!editable || loading}
              title={!editable ? '只读访客无法新建规则' : activeFamily === 'ipv6' ? '新建 IPv6 规则' : undefined}
            >
              <Plus size={16} />
              {activeFamily === 'ipv6' ? '新建 IPv6 规则' : '新建规则'}
            </button>
          </>
        }
      />

      {actionableNotices.map((notice) => <Notice key={notice} tone="warning" compact>{notice}</Notice>)}
      {loading && !data && <LoadingState label="正在加载防火墙规则…" rows={5} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <>
          <section className="fw-summary" aria-label="防火墙汇总">
            {CHAINS.map((item) => (
              <Fragment key={`count-${item}`}>
                <span className="fw-summary-item">
                  <span>{CHAIN_META[item].summary}</span>
                  <strong>
                    {formatCount(activeFamily === 'ipv6' ? (data.chains[item].ipv6?.rules?.length ?? 0) : data.chains[item].rules.length)}
                  </strong>
                </span>
                <span className="fw-summary-sep" aria-hidden="true">·</span>
              </Fragment>
            ))}
            <span className="fw-summary-item">
              <span>日志规则</span>
              <strong>{formatCount(activeTotals.logRules)}</strong>
            </span>
            <span className="fw-summary-sep" aria-hidden="true">·</span>
            <span className="fw-summary-item">
              <span>默认动作</span>
              <span className="fw-summary-defaults">
                {CHAINS.map((item) => `${CHAIN_META[item].summary}${defaultActionShort(activeFamily === 'ipv6' ? (data.chains[item].ipv6?.defaultAction ?? 'accept') : data.chains[item].defaultAction)}`).join(' / ')}
              </span>
            </span>
            {hasIPv6Model && (
              <>
                <span className="fw-summary-sep" aria-hidden="true">·</span>
                <span className="fw-summary-item">
                  <span>已锁定</span>
                  <strong title="含不支持条件、不可编辑的规则数">{formatCount(activeTotals.locked)}</strong>
                </span>
                <span className="fw-summary-sep" aria-hidden="true">·</span>
                <span className="fw-summary-item">
                  <span>IPv6 规则</span>
                  <strong>{formatCount(totals.ipv6.rules)}</strong>
                </span>
              </>
            )}
          </section>

          <section className="card firewall-card">
            <div className="fw-toolbar">
              <div className="fw-toolbar-switchers">
                <Segmented
                  ariaLabel="防火墙规则链"
                  value={activeChain}
                  onChange={setChain}
                  options={CHAINS.map((item) => ({
                    value: item,
                    label: CHAIN_META[item].label,
                    count: activeFamily === 'ipv6' ? (data.chains[item].ipv6?.rules?.length ?? 0) : data.chains[item].rules.length,
                  }))}
                />
                {hasIPv6Model && (
                  <Segmented
                    ariaLabel="防火墙地址族视图"
                    value={activeFamily}
                    onChange={setRawFamily}
                    options={[
                      { value: 'ipv4', label: 'IPv4', count: totals.ipv4.rules },
                      { value: 'ipv6', label: 'IPv6', count: totals.ipv6.rules },
                    ]}
                  />
                )}
              </div>
              <div className="fw-default">
                <span>当前链默认动作</span>
                <Badge tone={defaultActionTone(currentDefaultAction)} dot>{defaultActionLabel(currentDefaultAction)}</Badge>
                {editable && (
                  <select
                    className="select fw-default-select"
                    aria-label={activeFamily === 'ipv6' ? `设置 IPv6 ${CHAIN_META[activeChain].label}链默认动作` : `设置${CHAIN_META[activeChain].label}链默认动作`}
                    value={currentDefaultAction === 'accept' ? 'accept' : 'drop'}
                    onChange={(event) => void handleDefaultAction(event.target.value as 'accept' | 'drop')}
                    disabled={defaultBusy || Boolean(changes.state?.staged.length) || Boolean(changes.state?.pendingConfirm)}
                    title="修改默认动作需暂存后应用"
                  >
                    <option value="drop">设为默认丢弃</option>
                    <option value="accept">设为默认允许</option>
                  </select>
                )}
              </div>
            </div>
            {hasIPv6Model && activeTotals.locked > 0 && (
              <div className="fw-locked-hint">
                <Lock size={12} aria-hidden="true" />
                <span>{formatCount(activeTotals.locked)} 条规则含不支持条件，已锁定。</span>
              </div>
            )}

            {data.stateful && (
              <div className="fw-chain-info">
                <div className="fw-stateful">
                  <span>连接跟踪</span>
                  <em>已建立 <strong>{formatCount(data.stateful.established)}</strong></em>
                  <em>相关 <strong>{formatCount(data.stateful.related)}</strong></em>
                  <em>无效 <strong>{formatCount(data.stateful.invalid)}</strong></em>
                </div>
              </div>
            )}

            {rules.length === 0 ? (
              activeFamily === 'ipv6' ? (
                <EmptyState
                  compact
                  icon={ShieldCheck}
                  title={ipv6Chain?.configured ? `IPv6 ${CHAIN_META[activeChain].label}链暂无规则` : `未配置 IPv6 ${CHAIN_META[activeChain].label}过滤链`}
                  description={`未命中任何规则时执行「${defaultActionLabel(currentDefaultAction)}」。`}
                  action={editable ? <button type="button" className="btn btn-primary" onClick={openModal}><Plus size={15} />新建 IPv6 规则</button> : undefined}
                />
              ) : (
                <EmptyState
                  compact
                  icon={ShieldCheck}
                  title={`${CHAIN_META[activeChain].label}链暂无规则`}
                  description={`未命中任何规则时执行「${defaultActionLabel(currentDefaultAction)}」。`}
                  action={editable ? <button type="button" className="btn btn-primary" onClick={openModal}><Plus size={15} />新建第一条规则</button> : undefined}
                />
              )
            ) : (
              <div className="table-wrap fw-table-wrap">
                <table className="data-table fw-table">
                  <thead>
                    <tr>
                      <th style={{ width: 62 }}>编号</th>
                      <th style={{ width: 66 }}>启用</th>
                      <th>规则名称</th>
                      <th>匹配条件</th>
                      <th style={{ width: 88 }}>动作</th>
                      <th style={{ width: 140 }}>命中 / 流量</th>
                      <th style={{ width: 56 }}>日志</th>
                      <th style={{ width: 58, textAlign: 'right' }}>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rules.map((rule) => {
                      const actionMeta = FIREWALL_ACTION_META[rule.action] ?? { label: rule.action, tone: 'neutral' };
                      const key = `${activeChain}-${activeFamily}-${rule.id}`;
                      const highlighted = highlightId === rule.id;
                      const locked = ruleIsLocked(rule, activeFamily);
                      const lockReason = locked ? ruleLockReason(rule, activeFamily) : '';
                      const unsupportedCodes = Array.isArray(rule.unsupported) ? rule.unsupported : [];
                      return (
                        <tr
                          key={key}
                          data-rule-highlight={highlighted ? 'true' : undefined}
                          data-rule-locked={locked ? 'true' : undefined}
                          className={cx('fw-rule-row', !rule.enabled && 'row-muted', highlighted && 'row-highlight', locked && 'fw-rule-locked', `fw-action-${rule.action}`)}
                        >
                          <td>
                            <span className="rule-number fw-rule-number">#{rule.id}</span>
                          </td>
                          <td>
                            <Switch
                              checked={rule.enabled}
                              onChange={(next) => void handleToggle(activeChain, activeFamily, rule, next)}
                              disabled={!editable || locked || toggling === key}
                              loading={toggling === key}
                              label={`${rule.enabled ? '禁用' : '启用'}防火墙规则 #${rule.id} ${rule.description}`}
                              title={locked ? `已锁定，无法启停：${lockReason}` : undefined}
                            />
                          </td>
                          <td>
                            <div className="fw-rule-name">
                              <strong>{rule.description}</strong>
                              <div className="fw-rule-tags">
                                {activeFamily === 'ipv6' && <Badge tone="neutral">IPv6</Badge>}
                                {rule.managedBy === 'client' && <Badge tone="violet">终端隔离</Badge>}
                                {rule.managedBy === 'security' && <Badge tone="orange">安全封禁</Badge>}
                                {!rule.enabled && <Badge tone="neutral">已停用</Badge>}
                                {locked && (
                                  <span className="fw-lock-tag" title={lockReason || '该规则已锁定'}>
                                    <Lock size={11} aria-hidden="true" /> 已锁定
                                  </span>
                                )}
                                {rule.lastHitAt && <span className="fw-last-hit">最近命中 {formatTime(rule.lastHitAt, true)}</span>}
                              </div>
                              {locked && lockReason && (
                                <span className="fw-lock-note">
                                  <Lock size={11} aria-hidden="true" />
                                  <span>{lockReason}</span>
                                </span>
                              )}
                              {unsupportedCodes.length > 0 && (
                                <span className="fw-unsupported-codes">
                                  不支持的条件：{unsupportedCodes.map((code) => <code key={code} className="mono">{code}</code>)}
                                </span>
                              )}
                            </div>
                          </td>
                          <td><MatchConditions rule={rule} /></td>
                          <td>
                            <span className={`fw-action-badge fw-action-${rule.action}`}>
                              {rule.action === 'accept' ? <CheckCircle2 size={13} /> : rule.action === 'drop' ? <ShieldBan size={13} /> : <ShieldAlert size={13} />}
                              {actionMeta.label}
                            </span>
                          </td>
                          <td>
                            <div className="hit-cell">
                              <strong>{rule.hits === null ? '未知' : `${formatCount(rule.hits)} 次`}</strong>
                              <span>{rule.bytes === null ? '流量未知' : formatBytes(rule.bytes)}</span>
                            </div>
                          </td>
                          <td>
                            <span className={cx('log-indicator', rule.log && 'is-on')} title={rule.log ? '命中此规则时记录日志' : '未开启日志'}>
                              <FileText size={15} />
                              <span className="sr-only">{rule.log ? '已开启日志' : '未开启日志'}</span>
                            </span>
                          </td>
                          <td>
                            <div className="row-actions">
                              {(() => {
                                const canMoveThis = editable && !locked && !rule.managedBy;
                                const idx = rules.findIndex((r) => r.id === rule.id);
                                const prevRule = idx > 0 ? rules.slice(0, idx).reverse().find((r) => !ruleIsLocked(r, activeFamily) && !r.managedBy) : undefined;
                                const nextRule = idx >= 0 ? rules.slice(idx + 1).find((r) => !ruleIsLocked(r, activeFamily) && !r.managedBy) : undefined;
                                return (
                                  <>
                                    <button
                                      type="button"
                                      className="icon-btn"
                                      title={prevRule ? `上移优先级（与 #${prevRule.id} 交换）` : '已位于最高可调优先级'}
                                      aria-label={`上移防火墙规则 #${rule.id}`}
                                      onClick={() => prevRule && void handleSwap(prevRule, rule)}
                                      disabled={!canMoveThis || !prevRule || swapping !== null}
                                    >
                                      <ArrowUp size={14} />
                                    </button>
                                    <button
                                      type="button"
                                      className="icon-btn"
                                      title={nextRule ? `下移优先级（与 #${nextRule.id} 交换）` : '已位于最低可调优先级'}
                                      aria-label={`下移防火墙规则 #${rule.id}`}
                                      onClick={() => nextRule && void handleSwap(rule, nextRule)}
                                      disabled={!canMoveThis || !nextRule || swapping !== null}
                                    >
                                      <ArrowDown size={14} />
                                    </button>
                                  </>
                                );
                              })()}
                              <button
                                type="button"
                                className="icon-btn"
                                title={locked ? `已锁定，无法编辑：${lockReason}` : rule.managedBy ? '托管规则请先在对应页面解除' : editable ? '编辑规则' : '只读访客无法编辑'}
                                aria-label={`编辑防火墙规则 #${rule.id} ${rule.description}`}
                                onClick={() => openFromRule(rule, true)}
                                disabled={!editable || Boolean(rule.managedBy) || locked}
                              >
                                <Pencil size={15} />
                              </button>
                              <button
                                type="button"
                                className="icon-btn"
                                title={locked ? '已锁定，无法复制' : editable ? '复制规则' : '只读访客无法复制'}
                                aria-label={`复制防火墙规则 #${rule.id} ${rule.description}`}
                                onClick={() => openFromRule(rule, false)}
                                disabled={!editable || locked}
                              >
                                <Copy size={15} />
                              </button>
                              <button
                                type="button"
                                className="icon-btn danger-hover"
                                title={locked ? `已锁定，无法删除：${lockReason}` : editable ? '删除规则' : '只读访客无法删除'}
                                aria-label={`删除防火墙规则 #${rule.id} ${rule.description}`}
                                onClick={() => setDeleteTarget({ chain: activeChain, family: activeFamily, rule })}
                                disabled={!editable || locked}
                              >
                                <Trash2 size={15} />
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}

          </section>
        </>
      )}

      <Modal
        open={modalOpen}
        onClose={() => { if (!saving) setModalOpen(false); }}
        title={editTarget
          ? `编辑${draft.family === 'ipv6' ? ' IPv6' : ''}防火墙规则 #${editTarget.id}`
          : draft.family === 'ipv6' ? '新建 IPv6 防火墙规则' : '新建防火墙规则'}
        subtitle={editTarget
          ? `保存后将整条替换该 ${draft.family === 'ipv6' ? 'IPv6' : 'IPv4'} 规则；已有入站接口、限速、连接状态等条件会原样保留。`
          : `新规则写入 ${draft.family === 'ipv6' ? 'IPv6' : 'IPv4'}。`}
        icon={editTarget ? <Pencil size={20} /> : <ShieldCheck size={20} />}
        size="lg"
        closeDisabled={saving}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setModalOpen(false)} disabled={saving}>取消</button>
            <button type="submit" form="firewall-add-form" className="btn btn-primary" disabled={saving}>
              {saving ? <Spinner size={15} /> : editTarget ? <Pencil size={15} /> : <Plus size={15} />}
              {editTarget ? '暂存修改' : '暂存更改'}
            </button>
          </>
        }
      >
        <form id="firewall-add-form" className="form-stack fw-rule-form" onSubmit={handleAdd}>
          <div className="form-grid form-grid-3">
            <label className="field">
              <span className="field-label">所属链 <em>*</em></span>
              <select className="select" value={draft.chain} onChange={(event) => updateDraft('chain', event.target.value as FirewallChain)} disabled={saving || Boolean(editTarget)}>
                {CHAINS.map((item) => <option key={item} value={item}>{CHAIN_META[item].label}（{CHAIN_META[item].short}）</option>)}
              </select>
            </label>
            <label className="field">
              <span className="field-label">动作 <em>*</em></span>
              <select className="select" value={draft.action} onChange={(event) => updateDraft('action', event.target.value as FirewallAction)} disabled={saving}>
                <option value="accept">允许（accept）</option>
                <option value="drop">丢弃（drop，不回复）</option>
                <option value="reject">拒绝（reject，返回拒绝响应）</option>
              </select>
            </label>
            <label className="field">
              <span className="field-label">协议 <em>*</em></span>
              <select className="select" value={draft.protocol} onChange={(event) => updateDraft('protocol', event.target.value as RuleDraftState['protocol'])} disabled={saving}>
                {DRAFT_PROTOCOLS[draft.family].map((option) => (
                  <option key={option.value} value={option.value}>{option.label}</option>
                ))}
              </select>
            </label>
          </div>

          <label className="field">
            <span className="field-label">规则名称 <em>*</em></span>
            <input className="input" value={draft.description} onChange={(event) => updateDraft('description', event.target.value)} placeholder="例如：禁止访客访问办公网管理端口" maxLength={60} data-autofocus disabled={saving} />
          </label>

          <label className="field">
            <span className="field-label">入站接口 <em className="fw-optional">可选</em></span>
            <input
              className="input mono"
              list="fw-inbound-interface-options"
              value={draft.inboundInterface}
              onChange={(event) => updateDraft('inboundInterface', event.target.value)}
              placeholder="例如 br0、eth3、pppoe1（留空不限）"
              maxLength={64}
              spellCheck={false}
              autoComplete="off"
              disabled={saving || (draft.family === 'ipv4' && Boolean(draft.inboundInterfaceGroup))}
            />
            <datalist id="fw-inbound-interface-options">
              {interfaceOptions.map((name) => <option key={name} value={name} />)}
            </datalist>
            <span className="field-hint">
              {draft.family === 'ipv4' && draft.inboundInterfaceGroup
                ? `使用入站接口组 @${draft.inboundInterfaceGroup}，将原样保留。`
                : '仅匹配从该接口进入的流量，留空不限。'}
            </span>
          </label>

          <div className="form-grid">
            <label className="field">
              <span className="field-label">源地址</span>
              <input
                className="input mono"
                value={draft.source}
                onChange={(event) => updateDraft('source', event.target.value)}
                placeholder={draft.family === 'ipv6' ? '2001:db8::/32 或 fd2d:b:25b1::1' : '10.20.30.0/24 或 203.0.113.10'}
                spellCheck={false}
                disabled={saving}
              />
            </label>
            <label className="field">
              <span className="field-label">目的地址</span>
              <input
                className="input mono"
                value={draft.destination}
                onChange={(event) => updateDraft('destination', event.target.value)}
                placeholder={draft.family === 'ipv6' ? '2001:db8::1 或 fd2d:b:25b1::/64' : '10.10.10.0/24 或 172.16.30.10'}
                spellCheck={false}
                disabled={saving}
              />
            </label>
          </div>

          <div className="form-grid">
            <label className="field">
              <span className="field-label">目的端口</span>
              <input className="input mono" value={draft.destinationPort} onChange={(event) => updateDraft('destinationPort', event.target.value)} placeholder={portEnabled ? '例如 443 或 80,443,8000-8080' : '仅 TCP / UDP 支持端口'} spellCheck={false} disabled={!portEnabled || saving} />
            </label>
            <div className="fw-log-field">
              <div className="fw-log-toggle">
                <span className="field-label">记录日志</span>
                <Switch checked={draft.log} onChange={(next) => updateDraft('log', next)} disabled={saving} label="记录规则命中日志" />
              </div>
            </div>
          </div>

          {preservedEntries.length > 0 && (
            <div className="fw-preserved" role="note">
              <Lock size={13} aria-hidden="true" />
              <div>
                <strong>{editTarget ? '将原样保留的已有条件' : '将随副本保留的条件'}</strong>
                <span>{preservedEntries.join('；')}。这些条件将原样提交。</span>
              </div>
            </div>
          )}

          {formError && <Notice tone="danger" compact>{formError}</Notice>}

          <details
            className="fw-advanced"
            open={advancedOpen}
            onToggle={(event) => setAdvancedOpen(event.currentTarget.open)}
          >
            <summary className="fw-advanced-toggle">
              <ChevronRight size={14} className="fw-advanced-chevron" aria-hidden="true" />
              <span>{draft.family === 'ipv6' ? '高级匹配' : '高级匹配与对象引用'}</span>
              {advancedCount > 0 && <span className="fw-advanced-count">已设 {advancedCount} 项</span>}
            </summary>
            <div className="fw-advanced-grid">
              {draft.family === 'ipv4' && (
                <>
                  <label className="field fw-adv-src">
                    <span className="field-label">来源对象</span>
                    <select className="select" value={draft.sourceGroup} onChange={(event) => updateDraft('sourceGroup', event.target.value)} disabled={saving}>
                      <option value="">不引用来源对象</option>
                      {hostAliases.map((alias) => <option key={alias.name} value={alias.name}>@{alias.name} · {alias.description || alias.type}</option>)}
                    </select>
                  </label>
                  <label className="field fw-adv-dst">
                    <span className="field-label">目的对象</span>
                    <select className="select" value={draft.destinationGroup} onChange={(event) => updateDraft('destinationGroup', event.target.value)} disabled={saving}>
                      <option value="">不引用目的对象</option>
                      {hostAliases.map((alias) => <option key={alias.name} value={alias.name}>@{alias.name} · {alias.description || alias.type}</option>)}
                    </select>
                  </label>
                  <label className="field fw-adv-dportobj">
                    <span className="field-label">目的端口对象</span>
                    <select className="select" value={draft.destinationPortGroup} onChange={(event) => updateDraft('destinationPortGroup', event.target.value)} disabled={!portEnabled || saving}>
                      <option value="">不引用端口对象</option>
                      {portAliases.map((alias) => <option key={alias.name} value={alias.name}>@{alias.name} · {alias.members.join(', ').slice(0, 46)}</option>)}
                    </select>
                  </label>
                  <label className="field fw-adv-sportobj">
                    <span className="field-label">源端口对象</span>
                    <select className="select" value={draft.sourcePortGroup} onChange={(event) => updateDraft('sourcePortGroup', event.target.value)} disabled={!portEnabled || saving}>
                      <option value="">不引用源端口对象</option>
                      {portAliases.map((alias) => <option key={alias.name} value={alias.name}>@{alias.name} · {alias.description || '端口对象'}</option>)}
                    </select>
                  </label>
                </>
              )}
              <label className="field fw-adv-sport">
                <span className="field-label">源端口</span>
                <input className="input mono" value={draft.sourcePort} onChange={(event) => updateDraft('sourcePort', event.target.value)} placeholder={portEnabled ? '通常留空' : '仅 TCP / UDP 支持端口'} spellCheck={false} disabled={!portEnabled || saving} />
              </label>
            </div>
          </details>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title={deleteTarget?.family === 'ipv6' ? '暂存删除 IPv6 防火墙规则？' : '暂存删除防火墙规则？'}
        description={
          deleteTarget ? (
            <>将从 <strong>{CHAIN_META[deleteTarget.chain].label}链（{deleteTarget.family === 'ipv6' ? 'IPv6' : 'IPv4'}）</strong> 删除规则 <strong>#{deleteTarget.rule.id} {deleteTarget.rule.description}</strong>。删除会先暂存，应用前现有策略继续生效。</>
          ) : undefined
        }
        confirmLabel="暂存删除"
        busy={deleting}
        onClose={() => { if (!deleting) setDeleteTarget(null); }}
        onConfirm={() => void handleDelete()}
      >
        {deleteTarget && (
          <div className="fw-confirm-detail">
            <div className="fw-confirm-head">
              <Badge tone={defaultActionTone(deleteTarget.rule.action) === 'danger' ? 'danger' : deleteTarget.rule.action === 'accept' ? 'success' : 'warning'}>
                {FIREWALL_ACTION_META[deleteTarget.rule.action]?.label ?? deleteTarget.rule.action}
              </Badge>
              <span>规则 #{deleteTarget.rule.id}</span>
              <span>·</span>
              <span>{deleteTarget.rule.enabled ? '当前启用' : '当前已停用'}</span>
            </div>
            <p className="fw-confirm-label">请确认该规则的关键条件：</p>
            <dl className="fw-confirm-conditions">
              {ruleConditionEntries(deleteTarget.rule).map((entry) => (
                <div key={entry.label}>
                  <dt>{entry.label}</dt>
                  <dd className="mono">{entry.value}</dd>
                </div>
              ))}
            </dl>
            {(deleteTarget.rule.managedBy === 'security' || deleteTarget.rule.managedBy === 'client') && (
              <Notice tone="warning" compact>
                该规则由{deleteTarget.rule.managedBy === 'security' ? '安全封禁' : '终端隔离'}创建，单独删除可能导致状态不一致；建议在对应页面解除。
              </Notice>
            )}
          </div>
        )}
      </ConfirmDialog>
    </div>
  );
}
