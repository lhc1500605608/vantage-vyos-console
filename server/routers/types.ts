import type {
  ClientData,
  DhcpData,
  FirewallData,
  NatData,
  OperatingMode,
  OverviewData,
  RouteData,
  SearchResults,
  SecurityData,
  SystemData,
  WireGuardData,
} from '../../shared/types';
import type { PreparedChange, StoredChange } from '../changes/types';

export interface RouterService {
  readonly mode: OperatingMode;
  getRouterName(): string;
  getOverview(range: '1h' | '24h'): Promise<OverviewData>;
  getInterfaces(): Promise<OverviewData['interfaces']>;
  getRoutes(): Promise<RouteData>;
  getFirewall(): Promise<FirewallData>;
  getNat(): Promise<NatData>;
  getClients(): Promise<ClientData>;
  getDhcp(): Promise<DhcpData>;
  getWireGuard(): Promise<WireGuardData>;
  getSecurity(): Promise<SecurityData>;
  getSystem(): Promise<SystemData>;
  getConfigText(): Promise<string>;
  getSearch(query: string): Promise<SearchResults>;
  prepareChange(input: unknown): Promise<PreparedChange>;
  applyChange(change: StoredChange): Promise<{ snapshot?: string }>;
  confirmChange(change: StoredChange): Promise<{ warnings?: string[] }>;
  revertChange(change: StoredChange, snapshot: string | null): Promise<void>;
  resolveEvent(id: string, resolved: boolean): Promise<void>;
}
