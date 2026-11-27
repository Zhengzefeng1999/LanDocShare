export interface FenceStatus {
  isAllowedToShare: boolean;
  connectionKind: string;
  activeIp: string;
  adapterName: string;
  reason: string;
  checkedAt: string;
}

export interface AccountState {
  requiresLogin: boolean;
  loggedIn: boolean;
  username: string;
  department: string;
  role: 'Member' | 'Admin' | 'SuperAdmin';
  isAdmin: boolean;
  isSuperAdmin: boolean;
  verifiedIp: string;
  authMode: string;
  hubUrl: string;
}

export interface HubUserAccount {
  username: string;
  department: string;
  role: 'Member' | 'Admin' | 'SuperAdmin';
  staticIps: string[];
  boundDevices: BoundDevice[];
  enabled: boolean;
  lastLoginIp: string;
  lastLoginAt: string;
  updatedAtUnix?: number;
}

export interface PendingActivationCode {
  code: string;
  username: string;
  expiresAt: string;
}

export interface PendingActivationSummary {
  username: string;
  expiresAt: string;
}

export interface SessionInfo {
  version: string;
  isOwnerWorkbench: boolean;
  isAuthorized: boolean;
  viewerName: string;
  viewerIp: string;
  authMethod: string;
  denialReason: string;
  ownerName: string;
  primaryLibraryName: string;
  totalDocs: number;
  building: boolean;
  strictStaticIpOnly: boolean;
  pairingRequiresHttps: boolean;
  pairingProtocol?: string;
  account?: AccountState | null;
  fence: FenceStatus;
}

export interface BoundDevice {
  deviceId: string;
  deviceLabel: string;
  publicKeyPem: string;
  browserTokenHash: string;
  boundAt: string;
  lastIp: string;
  lastUsedAt: string;
}

export interface AuthorizedPeer {
  name: string;
  department: string;
  staticIps: string[];
  boundDevices: BoundDevice[];
  lastActiveIp: string;
  lastSeenAt: string;
}

export interface RosterEntry {
  name: string;
  ip: string;
  department: string;
}

export interface DepartmentSyncInfo {
  department: string;
  memberCount: number;
  rosterVersion: number;
  syncedAt: string;
}

export interface UpdateStatusInfo {
  currentVersion: string;
  latestVersion: string;
  hasUpdate: boolean;
  notes: string[];
  size: number;
  sha256: string;
  releasedAt: string;
  checkedAt: string;
  applying: boolean;
  error: string;
}

export interface LibraryProfile {
  id: string;
  name: string;
  mode: 'SourceFolders' | 'MountedIndex';
  dataDir: string;
  sourceFolders: string[];
  mountedIndexDbPath: string;
  mountedMarkdownDir: string;
  enabled: boolean;
  scope: 'People' | 'Department' | 'Lan' | 'LocalOnly';
  useCustomAccess: boolean;
  customAllowedPeers: AuthorizedPeer[];
}

export interface LibraryProgress {
  libraryId: string;
  phase: string;
  totalDocs: number;
  visibleDocs: number;
  convertedThisRun: number;
  pendingDocs: number;
  etaSeconds: number;
  failedDocs: number;
  goneDocs: number;
  withdrawnDocs: number;
  lastScanAt: string;
  currentFile: string;
  message: string;
}

export interface FailureRow {
  relPath: string;
  sourcePath: string;
  reason: string;
  attempts: number;
  lastTry: string;
  sourceMissing: boolean;
}

export interface DashboardLibraryItem {
  profile: LibraryProfile;
  progress: LibraryProgress;
  mountNote: string;
  primaryDbPath: string;
  markdownRootDir: string;
  failures: FailureRow[];
}

export interface AdminDashboard {
  version: string;
  listeningPort: number;
  shareUrl: string;
  shareUsesHttps: boolean;
  mcpUrl: string;
  localMcpUrl: string;
  config: {
    ownerName: string;
    department: string;
    port: number;
    paused: boolean;
    defaultScope: 'People' | 'Department' | 'Lan' | 'LocalOnly';
    strictStaticIpOnly: boolean;
    allowIntranetHttpPairing?: boolean;
    registryUrl: string;
    backupRegistryUrls?: string[];
    enableLanDiscovery: boolean;
    enableHubServer: boolean;
    hubPort: number;
    hubRosterPublic: boolean;
    hubPackageZipPath: string;
    ocrScannedPdfs: boolean;
    idleOnlyHeavyConversion: boolean;
    acrobatToolDir: string;
    fence: {
      enforceIntranetOnly: boolean;
      allowedIntranetCidrs: string[];
      deniedCidrs: string[];
      requireAnchorProbe: boolean;
    };
    allowedPeers: AuthorizedPeer[];
    addressBook: RosterEntry[];
  };
  fence: FenceStatus;
  registryStatus: string;
  activeHubPort: number | null;
  hubError: string;
  autostartEnabled: boolean;
  account?: AccountState;
  departmentSync?: DepartmentSyncInfo;
  update?: UpdateStatusInfo;
  environment: {
    hasOfficeOrWpsWriter: boolean;
    writerProvider: string;
    hasPowerPointOrWpp: boolean;
    pptProvider: string;
    hasAdobeAcrobat: boolean;
    hasDisguisePdfTool: boolean;
    hasWindowsNativeOcr: boolean;
    hasTesseractFallback: boolean;
    ocrDescription: string;
  };
  activePairingCodes: { code: string; peerName: string; expiresAt: string }[];
  libraries: DashboardLibraryItem[];
}

export interface DiscoveredLib {
  key: string;
  ownerName: string;
  libName: string;
  ip: string;
  port: number;
  docCount: number;
  version: string;
  lastSeen: string;
  ageSeconds: number;
  online: boolean;
  url: string;
  source: string;
  isSelf: boolean;
  directOnly?: boolean;
  department?: string;
  scope?: string;
}

export function getEffectiveShareScope(profile: LibraryProfile, dashboard: AdminDashboard): LibraryProfile['scope'] {
  const { config, fence } = dashboard;
  const isAdmin = dashboard.account?.isAdmin ?? true;
  if (!profile.enabled || config.paused || !fence.isAllowedToShare ||
      profile.scope === 'LocalOnly' || config.defaultScope === 'LocalOnly') return 'LocalOnly';
  if (isAdmin && config.defaultScope === 'Lan' && profile.scope === 'Lan' && !profile.useCustomAccess) return 'Lan';
  if (config.defaultScope === 'Department' && (profile.scope === 'Department' || profile.scope === 'Lan') && !profile.useCustomAccess) return 'Department';
  if (profile.scope === 'Department' && !profile.useCustomAccess) return 'Department';
  if (!isAdmin) return 'LocalOnly';
  return 'People';
}

function resolveAdminToken(): string {
  const params = new URLSearchParams(window.location.search);
  const fromQuery = params.get('admin_token');
  if (fromQuery) {
    sessionStorage.setItem('landoc_admin_token', fromQuery);
    // 清理地址栏中的敏感 token
    params.delete('admin_token');
    const cleanSearch = params.toString();
    const nextUrl = window.location.pathname + (cleanSearch ? `?${cleanSearch}` : '');
    window.history.replaceState({}, '', nextUrl);
    return fromQuery;
  }
  return sessionStorage.getItem('landoc_admin_token') || '';
}

const ADMIN_TOKEN = resolveAdminToken();

export class ApiError extends Error {
  constructor(message: string, readonly field?: string) {
    super(message);
  }
}

export async function apiFetch<T = any>(path: string, options?: RequestInit): Promise<T> {
  const headers = new Headers(options?.headers || {});
  headers.set('Accept', 'application/json');
  if (ADMIN_TOKEN) {
    headers.set('X-LanDoc-Admin', ADMIN_TOKEN);
  }
  if (options?.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const resp = await fetch(path, { ...options, headers });
  const text = await resp.text();
  let data: any = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    if (resp.ok) throw new ApiError('知识库服务返回了无法读取的响应');
    data = { error: text };
  }
  if (!resp.ok) {
    throw new ApiError(data?.error || data?.message || `请求失败 (HTTP ${resp.status})`, data?.field);
  }
  return data as T;
}

export async function downloadSkillZip(): Promise<void> {
  const headers = new Headers();
  if (ADMIN_TOKEN) headers.set('X-LanDoc-Admin', ADMIN_TOKEN);
  const resp = await fetch('/api/v2/admin/skill-package', { headers });
  if (!resp.ok) {
    let msg = `下载失败 (HTTP ${resp.status})`;
    try {
      const data = await resp.json();
      msg = data?.error || msg;
    } catch { }
    throw new ApiError(msg);
  }
  const blob = await resp.blob();
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement('a');
    a.href = url;
    a.download = 'lan-lib-search.zip';
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}

export async function pickNativePath(kind: 'folder' | 'db' | 'csv', title: string): Promise<string | null> {
  try {
    const res = await apiFetch<{ supported: boolean; path: string }>('/api/v2/admin/native-dialog', {
      method: 'POST',
      body: JSON.stringify({ kind, title }),
    });
    if (!res.supported) return null;
    return res.path || '';
  } catch {
    return null;
  }
}

export function renderSnippetParts(raw: string): { text: string; highlight: boolean }[] {
  const cleaned = String(raw || '').replace(/(^|\s)#{1,6}\s+/g, ' ').trim();
  const tokens = cleaned.split(/(<<|>>)/);
  const out: { text: string; highlight: boolean }[] = [];
  let inMark = false;
  for (const tok of tokens) {
    if (tok === '<<') {
      inMark = true;
    } else if (tok === '>>') {
      inMark = false;
    } else if (tok) {
      out.push({ text: tok, highlight: inMark });
    }
  }
  return out;
}
