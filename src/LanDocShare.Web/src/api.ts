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
  /**
   * 第十轮 B-5：匿名（非 Owner、未登录）访问 `/api/v2/session` 时服务端只保证返回
   * `requiresLogin` / `viewerName` / `serverVersion` / `strictStaticIpOnly` 四个字段，
   * 其余字段（ownerName / fence / libraries / account / viewerIp / denialReason …）可能缺失。
   * 因此除下面四个字段外全部按可选处理，使用处必须给默认值。
   */
  serverVersion?: string;
  requiresLogin?: boolean;
  viewerName?: string;
  strictStaticIpOnly?: boolean;
  /** 旧字段名；新服务端用 serverVersion，两者取其一即可 */
  version?: string;
  isOwnerWorkbench?: boolean;
  isAuthorized?: boolean;
  viewerIp?: string;
  authMethod?: string;
  denialReason?: string;
  ownerName?: string;
  primaryLibraryName?: string;
  totalDocs?: number;
  building?: boolean;
  /** 浏览器配对码机制已下线（2026-11-29） */
  pairingRetired?: boolean;
  pairingRequiresHttps?: boolean;
  pairingProtocol?: string;
  account?: AccountState | null;
  fence?: FenceStatus | null;
  /** 新服务端可能随 session 下发库列表；前端目前只使用 /api/v2/admin/dashboard 的 libraries */
  libraries?: unknown[] | null;
}

/** 从 session 取版本号的兼容写法：优先 serverVersion，其次旧字段 version。 */
export function sessionVersion(sess: SessionInfo | null | undefined): string {
  return sess?.serverVersion || sess?.version || '';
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
  /** 当前 Markdown 目录是否由系统探测自动填入（换库时允许被清空/重探） */
  mountedMarkdownDirAutoFilled?: boolean;
  /** "Auto" | "Manual" | ""（历史未知） */
  mountedMarkdownDirSource?: string;
  /** v1.3.2 #7：自建库 Markdown 副本保存目录；空 = 沿用 dataDir/md（老库兼容） */
  sourceMarkdownOutputDir?: string;
  /** v1.3.3：用户选定的存储总目录（如 D:\我的知识库），仅用于界面展示与回填；实际生效的是 dataDir */
  storageRootDir?: string;
  enabled: boolean;
  scope: 'Department' | 'LocalOnly';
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
  /** 这个库最近一次「一轮处理结束」的时刻（Unix 毫秒）。卡片「立即更新」点完后，界面等的就是它变新。 */
  scanDoneTick?: number;
  /** 最近一次扫描/挂载同步的结果："ok" | "failed" | "cancelled" | "partial"，空 = 还没跑过。 */
  lastScanOutcome?: string;
  /** 与 lastScanOutcome 配套的可读原因（失败时直接展示）。 */
  lastScanMessage?: string;
  /** v1.3.2：已忽略（持久跳过直到显式恢复）的失败文档数 */
  ignoredFailedDocs?: number;
}

/** v1.3.2：scan-one 的受理结果——"running"（已开始）或 "queued"（已在其它库后面排队） */
export interface ScanOneResult {
  ok: boolean;
  taskId?: string;
  state?: 'running' | 'queued';
  error?: string;
}

export interface FailureRow {
  relPath: string;
  sourcePath: string;
  reason: string;
  attempts: number;
  lastTry: string;
  sourceMissing: boolean;
  /** v1.3.2 #4：结构化诊断（出错阶段 / 原因码 / 组件与 HRESULT），老库可能为空 */
  stage?: string;
  reasonCode?: string;
  engineInfo?: string;
}

export interface DashboardLibraryItem {
  profile: LibraryProfile;
  progress: LibraryProgress;
  mountNote: string;
  primaryDbPath: string;
  markdownRootDir: string;
  failures: FailureRow[];
  /** v1.3.3：自建库每个源文件夹是否还在盘上（已更名/移动 → exists=false，界面标「目录不存在」并给「重新定位…」） */
  sourceFolderStatuses?: { path: string; exists: boolean }[];
  /** v1.3.3：已失效的源文件夹列表（= sourceFolderStatuses 里 exists=false 的那些） */
  missingSourceFolders?: string[];
  /** v1.3.2：已忽略（持久跳过直到显式恢复）的失败文档清单，与活跃失败分开 */
  ignoredFailures?: FailureRow[];
  ignoredFailedDocs?: number;
}

export interface LibrarySharingSummary {
  /** 已配置且启用的部门共享库数（暂停/围栏锁定时仍保留真实配置数） */
  deptSharedConfigured: number;
  /** 实际对外共享中的库数（暂停 / 围栏锁定 → 0） */
  deptSharedActive: number;
  /** 已配置且启用的「仅本机自用」库数 */
  localOnlyCount: number;
  /** 已停用库数 */
  disabledCount: number;
  /** 已启用但打不开 / 索引异常的库数 */
  unavailableCount: number;
  /** 对外共享是否已被暂停（含围栏锁定） */
  sharingPaused: boolean;
  /** 已配置库总数（部门共享 + 仅本机自用 + 停用 + 不可用） */
  totalConfigured: number;
}

export interface SharingHealthNodeInfo {
  key: string;
  deviceId: string;
  ownerName: string;
  libName: string;
  reachability: string;
  consecutiveFailures: number;
  lastProbeError: string;
  lastProbeAt: string;
  lastProbeLatencyMs?: number;
  isCurrentDevice?: boolean;
}

export interface SharingHealthInfo {
  status: 'ok' | 'degraded' | 'blocked' | string;
  crossLibraryPaused: boolean;
  reasonCode: string;
  message: string;
  affectedNodes: SharingHealthNodeInfo[];
  checkedAt?: string;
}

export interface FirewallDiagnosisInfo {
  platformSupported: boolean;
  listeningPort: number;
  activeIp: string;
  executablePath: string;
  allowedCidrs: string[];
  networkCategory: string;
  blockingRuleNames: string[];
  allowRuleNames: string[];
  hasBlockingRule: boolean;
  hasAllowRule: boolean;
  repairCommand: string;
  diagnosticNote: string;
  firewallProfilesEnabled?: string;
  inboundReady?: boolean;
}

export interface SharingPreflightResult {
  checked: boolean;
  ok: boolean;
  reason: string;
  probeAttempted?: boolean;
  probeReachable?: boolean;
  diagnosis?: FirewallDiagnosisInfo | null;
  sharingHealth?: SharingHealthInfo | null;
}

export interface AdminDashboard {
  version: string;
  listeningPort: number;
  shareUrl: string;
  shareUsesHttps: boolean;
  mcpUrl: string;
  localMcpUrl: string;
  /** v1.3.2 #10：部门共享 / 仅本机自用 / 停用 / 不可用的统一口径（旧服务端无此字段） */
  sharingSummary?: LibrarySharingSummary;
  /** v1.3.9：中心对本设备双向共享可达性的实时判定 */
  sharingHealth?: SharingHealthInfo;
  config: {
    ownerName: string;
    department: string;
    port: number;
    paused: boolean;
    defaultScope: 'Department' | 'LocalOnly';
    strictStaticIpOnly: boolean;
    allowIntranetHttpPairing?: boolean;
    registryUrl: string;
    backupRegistryUrls?: string[];
    enableLanDiscovery: boolean;
    enableHubServer: boolean;
    hubPort: number;
    hubRosterPublic: boolean;
    hubPackageZipPath: string;
    hubCertPath?: string;
    hubCertPassword?: string;
    ocrScannedPdfs: boolean;
    idleOnlyHeavyConversion: boolean;
    acrobatToolDir: string;
    /** v1.3.2 #4：大文件转换上限（分类型可配，普通成员作为本机库主也可修改） */
    maxPdfTextMb?: number;
    maxPdfOcrMb?: number;
    maxOfficeDocMb?: number;
    maxLegacyOfficeMb?: number;
    maxPlainTextMb?: number;
    maxFlatOpcMillionChars?: number;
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

export interface SharedLibraryItem {
  id: string;
  name: string;
  docCount: number;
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
  /** v1.3.2 起的多库名公告（';' 分隔）；老中心可能没有 */
  libNames?: string;
  /** v1.3.7：分库明细（id / name / docCount）；老中心与未升级节点为 undefined */
  sharedLibraries?: SharedLibraryItem[];
}

/** 一座具体共享库的界面行（docCount 为 null 表示对方客户端未升级、分库篇数未知）。 */
export interface NodeSharedLibRow {
  id: string;
  name: string;
  docCount: number | null;
}

/**
 * v1.3.7：把一个节点拆成「各座部门共享库」的明细。
 *
 * - 本机节点且传入了 dashboard.libraries → 以本机配置为准（暂停即空），
 *   只取 enabled && scope==='Department' 的库，绝不把「仅本机自用」混进对外口径。
 * - 远端节点优先用 sharedLibraries（v1.3.7+）；没有则按 libNames 兼容老客户端：
 *   多个名字但分库篇数未知 → 每项 docCount 置 null（界面显「待升级」），主行仍显示总篇数。
 */
export function resolveNodeSharedLibraries(
  lib: DiscoveredLib,
  selfLibraries?: DashboardLibraryItem[],
  paused?: boolean,
): NodeSharedLibRow[] {
  if (lib.isSelf && selfLibraries) {
    if (paused) return [];
    return selfLibraries
      .filter((item) => item.profile.enabled && item.profile.scope === 'Department')
      .map((item) => ({
        id: item.profile.id,
        name: (item.profile.name || '').trim() || '我的资料库',
        docCount: Math.max(0, item.progress.visibleDocs || 0),
      }));
  }

  const total = Math.max(0, lib.docCount || 0);
  if (lib.sharedLibraries && lib.sharedLibraries.length > 0) {
    return lib.sharedLibraries.map((s) => ({
      id: s.id || s.name,
      name: s.name,
      docCount: Math.max(0, s.docCount || 0),
    }));
  }

  const names = Array.from(
    new Set(
      (lib.libNames || '')
        .split(';')
        .map((n) => n.trim())
        .filter(Boolean),
    ),
  );
  if (names.length > 1) {
    // 老版本多库客户端：知道有几个库，但不知道每座库的篇数
    return names.map((name, i) => ({ id: `${lib.key}:${i}`, name, docCount: null }));
  }
  if (names.length === 1) {
    return [{ id: lib.key, name: names[0], docCount: total }];
  }
  if ((lib.libName || '').trim()) {
    return [{ id: lib.key, name: lib.libName.trim(), docCount: total }];
  }
  return [];
}

/** v1.3.7：单个节点实际对外共享的库数（用于「N 个在线库」这类计数，避免硬写 1）。 */
export function countNodeSharedLibs(
  lib: DiscoveredLib,
  selfLibraries?: DashboardLibraryItem[],
  paused?: boolean,
): number {
  const rows = resolveNodeSharedLibraries(lib, selfLibraries, paused);
  return rows.length > 0 ? rows.length : 1;
}

export function getEffectiveShareScope(profile: LibraryProfile, dashboard: AdminDashboard): 'Department' | 'LocalOnly' {
  const { config } = dashboard;
  const fence = dashboard.fence;
  if (!profile.enabled || config.paused || !fence?.isAllowedToShare ||
      profile.scope === 'LocalOnly') return 'LocalOnly';
  return 'Department';
}

/** v1.3.2 #10：左上面板与共享页统一使用的一份「库共享口径」文本。*/
export interface SharingSummaryView {
  /** 一行主文本，如「部门共享 1 库 · 仅本机自用 2 库」（已包含停用/异常库的附加说明） */
  summary: string;
  /** 状态标签：部门共享中 / 仅本机自用 / 共享状态待确认 等 */
  status: string;
  /** 副说明；正常态下为空 */
  detail: string;
  /** 是否真的在对外共享 */
  sharingActive: boolean;
  /** 附加说明（停用库 / 不可用库），没有则为空数组 */
  extras: string[];
}

/**
 * v1.3.2 #10：把 dashboard 汇总成统一口径。
 * 左右两处必须都调它，不得各自再数一遍（以前左上角按界面可见库算、共享页按 profile 算，对不上）。
 * 旧服务端没有 sharingSummary 时按 profile 现算一份，口径与后端一致（暂停/围栏一律记 0 个对外）。
 */
export function buildSharingSummary(dashboard: AdminDashboard, dashboardStale: boolean): SharingSummaryView {
  const fenceOk = dashboard.fence?.isAllowedToShare ?? false;
  const paused = dashboard.config.paused ?? false;
  const s = dashboard.sharingSummary;

  // 兜底口径（老服务端）：与后端 GetLibrarySharingSummary 保持同样算法
  const configured = dashboard.libraries ?? [];
  const deptConfigured = s?.deptSharedConfigured ?? configured.filter((x) => x.profile.enabled && x.profile.scope === 'Department').length;
  const localOnly = s?.localOnlyCount ?? configured.filter((x) => x.profile.enabled && x.profile.scope === 'LocalOnly').length;
  const disabled = s?.disabledCount ?? configured.filter((x) => !x.profile.enabled).length;
  const unavailable = s?.unavailableCount ?? 0;
  const pausedNow = s?.sharingPaused ?? (paused || !fenceOk);
  const active = s?.deptSharedActive ?? (pausedNow ? 0 : deptConfigured);

  const parts = [`部门共享 ${deptConfigured} 库`, `仅本机自用 ${localOnly} 库`];
  const extras: string[] = [];
  if (disabled > 0) extras.push(`已停用 ${disabled} 库`);
  if (unavailable > 0) extras.push(`不可用 ${unavailable} 库`);

  let status: string;
  let detail = '';
  let sharingActive = false;
  if (dashboardStale) {
    status = '共享状态待确认';
    detail = '连接暂时中断，以下为上次获取的设置。';
    sharingActive = active > 0;
  } else if (!fenceOk) {
    status = '仅本机自用';
    detail = '内网围栏已锁定（对外 0 库）';
  } else if (paused) {
    status = '仅本机自用';
    detail = '对外共享已暂停（对外 0 库）';
  } else if (active > 0 && dashboard.sharingHealth?.crossLibraryPaused) {
    status = '共享连接异常';
    detail = '其他同事持续无法访问本机资料库（已暂停跨库）';
    sharingActive = false;
  } else if (active > 0) {
    status = '部门共享中';
    const members = dashboard.departmentSync?.memberCount ?? 0;
    detail = members > 0 ? `中心名单全员（${members} 人）可查` : '中心名单全员可查';
    sharingActive = true;
  } else if (configured.length === 0) {
    status = '仅本机自用';
    detail = '尚未创建知识库';
  } else {
    status = '仅本机自用';
    detail = '当前资料库仅自己可见';
  }

  return {
    summary: parts.join(' · '),
    status,
    detail,
    sharingActive,
    extras,
  };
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
  /**
   * 服务端错误响应里的其它结构化字段（如登录接口的 `needsActivationCode`、`currentIp`），
   * 供调用方按字段判断，而不是靠错误文案关键字。
   */
  constructor(message: string, readonly field?: string, readonly extra?: Record<string, unknown>) {
    super(message);
  }

  get<T = unknown>(key: string): T | undefined {
    return this.extra?.[key] as T | undefined;
  }
}

/**
 * P3-5：只有「相对同源路径」才附带管理员令牌。
 * 否则一个 `href="//evil.example"` 或绝对 URL 的 fetch 就能把本机令牌送到外部主机上。
 * 判定：以单个 `/` 开头且不是协议相对的 `//`（也不再接受 `\` 变体）。
 */
function isSameOriginRelativePath(path: string): boolean {
  if (typeof path !== 'string') return false;
  if (!path.startsWith('/')) return false;
  if (path.startsWith('//') || path.startsWith('/\\')) return false;
  return true;
}

export async function apiFetch<T = any>(path: string, options?: RequestInit): Promise<T> {
  const headers = new Headers(options?.headers || {});
  headers.set('Accept', 'application/json');
  if (ADMIN_TOKEN && isSameOriginRelativePath(path)) {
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
    throw new ApiError(
      data?.error || data?.message || `请求失败 (HTTP ${resp.status})`,
      data?.field,
      data && typeof data === 'object' ? (data as Record<string, unknown>) : undefined,
    );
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

/**
 * 服务端在命中词两侧加 `<<` / `>>`（LibraryIndex.cs `hlRegex.Replace(slice, m => $"<<{m.Value}>>")`）。
 * 复审第十轮 F-16：文档正文里偶然出现的 `<<` / `>>`（如 `vector<vector<int>>`、`a << b`、heredoc）
 * 没有被转义。这里不再用「遇到 << 就开始高亮、遇到 >> 就结束」的开关式切分，而是只把
 * **成对且形态像命中词** 的 `<<词>>` 当作高亮（同一行内、≤ 80 字、中间不含 `<`/`>`），其余分隔符
 * 按字面原样输出。输出始终是纯文本节点（React 转义），不会把正文中任何内容渲染成高亮以外的东西。
 * 彻底解决需要服务端把正文里的 `<<`/`>>` 转义或改用私有区字符做标记（见交接事项）。
 */
const SNIPPET_HL = /<<([^<>\r\n]{1,80})>>/g;

export function renderSnippetParts(raw: string): { text: string; highlight: boolean }[] {
  const cleaned = String(raw || '').replace(/(^|\s)#{1,6}\s+/g, ' ').trim();
  const out: { text: string; highlight: boolean }[] = [];
  let last = 0;
  for (const m of cleaned.matchAll(SNIPPET_HL)) {
    const idx = m.index ?? 0;
    if (idx > last) out.push({ text: cleaned.slice(last, idx), highlight: false });
    out.push({ text: m[1], highlight: true });
    last = idx + m[0].length;
  }
  if (last < cleaned.length) out.push({ text: cleaned.slice(last), highlight: false });
  return out;
}
