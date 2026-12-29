import React, { useEffect, useRef, useState } from 'react';
import {
  Search,
  Folder,
  FileText,
  Table2,
  Globe,
  HardDrive,
  FolderOpen,
  ExternalLink,
  ChevronRight,
  ChevronDown,
  RotateCcw,
  Layers,
  KeyRound,
  Download,
  Users,
  Check,
  X
} from 'lucide-react';
import { apiFetch, DiscoveredLib, countNodeSharedLibs, downloadSkillZip, renderSnippetParts } from '../api';
import { TableDrawer } from './TableDrawer';

interface Props {
  isOwnerWorkbench: boolean;
  isAdmin?: boolean;
  userDepartment?: string;
  initialLibFilter?: string;
  initialOwnerFilter?: string;
  onNotify?: (msg: string) => void;
  /**
   * v1.3.2 #2：工作台会话级搜索态（由 App.tsx 持有）。
   * 存在即表示本次工作台会话已检索过；切页回来时用它恢复条件、结果与滚动位置。
   */
  session?: SearchWorkspaceSession;
  onSessionChange?: (session: SearchWorkspaceSession) => void;
  /** 跳转参数被消费后的回落（App.tsx 清掉 jumpOwnerFilter，避免下次切页又覆盖筛选） */
  onJumpConsumed?: () => void;
}

/** v1.3.2 #2：切页保活所需的会话态（条件 + 最近一次已完成结果 + 滚动位置）。 */
export interface SearchWorkspaceSession {
  mode: 'federated' | 'local';
  query: string;
  extFilter: string;
  strictAnd: boolean;
  field: 'all' | 'title';
  selectedOwners: string[];
  scrollTop: number;
  fedHits?: FederatedHit[];
  fedMeta?: FedMeta | null;
  localRows?: LocalFileRow[];
  localLabel?: string;
  curDir?: string;
  savedAt: number;
}

export interface FedMeta {
  queried: number;
  answered: number;
  elapsedMs: number;
  unreachable: string[];
  anyFallback?: boolean;
  strictUsed?: boolean;
  /** v1.3.2 #2：旧版节点被本机按标题二次过滤的名单 */
  titleModeUnsupported?: string[];
  /** v1.3.2 #11：本轮超时的库（可一键补查） */
  timedOutTargets?: { ownerName: string; libName: string; libKey: string }[];
  /** v1.3.2 #11 / v1.3.4 #4：本轮成功应答的库（脱敏 LibKey），补查合并时据此精确移除 unreachable */
  answeredLibKeys?: string[];
  /** v1.3.9：本设备因单向通信异常暂停跨库检索时为 true，本次仅返回本机结果 */
  crossLibraryPaused?: boolean;
  sharingHealthMessage?: string;
  /**
   * v1.3.4 #4：首轮检索条件的不可变快照。
   * 「仅补查超时库」必须用它、绝不能读用户随后改过的输入框——否则补查会用新词查旧库，
   * 结果与首轮不可比（而且会静默改写用户的检索记录）。
   */
  round?: {
    query: string;
    strictAnd: boolean;
    extFilter: string;
    searchField: 'all' | 'title';
    selectedOwners: string[];
  };
}

interface OwnerGroup {
  ownerName: string;
  department: string;
  isSelf: boolean;
  online: boolean;
  libCount: number;
  totalDocs: number;
}

interface LocalFileRow {
  path: string;
  title: string;
  ext: string;
  size?: number;
  snippet?: string;
  snippets?: string[];
  table_count?: number;
  withdrawn?: boolean;
  lib_name?: string;
  lib_id?: string;
  raw_path?: string;
  doc_ref?: string;
}

interface FederatedHit {
  libOwner: string;
  libName: string;
  libKey: string;
  libId?: string;
  rawPath?: string;
  docRef?: string;
  isSelf: boolean;
  libDocCount: number;
  title: string;
  path: string;
  ext: string;
  snippet: string;
  snippets: string[];
  tableCount: number;
  normalizedRank: number;
  duplicateLocations: string[];
  duplicateSources?: {
    libOwner: string;
    libName: string;
    libKey: string;
    libId?: string;
    path: string;
    rawPath?: string;
    docRef?: string;
    tableCount: number;
  }[];
}

const EXT_FALLBACK_BADGE = 'bg-slate-100 text-slate-600 border-slate-200 dark:bg-zinc-800 dark:text-zinc-300';
// 复审第十轮 F-17：对端库返回 ext="constructor" / "__proto__" 时，普通对象查找会命中原型成员；
// 改用 Map，只认真正登记过的扩展名。
const EXT_COLORS = new Map<string, string>([
  ['docx', 'bg-blue-50 text-blue-700 border-blue-200 dark:bg-blue-950/50 dark:text-blue-300 dark:border-blue-800'],
  ['doc', 'bg-blue-50 text-blue-700 border-blue-200 dark:bg-blue-950/50 dark:text-blue-300 dark:border-blue-800'],
  ['wps', 'bg-indigo-50 text-indigo-700 border-indigo-200'],
  ['pdf', 'bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-950/50 dark:text-rose-300 dark:border-rose-800'],
  ['pptx', 'bg-amber-50 text-amber-700 border-amber-200 dark:bg-amber-950/50 dark:text-amber-300 dark:border-amber-800'],
  ['ppt', 'bg-amber-50 text-amber-700 border-amber-200'],
  ['md', 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/50 dark:text-emerald-300 dark:border-emerald-800'],
]);

function extBadgeClass(ext?: string): string {
  const key = String(ext || '').toLowerCase();
  return (key && EXT_COLORS.get(key)) || EXT_FALLBACK_BADGE;
}

function directHttpUrl(value?: string): string | undefined {
  if (!value) return undefined;
  try {
    const url = new URL(value);
    if (['http:', 'https:'].includes(url.protocol) && !url.username && !url.password) return url.href;
  } catch {
    return undefined;
  }
}

export const SearchWorkspace: React.FC<Props> = ({
  isOwnerWorkbench,
  isAdmin = true,
  userDepartment = '',
  initialLibFilter,
  initialOwnerFilter,
  onNotify,
  session,
  onSessionChange,
  onJumpConsumed,
}) => {
  const [mode, setMode] = useState<'federated' | 'local'>(session?.mode ?? (isOwnerWorkbench ? 'federated' : 'local'));
  const [query, setQuery] = useState(session?.query ?? '');
  const [extFilter, setExtFilter] = useState(session?.extFilter ?? '');
  const [strictAnd, setStrictAnd] = useState(session?.strictAnd ?? true);
  // v1.3.2 #2：全文 / 仅标题（默认全文，保持老行为）
  const [searchField, setSearchField] = useState<'all' | 'title'>(session?.field ?? 'all');
  const [selectedOwners, setSelectedOwners] = useState<string[]>(
    session?.selectedOwners ?? (initialOwnerFilter ? [initialOwnerFilter] : initialLibFilter ? [initialLibFilter] : [])
  );
  const [ownerPickerOpen, setOwnerPickerOpen] = useState(false);
  const [ownerSearch, setOwnerSearch] = useState('');
  const [ownerDeptFilter, setOwnerDeptFilter] = useState('');
  const [downloadingSkill, setDownloadingSkill] = useState(false);
  const [accessibleLibs, setAccessibleLibs] = useState<DiscoveredLib[]>([]);
  const [directoryUrl, setDirectoryUrl] = useState<string>();
  const pickerRef = useRef<HTMLDivElement | null>(null);

  // Federated state
  const [fedLoading, setFedLoading] = useState(false);
  const [fedHits, setFedHits] = useState<FederatedHit[]>(session?.fedHits ?? []);
  const [fedMeta, setFedMeta] = useState<FedMeta | null>(session?.fedMeta ?? null);
  // v1.3.2 #11：「仅补查超时库」正在跑（与首轮 loading 分开，避免把已有结果遮掉）
  const [retryingTimedOut, setRetryingTimedOut] = useState(false);
  /** 已补查过的库（每库至多补一次） */
  const retriedRef = useRef<Set<string>>(new Set());

  // Local browse/search state
  const [curDir, setCurDir] = useState(session?.curDir ?? '');
  const [treeNodes, setTreeNodes] = useState<{ name: string; count: number; path: string }[]>([]);
  const [subDirs, setSubDirs] = useState<{ name: string; count: number; path: string }[]>([]);
  const [localRows, setLocalRows] = useState<LocalFileRow[]>(session?.localRows ?? []);
  const [localLabel, setLocalLabel] = useState(session?.localLabel ?? '最近收录');
  const [localBusy, setLocalBusy] = useState(false);
  const scrollRestoredRef = useRef(false);
  /**
   * v1.3.2 #2：当前滚动位置的真值。
   * 不能直接读 window.scrollY——挂载瞬间它必然是 0，任何一次写会话都会把切页前保存的位置抹成 0
   *（实测过：滚到 1400 切走再切回来就永远回到顶部）。这里用 ref 记录，由滚动事件维护，
   * 初始值取会话里保存的位置，只有在「滚动恢复完成」之后才允许被滚动事件更新。
   */
  const scrollPosRef = useRef(session?.scrollTop ?? 0);
  const scrollRestoreDoneRef = useRef(false);
  /** 卸载时用的「最后状态 → 会话」提交函数（由下面的渲染体每轮刷新） */
  const commitSessionRef = useRef<((scrollTop: number) => void) | null>(null);

  // Drawer state
  const [drawer, setDrawer] = useState<{
    open: boolean;
    title: string;
    path: string;
    rawPath?: string;
    libId?: string;
    libKey?: string;
    docRef?: string;
  }>({
    open: false,
    title: '',
    path: '',
  });


  // 请求竞态防抖（快速切换目录或连续检索时取消旧请求，只允许最新请求更新状态）
  const localAbortRef = useRef<AbortController | null>(null);
  const localSeqRef = useRef(0);
  const fedAbortRef = useRef<AbortController | null>(null);
  const fedSeqRef = useRef(0);

  useEffect(() => {
    return () => {
      localAbortRef.current?.abort();
      fedAbortRef.current?.abort();
      // v1.3.2 #2：切页卸载时把最后的滚动位置交给工作台会话（否则回来只能落回顶部）。
      commitSessionRef.current?.(scrollPosRef.current);
    };
  }, []);

  const refreshAccessibleLibs = () => {
    apiFetch<{ libraries: DiscoveredLib[]; directoryUrl?: string }>('/api/v2/federated/libraries')
      .then((res) => {
        const libs = res.libraries || [];
        setAccessibleLibs(isOwnerWorkbench ? libs.filter((lib) => !lib.directOnly) : libs.filter((lib) => lib.directOnly));
        setDirectoryUrl(directHttpUrl(res.directoryUrl));
        // v1.3.2 #2：有会话态时尊重用户上次选的工作模式（否则切页回来会被默默踢回“本机知识库”）
        if (isOwnerWorkbench && libs.length <= 1 && !initialLibFilter && !initialOwnerFilter && !session) {
          setMode('local');
        }
      })
      .catch(() => setMode('local'));
  };

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (pickerRef.current && !pickerRef.current.contains(e.target as Node)) {
        setOwnerPickerOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, []);

  useEffect(() => {
    // v1.3.2 #2：仅当 App 明确下发了跳转参数（从共享页点某位同事）才覆盖筛选，并立即消费掉；
    // 普通切页（参数为空）绝不能把已恢复的会话筛选重置成空。
    const initTarget = initialOwnerFilter || initialLibFilter;
    if (initTarget) {
      setSelectedOwners([initTarget]);
      if (isOwnerWorkbench) setMode('federated');
      onJumpConsumed?.();
    }
    refreshAccessibleLibs();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialLibFilter, initialOwnerFilter, isOwnerWorkbench]);

  // v1.3.2 #2：把条件 + 最近一次已完成结果 + 滚动位置写给 App（工作台会话级）。
  // 只写「已完成」的结果（loading 中不写），避免把半成品带回下次挂载。
  const pushSession = () => {
    if (!onSessionChange) return;
    onSessionChange({
      mode,
      query,
      extFilter,
      strictAnd,
      field: searchField,
      selectedOwners,
      // 用 ref 而不是 window.scrollY：挂载后 / 恢复前读到的是 0，会把保存的位置抹掉
      scrollTop: scrollPosRef.current,
      fedHits,
      fedMeta,
      localRows,
      localLabel,
      curDir,
      savedAt: Date.now(),
    });
  };

  useEffect(() => {
    if (fedLoading || localBusy) return;
    pushSession();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mode, query, extFilter, strictAnd, searchField, selectedOwners, fedHits, fedMeta, localRows, localLabel, curDir, fedLoading, localBusy]);

  // 每轮渲染都把「用最新 state 组会话」的函数喂给卸载 effect，保证切页时带走的是最后一屏的状态。
  commitSessionRef.current = (scrollTop: number) => {
    if (!onSessionChange) return;
    onSessionChange({
      mode,
      query,
      extFilter,
      strictAnd,
      field: searchField,
      selectedOwners,
      scrollTop,
      fedHits,
      fedMeta,
      localRows,
      localLabel,
      curDir,
      savedAt: Date.now(),
    });
  };

  // 恢复滚动位置：只在首次挂载且带会话时做一次，之后用户自己滑（不再抢滚动条）。
  // 必须「等结果真的渲染出来」再滚：挂载瞬间列表还是空的，页面不够高，scrollTo 会被静默截断到 0。
  useEffect(() => {
    if (scrollRestoredRef.current) return;
    scrollRestoredRef.current = true;
    const top = session?.scrollTop ?? 0;
    if (top <= 0) { scrollRestoreDoneRef.current = true; return; }
    let frames = 0;
    const tryScroll = () => {
      frames += 1;
      const max = Math.max(0, document.documentElement.scrollHeight - window.innerHeight);
      if (max >= top || frames >= 60) {
        window.scrollTo({ top: Math.min(top, max), behavior: 'auto' });
        scrollRestoreDoneRef.current = true;
        return;
      }
      requestAnimationFrame(tryScroll);
    };
    requestAnimationFrame(tryScroll);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // 滚动位置追踪：恢复完成后才接管，用户后续滚动实时更新到 ref，切页时由卸载 effect 带走。
  useEffect(() => {
    const onScroll = () => {
      if (scrollRestoreDoneRef.current) scrollPosRef.current = window.scrollY;
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  const ownerGroups: OwnerGroup[] = React.useMemo(() => {
    const map = new Map<string, OwnerGroup>();
    for (const lib of accessibleLibs) {
      if (!lib.online) continue;
      const owner = (lib.ownerName || '未知同事').trim();
      const key = owner.toLowerCase();
      // v1.3.7：一位同事名下可能有多座部门共享库（分库明细由中心下发），不能再硬写 1
      const realLibCount = countNodeSharedLibs(lib);
      const existing = map.get(key);
      if (!existing) {
        map.set(key, {
          ownerName: owner,
          department: (lib.department || '').trim(),
          isSelf: !!lib.isSelf,
          online: true,
          libCount: realLibCount,
          totalDocs: lib.docCount || 0,
        });
      } else {
        existing.libCount += realLibCount;
        existing.totalDocs += lib.docCount || 0;
        if (!existing.department && lib.department) existing.department = lib.department.trim();
        if (lib.isSelf) existing.isSelf = true;
      }
    }
    return Array.from(map.values()).sort((a, b) => {
      if (a.isSelf !== b.isSelf) return a.isSelf ? -1 : 1;
      return a.ownerName.localeCompare(b.ownerName, 'zh-CN');
    });
  }, [accessibleLibs]);

  // v1.3.7：在线库总数 = 各在线节点的**真实共享库数**之和（本机 2 库时准确显示 2 而不是 1）
  const onlineLibCount = React.useMemo(
    () => accessibleLibs.reduce((sum, lib) => (lib.online ? sum + countNodeSharedLibs(lib) : sum), 0),
    [accessibleLibs],
  );

  const ownerDepartments = React.useMemo(() => {
    const set = new Set<string>();
    for (const g of ownerGroups) {
      if (g.department) set.add(g.department);
    }
    return Array.from(set).sort((a, b) => a.localeCompare(b, 'zh-CN'));
  }, [ownerGroups]);

  const handleDownloadSkill = async () => {
    setDownloadingSkill(true);
    try {
      await downloadSkillZip();
      onNotify?.('已下载 lan-lib-search.zip，解压放入 Agent 的 skills 目录即可跨库检索');
    } catch (err: any) {
      onNotify?.(err.message || '下载 AI Skill 压缩包失败');
    } finally {
      setDownloadingSkill(false);
    }
  };

  useEffect(() => {
    if (mode === 'local') {
      // v1.3.2 #2：切页回来恢复会话时，直接复用上次的结果（不要再白跑一次 /api/recent 把筛选结果盖掉）
      if (session?.localRows && session.localRows.length > 0) return;
      loadLocalDir(curDir);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mode]);

  const loadLocalDir = async (dir: string) => {
    localAbortRef.current?.abort();
    const controller = new AbortController();
    localAbortRef.current = controller;
    const seq = ++localSeqRef.current;

    setCurDir(dir);
    setLocalBusy(true);
    try {
      const tree = await apiFetch<{ children: { name: string; count: number; path: string }[] }>(
        `/api/tree?path=${encodeURIComponent(dir)}`,
        { signal: controller.signal }
      );
      if (seq !== localSeqRef.current || controller.signal.aborted) return;
      setTreeNodes(tree.children || []);

      if (!dir) {
        const rec = await apiFetch<{ files: LocalFileRow[]; count: number }>('/api/recent?limit=50', {
          signal: controller.signal,
        });
        if (seq !== localSeqRef.current || controller.signal.aborted) return;
        setSubDirs([]);
        setLocalRows(rec.files || []);
        setLocalLabel(`最近收录 · ${rec.count || 0} 篇`);
      } else {
        const lst = await apiFetch<{
          files: LocalFileRow[];
          dirs: { name: string; count: number; path: string }[];
          count: number;
        }>(`/api/list?path=${encodeURIComponent(dir)}`, { signal: controller.signal });
        if (seq !== localSeqRef.current || controller.signal.aborted) return;
        setSubDirs(lst.dirs || []);
        setLocalRows(lst.files || []);
        setLocalLabel(`${dir} · ${lst.count || 0} 篇文档`);
      }
    } catch (err: any) {
      if (!controller.signal.aborted && seq === localSeqRef.current) {
        onNotify?.(err.message || '读取目录失败');
      }
    } finally {
      if (seq === localSeqRef.current) setLocalBusy(false);
    }
  };

  const runSearchQuery = async (overrideStrict?: boolean) => {
    const q = query.trim();
    if (!q) {
      if (mode === 'local') loadLocalDir(curDir);
      return;
    }
    const useStrict = overrideStrict ?? strictAnd;
    // 新一轮查询：上一轮的超时库补查记录作废（否则“每库至多补一次”会误伤新查询）
    retriedRef.current = new Set();
    setRetryingTimedOut(false);

    if (mode === 'federated') {
      fedAbortRef.current?.abort();
      const controller = new AbortController();
      fedAbortRef.current = controller;
      const seq = ++fedSeqRef.current;

      setFedLoading(true);
      try {
        const ownersParam = selectedOwners.join(',');
        const fieldParam = searchField === 'title' ? '&field=title' : '';
        const res = await apiFetch<{
          librariesQueried: number;
          librariesAnswered: number;
          results: FederatedHit[];
          unreachableLibraries: string[];
          elapsedMs: number;
          anyFallback?: boolean;
          titleModeUnsupportedLibraries?: string[];
          timedOutTargets?: { ownerName: string; libName: string; libKey: string }[];
          answeredLibKeys?: string[];
          crossLibraryPaused?: boolean;
          sharingHealth?: { message?: string } | null;
        }>(
          `/api/v2/federated/search?q=${encodeURIComponent(q)}&owners=${encodeURIComponent(ownersParam)}&ext=${encodeURIComponent(extFilter)}&strict=${useStrict ? '1' : '0'}${fieldParam}`,
          { signal: controller.signal }
        );
        if (seq !== fedSeqRef.current || controller.signal.aborted) return;
        setFedHits(res.results || []);
        setFedMeta({
          queried: res.librariesQueried,
          answered: res.librariesAnswered,
          elapsedMs: res.elapsedMs,
          unreachable: res.unreachableLibraries || [],
          anyFallback: !!res.anyFallback,
          strictUsed: useStrict,
          titleModeUnsupported: res.titleModeUnsupportedLibraries || [],
          timedOutTargets: res.timedOutTargets || [],
          answeredLibKeys: res.answeredLibKeys || [],
          crossLibraryPaused: !!res.crossLibraryPaused,
          sharingHealthMessage: res.sharingHealth?.message || '',
          // v1.3.4 #4：首轮条件快照（补查只认它，不认用户后来改过的输入框）
          round: {
            query: q,
            strictAnd: useStrict,
            extFilter,
            searchField,
            selectedOwners: [...selectedOwners],
          },
        });
      } catch (err: any) {
        if (!controller.signal.aborted && seq === fedSeqRef.current) {
          onNotify?.(err.message || '联合检索失败');
        }
      } finally {
        if (seq === fedSeqRef.current) setFedLoading(false);
      }
    } else {
      localAbortRef.current?.abort();
      const controller = new AbortController();
      localAbortRef.current = controller;
      const seq = ++localSeqRef.current;

      setLocalBusy(true);
      try {
        const params = new URLSearchParams({
          q,
          dir: curDir,
          ext: extFilter,
          limit: '30',
          strict: useStrict ? '1' : '0',
        });
        if (searchField === 'title') params.set('field', 'title');
        const res = await apiFetch<{ count: number; fallback: boolean; results: LocalFileRow[] }>(
          `/api/search?${params}`,
          { signal: controller.signal }
        );
        if (seq !== localSeqRef.current || controller.signal.aborted) return;
        const results = res.results || [];
        setSubDirs([]);
        setLocalRows(results);
        setLocalLabel(
          `“${q}” 显示 ${results.length} 篇${res.fallback ? '（已放宽为任一词匹配）' : useStrict ? '（精确全部命中）' : ''}${searchField === 'title' ? '（仅标题）' : ''}`
        );
      } catch (err: any) {
        if (!controller.signal.aborted && seq === localSeqRef.current) {
          onNotify?.(err.message || '检索失败');
        }
      } finally {
        if (seq === localSeqRef.current) setLocalBusy(false);
      }
    }
  };

  /**
   * v1.3.2 #11 / v1.3.4 #4：「仅补查超时库」——只重查本轮超时的库（每库至多补一次），
   * 结果与首轮去重合并并更新应答计数。
   *
   * v1.3.4 #4 的三条硬约束：
   *  ① **必须用首轮条件快照**（fedMeta.round），绝不读用户随后改过的输入框——否则补查会用新词查旧库，
   *     结果与首轮不可比，还会静默改写用户的检索记录；
   *  ② 首轮是点名查询时补查也带 owners（保持点名审计口径），否则保持 originalBroadcast=1（泛搜口径）；
   *  ③ 合并时把本轮已成功应答的库（按 answeredLibKeys / ownerName 精确匹配）从 unreachable 里移除，
   *     只保留仍失败的新条目，且保证 answered <= queried。
   */
  const retryTimedOutLibraries = async () => {
    const snap = fedMeta?.round;
    const targets = fedMeta?.timedOutTargets ?? [];
    if (!snap || !snap.query || targets.length === 0 || retryingTimedOut) return;
    const pending = targets.filter((t) => !retriedRef.current.has((t.libKey || '').toLowerCase()));
    if (pending.length === 0) {
      onNotify?.('本轮超时的库都已经补查过了');
      return;
    }
    const seq = fedSeqRef.current;
    setRetryingTimedOut(true);
    try {
      // 一律用首轮快照的条件，不看当前输入框
      const params = new URLSearchParams({
        q: snap.query,
        strict: snap.strictAnd ? '1' : '0',
        retryTimedOut: '1',
        retryTargets: pending.map((t) => t.libKey).filter(Boolean).join(','),
        originalBroadcast: snap.selectedOwners.length === 0 ? '1' : '0',
      });
      if (snap.extFilter) params.set('ext', snap.extFilter);
      if (snap.searchField === 'title') params.set('field', 'title');
      // 首轮是点名查询 → 补查也点名，保持「点名审计」口径
      if (snap.selectedOwners.length > 0) params.set('owners', snap.selectedOwners.join(','));
      const res = await apiFetch<{
        results: FederatedHit[];
        librariesQueried: number;
        librariesAnswered: number;
        unreachableLibraries?: string[];
        timedOutTargets?: { ownerName: string; libName: string; libKey: string }[];
        answeredLibKeys?: string[];
      }>(`/api/v2/federated/search?${params}`);
      if (seq !== fedSeqRef.current) return; // 期间发起了新查询 → 丢弃本次补查
      for (const t of pending) retriedRef.current.add((t.libKey || '').toLowerCase());
      const keyOf = (h: FederatedHit) => `${h.libKey}|${h.docRef || h.path}`;
      setFedHits((prev) => {
        const seen = new Set(prev.map(keyOf));
        const merged = [...prev];
        for (const hit of res.results || []) {
          if (!seen.has(keyOf(hit))) {
            seen.add(keyOf(hit));
            merged.push(hit);
          }
        }
        return merged;
      });
      const stillPending = (res.timedOutTargets ?? []).filter(
        (t) => !retriedRef.current.has((t.libKey || '').toLowerCase())
      );
      // 本轮成功应答的库：按 answeredLibKeys 与库主姓名双向精确匹配
      const answered = new Set((res.answeredLibKeys ?? []).map((k) => String(k || '').toLowerCase()).filter(Boolean));
      const answeredOwners = new Set(
        pending
          .filter((t) => answered.has((t.libKey || '').toLowerCase()))
          .map((t) => t.ownerName)
          .filter(Boolean)
      );
      const isAnsweredEntry = (entry: string) => {
        const e = String(entry || '');
        // unreachable 条目形如「库主（原因）」
        return [...answeredOwners].some((o) => e.startsWith(o)) ||
               [...answered].some((k) => e.toLowerCase().includes(k));
      };
      setFedMeta((prev) => {
        if (!prev) return prev;
        const retainedUnreachable = (prev.unreachable || []).filter((e) => !isAnsweredEntry(e));
        const nextUnreachable = Array.from(new Set([...retainedUnreachable, ...(res.unreachableLibraries || [])]));
        const answeredTotal = Math.min(prev.queried, prev.answered + (res.librariesAnswered || 0));
        return {
          ...prev,
          answered: answeredTotal,
          unreachable: nextUnreachable,
          timedOutTargets: stillPending,
          answeredLibKeys: Array.from(new Set([...(prev.answeredLibKeys ?? []), ...(res.answeredLibKeys ?? [])])),
        };
      });
      onNotify?.(`已补查 ${pending.length} 个超时库，新增 ${res.results?.length ?? 0} 条结果`);
    } catch (err: any) {
      onNotify?.(err.message || '补查超时库失败');
    } finally {
      setRetryingTimedOut(false);
    }
  };

  const executeSearch = async (e?: React.FormEvent) => {
    e?.preventDefault();
    await runSearchQuery();
  };

  const revealLocalDoc = async (relPath: string, reveal: boolean, libId?: string, target: 'auto' | 'source' | 'markdown' = 'auto') => {
    try {
      const res = await apiFetch<{ ok: boolean }>('/api/v2/admin/open-local', {
        method: 'POST',
        body: JSON.stringify({ relPath, reveal, libId, target }),
      });
      if (!res.ok) onNotify?.('原文件不在本机或为纯挂载文本库');
    } catch (err: any) {
      onNotify?.(err.message);
    }
  };

  const toggleOwnerFilter = (ownerName: string) => {
    setSelectedOwners((prev) =>
      prev.some((o) => o.toLowerCase() === ownerName.toLowerCase())
        ? prev.filter((o) => o.toLowerCase() !== ownerName.toLowerCase())
        : [...prev, ownerName]
    );
  };

  const renderSnippetBlock = (snippets?: string[], fallback?: string) => {
    const list = snippets && snippets.length > 0 ? snippets : fallback ? [fallback] : [];
    if (!list.length) return null;
    return (
      <div className="mt-2.5 space-y-1.5">
        {list.map((snip, idx) => (
          <p
            key={idx}
            className="rounded-lg bg-slate-50/90 px-3 py-2 text-[13.5px] leading-relaxed text-slate-700 dark:bg-zinc-800/60 dark:text-zinc-200"
          >
            {renderSnippetParts(snip).map((part, pi) =>
              part.highlight ? (
                <mark key={pi} className="hit-mark">
                  {part.text}
                </mark>
              ) : (
                <span key={pi}>{part.text}</span>
              )
            )}
          </p>
        ))}
      </div>
    );
  };

  return (
    <div className="space-y-5">
      {/* 顶部模式切换与搜索主框 */}
      <div className="rounded-2xl border border-slate-200/90 bg-white p-4 shadow-xs sm:p-5 dark:border-zinc-800 dark:bg-zinc-900">
        <div className="mb-3.5 flex flex-wrap items-center justify-between gap-3">
          {isOwnerWorkbench ? (
          <div className="inline-flex flex-wrap rounded-xl bg-slate-100 p-1 dark:bg-zinc-800">
            <button
              type="button"
              onClick={() => setMode('federated')}
              aria-pressed={mode === 'federated'}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                mode === 'federated'
                  ? 'bg-white text-blue-600 shadow-xs dark:bg-zinc-900 dark:text-blue-400'
                  : 'text-slate-600 hover:text-slate-900 dark:text-zinc-400'
              }`}
            >
              <Globe className="h-3.5 w-3.5" />
              部门联合检索（{onlineLibCount} 个在线库）
            </button>
            <button
              type="button"
              onClick={() => setMode('local')}
              aria-pressed={mode === 'local'}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                mode === 'local'
                  ? 'bg-white text-blue-600 shadow-xs dark:bg-zinc-900 dark:text-blue-400'
                  : 'text-slate-600 hover:text-slate-900 dark:text-zinc-400'
              }`}
            >
              <HardDrive className="h-3.5 w-3.5" />
              本机知识库
            </button>
          </div>
          ) : (
            <h2 className="text-base font-semibold text-slate-900 dark:text-zinc-100">检索当前知识库</h2>
          )}

          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
            <label
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50/70 px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-100 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-200"
              title="勾选时多关键词必须同时出现才命中；取消则找不到全部命中时自动放宽为任一词匹配"
            >
              <input
                type="checkbox"
                checked={strictAnd}
                onChange={(e) => setStrictAnd(e.target.checked)}
                className="rounded border-slate-300 text-blue-600"
              />
              精确匹配
            </label>
            {/* v1.3.2 #2（反馈）：全文 / 仅标题——仅标题只看文档标题，不扫目录与正文 */}
            <div
              className="inline-flex rounded-lg border border-slate-200 bg-slate-50/70 p-0.5 dark:border-zinc-700 dark:bg-zinc-800"
              role="group"
              aria-label="检索范围"
            >
              <button
                type="button"
                onClick={() => setSearchField('all')}
                aria-pressed={searchField === 'all'}
                title="标题 + 目录 + 正文都参与匹配（原有行为）"
                className={`rounded-md px-2.5 py-1 font-medium transition ${
                  searchField === 'all'
                    ? 'bg-white text-blue-600 shadow-2xs dark:bg-zinc-900 dark:text-blue-400'
                    : 'text-slate-600 dark:text-zinc-300'
                }`}
              >
                全文
              </button>
              <button
                type="button"
                onClick={() => setSearchField('title')}
                aria-pressed={searchField === 'title'}
                title="只匹配文档标题（不扫目录路径与正文），适合“我记得标题里有这几个字”"
                className={`rounded-md px-2.5 py-1 font-medium transition ${
                  searchField === 'title'
                    ? 'bg-white text-blue-600 shadow-2xs dark:bg-zinc-900 dark:text-blue-400'
                    : 'text-slate-600 dark:text-zinc-300'
                }`}
              >
                仅标题
              </button>
            </div>
            {isOwnerWorkbench && (
              <button
                type="button"
                disabled={downloadingSkill}
                onClick={handleDownloadSkill}
                title="下载已预填院内中心地址的 AI Skill 压缩包（lan-lib-search.zip）"
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-1 font-semibold text-emerald-700 transition hover:bg-emerald-100 disabled:opacity-50 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300"
              >
                <Download className="h-3.5 w-3.5" />
                {downloadingSkill ? '打包下载中…' : '下载 AI Skill'}
              </button>
            )}
            <label className="flex items-center gap-2 font-medium">
              文档格式
              <select value={extFilter} onChange={(e) => setExtFilter(e.target.value)} className="rounded-lg border border-slate-200 bg-white px-2 py-1.5 text-slate-800 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-200">
                {['', 'docx', 'doc', 'wps', 'pdf', 'pptx', 'ppt', 'dps', 'md', 'txt'].map((ext) => (
                  <option key={ext} value={ext}>{ext ? ext.toUpperCase() : '全部文档'}</option>
                ))}
              </select>
            </label>
          </div>
        </div>

        <form onSubmit={executeSearch} className="flex flex-wrap gap-2.5 sm:flex-nowrap">
          <div className="relative min-w-0 grow basis-full sm:basis-0">
            <Search className="pointer-events-none absolute top-3 left-3.5 h-4 w-4 text-slate-400" />
            <input
              type="search"
              aria-label="搜索关键词"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder='输入关键词，空格分隔多个词；支持 "精确短语" 和 -排除词（如：丰城 水面线 -草稿）'
              className="w-full rounded-xl border border-slate-200 bg-slate-50/60 py-2.5 pr-4 pl-10 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:bg-white focus:outline-none dark:border-zinc-700 dark:bg-zinc-800/70 dark:text-zinc-100"
            />
          </div>
          <button
            type="submit"
            disabled={fedLoading || localBusy}
            className="rounded-xl bg-blue-600 px-6 py-2.5 text-sm font-semibold text-white shadow-xs transition hover:bg-blue-700 disabled:opacity-60"
          >
            {fedLoading || localBusy ? '检索中…' : '立即检索'}
          </button>
          {mode === 'local' && (query || curDir) && (
            <button
              type="button"
              onClick={() => {
                setQuery('');
                loadLocalDir('');
              }}
              className="inline-flex items-center gap-1 rounded-xl border border-slate-200 px-3.5 py-2.5 text-sm text-slate-600 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300"
            >
              <RotateCcw className="h-4 w-4" />
              重置
            </button>
          )}
        </form>

        {/* 联合检索的人员名单范围选择器（按人聚合：即使同事有多个库也只显示一个人） */}
        {mode === 'federated' && ownerGroups.length > 0 && (() => {
          const selfOwner = ownerGroups.find((g) => g.isSelf);
          const myDeptClean = (userDepartment || '').trim();
          const myDeptOwners = myDeptClean
            ? ownerGroups.filter((g) => g.department.toLowerCase() === myDeptClean.toLowerCase()).map((g) => g.ownerName)
            : [];
          const filteredOwners = ownerGroups.filter((g) => {
            if (ownerDeptFilter && g.department !== ownerDeptFilter) return false;
            const kw = ownerSearch.trim().toLowerCase();
            if (!kw) return true;
            return g.ownerName.toLowerCase().includes(kw) || g.department.toLowerCase().includes(kw);
          });
          return (
            <div className="mt-3 space-y-2 pt-1 text-xs" ref={pickerRef}>
              <div className="relative flex flex-wrap items-center gap-2">
                <span className="text-slate-400">检索范围：</span>
                <button
                  type="button"
                  onClick={() => setOwnerPickerOpen((v) => !v)}
                  className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 font-semibold transition ${
                    selectedOwners.length > 0
                      ? 'border-blue-600 bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300'
                      : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-200'
                  }`}
                >
                  <Users className="h-3.5 w-3.5" />
                  {selectedOwners.length === 0
                    ? `全部可查人员（${ownerGroups.length} 人）`
                    : `已选 ${selectedOwners.length} 位人员`}
                  <ChevronDown className={`h-3.5 w-3.5 transition ${ownerPickerOpen ? 'rotate-180' : ''}`} />
                </button>

                <button
                  type="button"
                  onClick={() => setSelectedOwners([])}
                  className={`rounded-full px-2.5 py-1 font-medium transition ${
                    selectedOwners.length === 0
                      ? 'bg-slate-900 text-white dark:bg-zinc-100 dark:text-zinc-900'
                      : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-zinc-800 dark:text-zinc-300'
                  }`}
                >
                  全部可查
                </button>
                {selfOwner && (
                  <button
                    type="button"
                    onClick={() => setSelectedOwners([selfOwner.ownerName])}
                    className={`rounded-full px-2.5 py-1 font-medium transition ${
                      selectedOwners.length === 1 && selectedOwners[0].toLowerCase() === selfOwner.ownerName.toLowerCase()
                        ? 'bg-blue-600 text-white'
                        : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-zinc-800 dark:text-zinc-300'
                    }`}
                  >
                    仅查自己
                  </button>
                )}
                {myDeptOwners.length > 1 && myDeptOwners.length < ownerGroups.length && (
                  <button
                    type="button"
                    onClick={() => setSelectedOwners(myDeptOwners)}
                    className="rounded-full bg-slate-100 px-2.5 py-1 font-medium text-slate-600 hover:bg-slate-200 dark:bg-zinc-800 dark:text-zinc-300"
                  >
                    仅{myDeptClean}（{myDeptOwners.length}人）
                  </button>
                )}

                {ownerPickerOpen && (
                  <div className="absolute top-full left-0 z-30 mt-1.5 w-full max-w-md rounded-2xl border border-slate-200 bg-white p-3 shadow-xl dark:border-zinc-700 dark:bg-zinc-900">
                    <div className="flex items-center gap-2">
                      <input
                        type="search"
                        value={ownerSearch}
                        onChange={(e) => setOwnerSearch(e.target.value)}
                        placeholder="按姓名或专业所筛选人员…"
                        className="min-w-0 flex-1 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs focus:border-blue-500 focus:bg-white focus:outline-none dark:border-zinc-700 dark:bg-zinc-800"
                      />
                      <button
                        type="button"
                        onClick={() => {
                          const names = filteredOwners.map((o) => o.ownerName);
                          setSelectedOwners((prev) => Array.from(new Set([...prev, ...names])));
                        }}
                        className="shrink-0 rounded-lg border border-slate-200 px-2.5 py-1.5 font-medium text-slate-600 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300"
                      >
                        全选当前
                      </button>
                      <button
                        type="button"
                        onClick={() => setSelectedOwners([])}
                        className="shrink-0 rounded-lg border border-slate-200 px-2.5 py-1.5 font-medium text-slate-500 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-400"
                      >
                        清空
                      </button>
                    </div>

                    {ownerDepartments.length >= 2 && (
                      <div className="mt-2 flex flex-wrap gap-1">
                        <button
                          type="button"
                          onClick={() => setOwnerDeptFilter('')}
                          className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                            !ownerDeptFilter ? 'bg-blue-600 text-white' : 'bg-slate-100 text-slate-600 dark:bg-zinc-800 dark:text-zinc-300'
                          }`}
                        >
                          全部专业所
                        </button>
                        {ownerDepartments.map((d) => (
                          <button
                            key={d}
                            type="button"
                            onClick={() => setOwnerDeptFilter(ownerDeptFilter === d ? '' : d)}
                            className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                              ownerDeptFilter === d ? 'bg-blue-600 text-white' : 'bg-slate-100 text-slate-600 dark:bg-zinc-800 dark:text-zinc-300'
                            }`}
                          >
                            {d}
                          </button>
                        ))}
                      </div>
                    )}

                    <div className="mt-2 max-h-60 space-y-1 overflow-y-auto pr-0.5">
                      {filteredOwners.length === 0 && (
                        <div className="py-5 text-center text-slate-400">没有匹配的在线同事</div>
                      )}
                      {filteredOwners.map((g) => {
                        const checked = selectedOwners.some((o) => o.toLowerCase() === g.ownerName.toLowerCase());
                        return (
                          <button
                            key={g.ownerName}
                            type="button"
                            onClick={() => toggleOwnerFilter(g.ownerName)}
                            className={`flex w-full items-center justify-between rounded-xl px-2.5 py-2 text-left transition ${
                              checked
                                ? 'bg-blue-50 text-blue-800 dark:bg-blue-950/60 dark:text-blue-200'
                                : 'hover:bg-slate-50 dark:hover:bg-zinc-800/60'
                            }`}
                          >
                            <div className="flex min-w-0 items-center gap-2">
                              <span
                                className={`flex h-4 w-4 shrink-0 items-center justify-center rounded border ${
                                  checked ? 'border-blue-600 bg-blue-600 text-white' : 'border-slate-300 dark:border-zinc-600'
                                }`}
                              >
                                {checked && <Check className="h-3 w-3" />}
                              </span>
                              <span className="h-2 w-2 shrink-0 rounded-full bg-emerald-500" />
                              <span className="truncate font-semibold">{g.ownerName}</span>
                              {g.isSelf && (
                                <span className="rounded bg-slate-200/80 px-1.5 py-0.5 text-[10px] text-slate-600 dark:bg-zinc-700 dark:text-zinc-300">
                                  本机
                                </span>
                              )}
                              {g.department && (
                                <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-500 dark:bg-zinc-800 dark:text-zinc-400">
                                  {g.department}
                                </span>
                              )}
                            </div>
                            <span className="ml-2 shrink-0 text-[11px] text-slate-400">
                              {g.libCount > 1 ? `${g.libCount}个库 · ` : ''}
                              {g.totalDocs} 篇
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>

              {selectedOwners.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5">
                  {selectedOwners.map((owner) => (
                    <span
                      key={owner}
                      className="inline-flex items-center gap-1 rounded-full border border-blue-200 bg-blue-50 px-2.5 py-0.5 font-medium text-blue-700 dark:border-blue-900 dark:bg-blue-950/50 dark:text-blue-300"
                    >
                      {owner}
                      <button
                        type="button"
                        onClick={() => toggleOwnerFilter(owner)}
                        aria-label={`移除 ${owner}`}
                        className="rounded-full p-0.5 hover:bg-blue-200/60"
                      >
                        <X className="h-3 w-3" />
                      </button>
                    </span>
                  ))}
                  <button
                    type="button"
                    onClick={() => setSelectedOwners([])}
                    className="text-[11px] text-slate-400 hover:text-slate-600 hover:underline"
                  >
                    恢复查全部
                  </button>
                </div>
              )}
            </div>
          );
        })()}
      </div>

      {!isOwnerWorkbench && (directoryUrl || accessibleLibs.length > 0) && (
        <section className="rounded-2xl border border-slate-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900">
          <h2 className="text-sm font-semibold">访问其他知识库</h2>
          <p className="mt-1 text-xs text-slate-600 dark:text-zinc-400">打开目标知识库后，由该库确认你的访问权限。</p>
          <div className="mt-3 flex flex-wrap gap-3 text-sm">
            {directoryUrl && (
              <a href={directoryUrl} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 font-medium text-blue-700 hover:underline dark:text-blue-300">
                查看登记中心 <ExternalLink className="h-3.5 w-3.5" />
              </a>
            )}
            {accessibleLibs.map((lib) => {
              const url = directHttpUrl(lib.url);
              return url && (
                <a key={lib.key} href={url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 font-medium text-blue-700 hover:underline dark:text-blue-300">
                  {lib.libName || lib.ownerName} <ExternalLink className="h-3.5 w-3.5" />
                </a>
              );
            })}
          </div>
        </section>
      )}

      {/* 结果主体 */}
      {mode === 'federated' ? (
        <div className="rounded-2xl border border-slate-200/90 bg-white p-5 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
          {!fedMeta && !fedLoading && (
            <div className="py-14 text-center">
              <Layers className="mx-auto mb-3 h-9 w-9 text-slate-300 dark:text-zinc-600" />
              <p className="text-sm font-medium text-slate-700 dark:text-zinc-300">
                {isAdmin
                  ? '一次输入，同时检索你自己的知识库与所有对你授权开放的院内同事库'
                  : '一次输入，同时检索本人及当前部门已开放共享的知识库'}
              </p>
              <p className="mt-1 text-xs text-slate-400">
                严格遵守资料安全边界：仅返回多处上下文命中片段与报告内嵌成果表，不开放原文查看与下载
              </p>
            </div>
          )}

          {fedMeta?.crossLibraryPaused && (
            <div className="mb-3 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-900 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200">
              <strong>跨库检索已暂停（仅显示本机结果）：</strong>
              {fedMeta.sharingHealthMessage || '您的资料库存在单向通信异常，请按页面顶部提示修复防火墙或暂时关闭共享。'}
            </div>
          )}

          {fedMeta && (
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3 text-xs text-slate-500 dark:border-zinc-800">
              <span className="flex flex-wrap items-center gap-2">
                <span>
                  已应答 <strong>{fedMeta.answered}</strong> / {fedMeta.queried} 个节点 · 命中{' '}
                  <strong className="text-slate-900 dark:text-zinc-100">{fedHits.length}</strong> 篇文档 · 耗时{' '}
                  {fedMeta.elapsedMs} ms
                </span>
                {fedMeta.anyFallback && (
                  <span className="rounded-full bg-amber-50 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:bg-amber-950/60 dark:text-amber-300">
                    已放宽为任一词匹配
                  </span>
                )}
                {searchField === 'title' && (
                  <span className="rounded-full bg-blue-50 px-2 py-0.5 text-[11px] font-medium text-blue-700 dark:bg-blue-950/60 dark:text-blue-300">
                    仅标题
                  </span>
                )}
                {/* v1.3.2 #11：“仅补查超时库” */}
                {!!fedMeta.timedOutTargets?.length && (
                  <button
                    type="button"
                    disabled={retryingTimedOut || fedLoading}
                    onClick={retryTimedOutLibraries}
                    title={fedMeta.timedOutTargets.map((t) => t.ownerName).join('、')}
                    className="rounded-full bg-amber-100 px-2.5 py-0.5 text-[11px] font-semibold text-amber-800 hover:bg-amber-200 disabled:opacity-50 dark:bg-amber-950/60 dark:text-amber-300"
                  >
                    {retryingTimedOut ? '正在补查…' : `仅补查超时库（${fedMeta.timedOutTargets.length}）`}
                  </button>
                )}
                {/* v1.3.2 #2：旧版节点不支持仅标题（本机已对其结果做标题过滤） */}
                {!!fedMeta.titleModeUnsupported?.length && searchField === 'title' && (
                  <span className="text-[11px] text-slate-400">
                    以下旧版节点暂不支持仅标题检索，已对其返回结果做标题过滤：{fedMeta.titleModeUnsupported.join('、')}
                  </span>
                )}
              </span>
              {fedMeta.unreachable.length > 0 && (
                <details className="text-amber-700 dark:text-amber-400">
                  <summary className="cursor-pointer">部分来源未查全，结果可能不完整 · 查看详情</summary>
                  <ul className="mt-1 break-words">{fedMeta.unreachable.map((item, i) => <li key={i}>{item}</li>)}</ul>
                </details>
              )}
            </div>
          )}

          {fedMeta && fedHits.length === 0 && !fedLoading && (
            <div className="space-y-3 py-12 text-center text-sm text-slate-500">
              <p>
                {fedMeta.queried === 0 ? '当前范围没有可查询的节点。'
                  : fedMeta.answered < fedMeta.queried
                    ? fedMeta.answered === 0 ? '本次未取得有效检索结果，暂时无法确认是否有匹配资料。'
                      : '已应答的来源没有匹配资料，其他来源尚未查全。'
                    : fedMeta.strictUsed ? '没有文档同时包含你输入的全部关键词。'
                      : '本次检索未找到匹配资料，请调整关键词后再试。'}
              </p>
              {fedMeta.strictUsed && fedMeta.answered > 0 && fedMeta.answered === fedMeta.queried && (
                <button
                  type="button"
                  onClick={() => {
                    setStrictAnd(false);
                    runSearchQuery(false);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-blue-200 bg-blue-50 px-4 py-2 text-xs font-semibold text-blue-700 hover:bg-blue-100 dark:border-blue-900 dark:bg-blue-950/60 dark:text-blue-300"
                >
                  放宽为“命中任一词”重新搜索
                </button>
              )}
            </div>
          )}

          <div className="divide-y divide-slate-100 dark:divide-zinc-800">
            {fedHits.map((hit, idx) => {
              const extBadge = extBadgeClass(hit.ext);
              return (
                <div key={`${hit.libKey}-${hit.docRef || hit.path}-${idx}`} className="py-4 first:pt-1 last:pb-1">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="inline-flex items-center rounded-md bg-slate-900 px-2 py-0.5 text-xs font-medium text-white dark:bg-zinc-700">
                          {hit.libOwner}
                        </span>
                        <h3 className="break-words text-[15px] font-semibold text-slate-900 dark:text-zinc-100">
                          {hit.title}
                        </h3>
                        {hit.ext && (
                          <span className={`rounded border px-1.5 py-0.2 text-[11px] font-semibold uppercase ${extBadge}`}>
                            {hit.ext}
                          </span>
                        )}
                        {hit.duplicateLocations && hit.duplicateLocations.length > 1 && (
                          <span
                            title={hit.duplicateLocations.join("\n")}
                            className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] text-slate-500 dark:bg-zinc-800"
                          >
                            同文共 {hit.duplicateLocations.length} 处
                          </span>
                        )}
                      </div>
                      <div className="mt-0.5 break-all font-mono text-xs text-slate-500 dark:text-zinc-400">
                        {hit.libName} · {hit.path}
                      </div>
                      {hit.duplicateSources && hit.duplicateSources.length > 1 && (
                        <ul className="mt-1.5 space-y-1 border-l-2 border-slate-200 pl-2.5 text-[11px] dark:border-zinc-700">
                          {hit.duplicateSources.map((src) => (
                            <li key={`${src.libKey}-${src.docRef || src.path}`} className="flex flex-wrap items-center gap-1.5">
                              <span className="text-slate-500 dark:text-zinc-400">{src.libOwner}</span>
                              <span className="break-all font-mono text-slate-400 dark:text-zinc-500">{src.path}</span>
                              {src.tableCount !== 0 && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    setDrawer({
                                      open: true,
                                      title: hit.title,
                                      path: src.path,
                                      rawPath: src.rawPath,
                                      docRef: src.docRef,
                                      libId: src.libId,
                                      libKey: src.libKey === hit.libKey && hit.isSelf ? undefined : src.libKey,
                                    })
                                  }
                                  className="rounded border border-blue-200 px-1.5 py-0.5 text-blue-700 hover:bg-blue-50 dark:border-blue-900 dark:text-blue-300"
                                >
                                  表格
                                </button>
                              )}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      {hit.tableCount !== 0 && (
                        <button
                          type="button"
                          onClick={() =>
                            setDrawer({
                              open: true,
                              title: hit.title,
                              path: hit.path,
                              rawPath: hit.rawPath,
                              docRef: hit.docRef,
                              libId: hit.libId,
                              libKey: hit.isSelf ? undefined : hit.libKey,
                            })
                          }
                          className="inline-flex items-center gap-1 rounded-lg border border-blue-200 bg-blue-50/70 px-2.5 py-1 text-xs font-medium text-blue-700 hover:bg-blue-100 dark:border-blue-900 dark:bg-blue-950/60 dark:text-blue-300"
                        >
                          <Table2 className="h-3.5 w-3.5" />
                          {hit.tableCount > 0 ? `查看 ${hit.tableCount} 张表格` : '查看表格'}
                        </button>
                      )}

                      {isOwnerWorkbench && hit.isSelf && (
                        <button
                          type="button"
                          onClick={() => revealLocalDoc(hit.rawPath || hit.path, true, hit.libId)}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs text-slate-600 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300"
                          title="仅本机库主人可用：在资源管理器中定位原文档"
                        >
                          <FolderOpen className="h-3.5 w-3.5" />
                          定位原文件
                        </button>
                      )}
                    </div>
                  </div>

                  {renderSnippetBlock(hit.snippets, hit.snippet)}
                </div>
              );
            })}
          </div>
        </div>
      ) : (
        /* 单节点目录树 + 文档列表模式 */
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-[250px_minmax(0,1fr)]">
          <aside className="self-start rounded-2xl border border-slate-200/90 bg-white p-4 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
            <div className="mb-2.5 flex items-center justify-between px-1">
              <span className="text-xs font-semibold tracking-wider text-slate-400 uppercase">目录导航</span>
              {curDir && (
                <button
                  type="button"
                  onClick={() => {
                    const parent = curDir.split('/').slice(0, -1).join('/');
                    loadLocalDir(parent);
                  }}
                  className="text-xs font-medium text-blue-600 hover:underline"
                >
                  ↩ 上一级
                </button>
              )}
            </div>
            <ul className="space-y-0.5">
              {treeNodes.map((node) => (
                <li key={node.path}>
                  <button
                    type="button"
                    onClick={() => loadLocalDir(node.path)}
                    className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left text-sm text-slate-700 hover:bg-slate-100 dark:text-zinc-200 dark:hover:bg-zinc-800"
                  >
                    <span className="flex min-w-0 items-center gap-2 truncate">
                      <Folder className="h-4 w-4 shrink-0 text-blue-500" />
                      <span className="truncate">{node.name}</span>
                    </span>
                    <span className="ml-2 text-xs text-slate-400">{node.count}</span>
                  </button>
                </li>
              ))}
              {treeNodes.length === 0 && (
                <li className="px-2 py-4 text-center text-xs text-slate-400">当前层级无子目录</li>
              )}
            </ul>
          </aside>

          <section className="min-w-0 rounded-2xl border border-slate-200/90 bg-white p-4 shadow-xs sm:p-5 dark:border-zinc-800 dark:bg-zinc-900">
            {/* 面包屑 */}
            <div className="mb-3 flex flex-wrap items-center gap-1 text-xs text-slate-500">
              <button
                type="button"
                onClick={() => loadLocalDir('')}
                className="font-medium text-blue-600 hover:underline"
              >
                全部目录
              </button>
              {curDir
                .split('/')
                .filter(Boolean)
                .map((seg, i, arr) => (
                  <React.Fragment key={i}>
                    <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
                    <button
                      type="button"
                      onClick={() => loadLocalDir(arr.slice(0, i + 1).join('/'))}
                      className="font-medium text-blue-600 hover:underline"
                    >
                      {seg}
                    </button>
                  </React.Fragment>
                ))}
              <span className="ml-auto text-slate-400">{localLabel}</span>
            </div>

            {subDirs.length > 0 && (
              <div className="mb-4 grid grid-cols-1 gap-2 sm:grid-cols-2">
                {subDirs.map((d) => (
                  <button
                    key={d.path}
                    type="button"
                    onClick={() => loadLocalDir(d.path)}
                    className="flex items-center justify-between rounded-xl border border-slate-200/80 bg-slate-50/70 px-3.5 py-2.5 text-left hover:border-blue-400 dark:border-zinc-800 dark:bg-zinc-800/50"
                  >
                    <span className="flex min-w-0 items-center gap-2 truncate text-sm font-medium text-slate-800 dark:text-zinc-200">
                      <Folder className="h-4 w-4 shrink-0 text-blue-500" />
                      <span className="truncate">{d.name}</span>
                    </span>
                    <span className="text-xs text-slate-400">{d.count} 篇</span>
                  </button>
                ))}
              </div>
            )}

            {localRows.length === 0 && subDirs.length === 0 && !localBusy && (
              <div className="py-12 text-center text-sm text-slate-500">{localLabel.startsWith('“') ? '未找到符合当前条件的文档' : '暂无收录文档'}</div>
            )}

            <div className="divide-y divide-slate-100 dark:divide-zinc-800">
              {localRows.map((row) => {
                const extBadge = extBadgeClass(row.ext);
                const hasTables = (row.table_count ?? 0) > 0;
                return (
                  <div key={JSON.stringify([row.lib_id, row.path])} className="py-3.5 first:pt-1 last:pb-1">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <FileText className="h-4 w-4 shrink-0 text-slate-400" />
                          <h4 className="break-words text-[15px] font-semibold text-slate-900 dark:text-zinc-100">
                            {row.title}
                          </h4>
                          {row.ext && (
                            <span className={`rounded border px-1.5 py-0.2 text-[11px] font-semibold uppercase ${extBadge}`}>
                              {row.ext}
                            </span>
                          )}
                          {row.withdrawn && (
                            <span className="rounded-full border border-amber-300 bg-amber-50 px-2 py-0.5 text-[11px] text-amber-800">
                              已撤回共享（仅本机可见）
                            </span>
                          )}
                        </div>
                        <div className="mt-0.5 break-all font-mono text-xs text-slate-500 dark:text-zinc-400">{row.path}</div>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        {hasTables && (
                          <button
                            type="button"
                            onClick={() => setDrawer({ open: true, title: row.title, path: row.path, rawPath: row.raw_path, docRef: row.doc_ref, libId: row.lib_id })}
                            className="inline-flex items-center gap-1 rounded-lg border border-blue-200 bg-blue-50/70 px-2.5 py-1 text-xs font-medium text-blue-700 hover:bg-blue-100 dark:border-blue-900 dark:bg-blue-950/60 dark:text-blue-300"
                          >
                            <Table2 className="h-3.5 w-3.5" />
                            查看 {row.table_count} 张表格
                          </button>
                        )}
                        {isOwnerWorkbench && (
                          <>
                            {/* v1.3.2（反馈 #9）：本机文档操作三件套——都显式携带 libId+relPath，
                                同名同路径跨库时精确打开所选库文件；「打开原件」与「打开 Markdown 副本」
                                分开，原件目录未登记时能明确回退副本或给出原因 */}
                            <button
                              type="button"
                              onClick={() => revealLocalDoc(row.raw_path || row.path, false, row.lib_id, 'source')}
                              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs text-slate-600 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300"
                              title="用本机默认程序打开原始文档（Word/PPT/PDF 原件）"
                            >
                              <FileText className="h-3.5 w-3.5" />
                              打开原件
                            </button>
                            <button
                              type="button"
                              onClick={() => revealLocalDoc(row.raw_path || row.path, false, row.lib_id, 'markdown')}
                              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs text-slate-600 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300"
                              title="打开该文档的 Markdown 副本（纯索引挂载库无本地副本时会明确提示）"
                            >
                              <Globe className="h-3.5 w-3.5" />
                              打开 Markdown 副本
                            </button>
                            <button
                              type="button"
                              onClick={() => revealLocalDoc(row.raw_path || row.path, true, row.lib_id, 'auto')}
                              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs text-slate-600 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300"
                            >
                              <FolderOpen className="h-3.5 w-3.5" />
                              在资源管理器中定位
                            </button>
                          </>
                        )}
                      </div>
                    </div>

                    {renderSnippetBlock(row.snippets, row.snippet)}
                  </div>
                );
              })}
            </div>
          </section>
        </div>
      )}

      <TableDrawer
        open={drawer.open}
        title={drawer.title}
        docPath={drawer.path}
        rawPath={drawer.rawPath}
        libId={drawer.libId}
        libKey={drawer.libKey}
        docRef={drawer.docRef}
        onClose={() => setDrawer((d) => ({ ...d, open: false }))}
      />


    </div>
  );
};
