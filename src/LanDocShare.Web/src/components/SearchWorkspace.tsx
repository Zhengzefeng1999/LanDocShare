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
import { apiFetch, DiscoveredLib, downloadSkillZip, renderSnippetParts } from '../api';
import { TableDrawer } from './TableDrawer';

interface Props {
  isOwnerWorkbench: boolean;
  isAdmin?: boolean;
  userDepartment?: string;
  initialLibFilter?: string;
  initialOwnerFilter?: string;
  onNotify?: (msg: string) => void;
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
}

interface FederatedHit {
  libOwner: string;
  libName: string;
  libKey: string;
  libId?: string;
  rawPath?: string;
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
    tableCount: number;
  }[];
}

const EXT_COLORS: Record<string, string> = {
  docx: 'bg-blue-50 text-blue-700 border-blue-200 dark:bg-blue-950/50 dark:text-blue-300 dark:border-blue-800',
  doc: 'bg-blue-50 text-blue-700 border-blue-200 dark:bg-blue-950/50 dark:text-blue-300 dark:border-blue-800',
  wps: 'bg-indigo-50 text-indigo-700 border-indigo-200',
  pdf: 'bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-950/50 dark:text-rose-300 dark:border-rose-800',
  pptx: 'bg-amber-50 text-amber-700 border-amber-200 dark:bg-amber-950/50 dark:text-amber-300 dark:border-amber-800',
  ppt: 'bg-amber-50 text-amber-700 border-amber-200',
  md: 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/50 dark:text-emerald-300 dark:border-emerald-800',
};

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
}) => {
  const [mode, setMode] = useState<'federated' | 'local'>(isOwnerWorkbench ? 'federated' : 'local');
  const [query, setQuery] = useState('');
  const [extFilter, setExtFilter] = useState('');
  const [strictAnd, setStrictAnd] = useState(true);
  const [selectedOwners, setSelectedOwners] = useState<string[]>(
    initialOwnerFilter ? [initialOwnerFilter] : initialLibFilter ? [initialLibFilter] : []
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
  const [fedHits, setFedHits] = useState<FederatedHit[]>([]);
  const [fedMeta, setFedMeta] = useState<{ queried: number; answered: number; elapsedMs: number; unreachable: string[]; anyFallback?: boolean; strictUsed?: boolean } | null>(null);

  // Local browse/search state
  const [curDir, setCurDir] = useState('');
  const [treeNodes, setTreeNodes] = useState<{ name: string; count: number; path: string }[]>([]);
  const [subDirs, setSubDirs] = useState<{ name: string; count: number; path: string }[]>([]);
  const [localRows, setLocalRows] = useState<LocalFileRow[]>([]);
  const [localLabel, setLocalLabel] = useState('最近收录');
  const [localBusy, setLocalBusy] = useState(false);

  // Drawer state
  const [drawer, setDrawer] = useState<{
    open: boolean;
    title: string;
    path: string;
    rawPath?: string;
    libId?: string;
    libKey?: string;
  }>({
    open: false,
    title: '',
    path: '',
  });

  // 配对远端同事知识库弹窗（输入对方地址 + 6 位配对码，永久绑定本机设备公钥）
  const [pairModalOpen, setPairModalOpen] = useState(false);
  const [pairRemoteUrl, setPairRemoteUrl] = useState('');
  const [pairCodeInput, setPairCodeInput] = useState('');
  const [pairDeviceLabel, setPairDeviceLabel] = useState('我的办公笔记本');
  const [pairBusy, setPairBusy] = useState(false);

  // 请求竞态防抖（快速切换目录或连续检索时取消旧请求，只允许最新请求更新状态）
  const localAbortRef = useRef<AbortController | null>(null);
  const localSeqRef = useRef(0);
  const fedAbortRef = useRef<AbortController | null>(null);
  const fedSeqRef = useRef(0);

  useEffect(() => {
    return () => {
      localAbortRef.current?.abort();
      fedAbortRef.current?.abort();
    };
  }, []);

  const refreshAccessibleLibs = () => {
    apiFetch<{ libraries: DiscoveredLib[]; directoryUrl?: string }>('/api/v2/federated/libraries')
      .then((res) => {
        const libs = res.libraries || [];
        setAccessibleLibs(isOwnerWorkbench ? libs.filter((lib) => !lib.directOnly) : libs.filter((lib) => lib.directOnly));
        setDirectoryUrl(directHttpUrl(res.directoryUrl));
        if (isOwnerWorkbench && libs.length <= 1 && !initialLibFilter) {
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
    const initTarget = initialOwnerFilter || initialLibFilter;
    setSelectedOwners(initTarget ? [initTarget] : []);
    if (initTarget && isOwnerWorkbench) setMode('federated');
    refreshAccessibleLibs();
  }, [initialLibFilter, initialOwnerFilter, isOwnerWorkbench]);

  const ownerGroups: OwnerGroup[] = React.useMemo(() => {
    const map = new Map<string, OwnerGroup>();
    for (const lib of accessibleLibs) {
      if (!lib.online) continue;
      const owner = (lib.ownerName || '未知同事').trim();
      const key = owner.toLowerCase();
      const existing = map.get(key);
      if (!existing) {
        map.set(key, {
          ownerName: owner,
          department: (lib.department || '').trim(),
          isSelf: !!lib.isSelf,
          online: true,
          libCount: 1,
          totalDocs: lib.docCount || 0,
        });
      } else {
        existing.libCount += 1;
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

  const submitPairRemote = async (e: React.FormEvent) => {
    e.preventDefault();
    const raw = pairRemoteUrl.trim();
    if (!raw || !pairCodeInput.trim()) return;
    const normalizedInput = raw.includes('://') ? raw : `http://${raw}`;
    const validUrl = directHttpUrl(normalizedInput);
    if (!validUrl) {
      onNotify?.('请输入库主提供的院内共享地址（如 http://10.91.1.206:8766 或 https://...）');
      return;
    }
    setPairBusy(true);
    try {
      const res = await apiFetch<{ ok: boolean; message: string; remoteName?: string }>('/api/v2/admin/pair-remote', {
        method: 'POST',
        body: JSON.stringify({
          remoteUrl: validUrl,
          code: pairCodeInput.trim(),
          deviceLabel: pairDeviceLabel.trim() || '我的办公笔记本',
        }),
      });
      onNotify?.(res.message || '配对成功，现在可以直接联合检索对方知识库');
      setPairModalOpen(false);
      setPairCodeInput('');
      setMode('federated');
      refreshAccessibleLibs();
    } catch (err: any) {
      onNotify?.(err.message || '配对失败');
    } finally {
      setPairBusy(false);
    }
  };

  useEffect(() => {
    if (mode === 'local') {
      loadLocalDir(curDir);
    }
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

    if (mode === 'federated') {
      fedAbortRef.current?.abort();
      const controller = new AbortController();
      fedAbortRef.current = controller;
      const seq = ++fedSeqRef.current;

      setFedLoading(true);
      try {
        const ownersParam = selectedOwners.join(',');
        const res = await apiFetch<{
          librariesQueried: number;
          librariesAnswered: number;
          results: FederatedHit[];
          unreachableLibraries: string[];
          elapsedMs: number;
          anyFallback?: boolean;
        }>(
          `/api/v2/federated/search?q=${encodeURIComponent(q)}&owners=${encodeURIComponent(ownersParam)}&ext=${encodeURIComponent(extFilter)}&strict=${useStrict ? '1' : '0'}`,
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
        const res = await apiFetch<{ count: number; fallback: boolean; results: LocalFileRow[] }>(
          `/api/search?${params}`,
          { signal: controller.signal }
        );
        if (seq !== localSeqRef.current || controller.signal.aborted) return;
        const results = res.results || [];
        setSubDirs([]);
        setLocalRows(results);
        setLocalLabel(
          `“${q}” 显示 ${results.length} 篇${res.fallback ? '（已放宽为任一词匹配）' : useStrict ? '（精确全部命中）' : ''}`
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

  const executeSearch = async (e?: React.FormEvent) => {
    e?.preventDefault();
    await runSearchQuery();
  };

  const revealLocalDoc = async (relPath: string, reveal: boolean, libId?: string) => {
    try {
      const res = await apiFetch<{ ok: boolean }>('/api/v2/admin/open-local', {
        method: 'POST',
        body: JSON.stringify({ relPath, reveal, libId }),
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
              部门联合检索（{accessibleLibs.filter((l) => l.online).length} 个在线库）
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

          {fedMeta && (
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3 text-xs text-slate-500 dark:border-zinc-800">
              <span className="flex flex-wrap items-center gap-2">
                <span>
                  已并发检索 <strong>{fedMeta.answered}</strong> / {fedMeta.queried} 个在线库 · 命中{' '}
                  <strong className="text-slate-900 dark:text-zinc-100">{fedHits.length}</strong> 篇文档 · 耗时{' '}
                  {fedMeta.elapsedMs} ms
                </span>
                {fedMeta.anyFallback && (
                  <span className="rounded-full bg-amber-50 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:bg-amber-950/60 dark:text-amber-300">
                    已放宽为任一词匹配
                  </span>
                )}
              </span>
              {fedMeta.unreachable.length > 0 && (
                <span className="text-amber-600">未响应：{fedMeta.unreachable.join('、')}</span>
              )}
            </div>
          )}

          {fedMeta && fedHits.length === 0 && !fedLoading && (
            <div className="space-y-3 py-12 text-center text-sm text-slate-500">
              {/* 区分「确实没命中」与「库没响应」：后者不能说成「没有匹配文档」 */}
              {fedMeta.answered === 0 ? (
                <>
                  <p className="font-medium text-amber-600">
                    已尝试检索 {fedMeta.queried} 个在线库，但全部未响应。
                  </p>
                  <p className="text-xs text-slate-400">
                    这不代表没有匹配文档——可能是对方已关机、休眠或网络不通。请稍后重试。
                  </p>
                  {fedMeta.unreachable.length > 0 && (
                    <p className="text-xs text-slate-400">未响应：{fedMeta.unreachable.join('、')}</p>
                  )}
                </>
              ) : (
                <>
                  <p>
                    {fedMeta.strictUsed
                      ? '没有文档同时包含你输入的全部关键词。'
                      : `已检索 ${fedMeta.answered} / ${fedMeta.queried} 个在线库，均未命中该词。建议调整关键词后再试。`}
                  </p>
                  {fedMeta.unreachable.length > 0 && (
                    <p className="text-xs text-slate-400">
                      另有 {fedMeta.unreachable.length} 个库未响应：{fedMeta.unreachable.join('、')}
                    </p>
                  )}
                </>
              )}
              {fedMeta.strictUsed && (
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
            {fedHits.map((hit) => {
              const extBadge =
                EXT_COLORS[(hit.ext || '').toLowerCase()] ||
                'bg-slate-100 text-slate-600 border-slate-200 dark:bg-zinc-800 dark:text-zinc-300';
              return (
                <div key={JSON.stringify([hit.libKey, hit.libId, hit.path])} className="py-4 first:pt-1 last:pb-1">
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
                            <li key={`${src.libKey}|${src.path}`} className="flex flex-wrap items-center gap-1.5">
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
                const extBadge =
                  EXT_COLORS[(row.ext || '').toLowerCase()] ||
                  'bg-slate-100 text-slate-600 border-slate-200 dark:bg-zinc-800 dark:text-zinc-300';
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
                            onClick={() => setDrawer({ open: true, title: row.title, path: row.path, rawPath: row.raw_path, libId: row.lib_id })}
                            className="inline-flex items-center gap-1 rounded-lg border border-blue-200 bg-blue-50/70 px-2.5 py-1 text-xs font-medium text-blue-700 hover:bg-blue-100 dark:border-blue-900 dark:bg-blue-950/60 dark:text-blue-300"
                          >
                            <Table2 className="h-3.5 w-3.5" />
                            查看 {row.table_count} 张表格
                          </button>
                        )}
                        {isOwnerWorkbench && (
                          <>
                            <button
                              type="button"
                              onClick={() => revealLocalDoc(row.raw_path || row.path, true, row.lib_id)}
                              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs text-slate-600 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300"
                            >
                              <FolderOpen className="h-3.5 w-3.5" />
                              定位
                            </button>
                            <button
                              type="button"
                              onClick={() => revealLocalDoc(row.raw_path || row.path, false, row.lib_id)}
                              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs text-slate-600 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300"
                            >
                              <ExternalLink className="h-3.5 w-3.5" />
                              本机打开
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
        onClose={() => setDrawer((d) => ({ ...d, open: false }))}
      />

      {pairModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 p-4 backdrop-blur-xs">
          <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-6 shadow-xl dark:border-zinc-700 dark:bg-zinc-900">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-base font-bold text-slate-900 dark:text-zinc-100">
                <KeyRound className="h-5 w-5 text-blue-600" />
                输入配对码连接远端知识库
              </div>
              <button
                type="button"
                onClick={() => setPairModalOpen(false)}
                aria-label="关闭远端配对"
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-600 dark:hover:bg-zinc-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-500 dark:text-zinc-400">
              输入对方提供的院内共享地址（支持 http:// 或 https://）和 6 位配对码。绑定成功后，本机可以在办公 Wi-Fi 上查询对方允许共享的资料。
            </p>
            {pairRemoteUrl.trim() && (
              <div className="mt-2 inline-flex rounded-full bg-slate-100 px-2.5 py-0.5 text-[11px] font-medium text-slate-600 dark:bg-zinc-800 dark:text-zinc-300">
                当前配对协议：{pairRemoteUrl.trim().toLowerCase().startsWith('https://') ? 'HTTPS 加密传输' : '院内 HTTP（10.91 网段）'}
              </div>
            )}
            <form onSubmit={submitPairRemote} className="mt-4 space-y-3.5">
              <div>
                <label htmlFor="pair-remote-url" className="mb-1 block text-xs font-semibold text-slate-700 dark:text-zinc-300">
                  对方知识库共享地址
                </label>
                <input
                  id="pair-remote-url"
                  type="text"
                  required
                  value={pairRemoteUrl}
                  onChange={(e) => setPairRemoteUrl(e.target.value)}
                  placeholder="http://10.91.1.206:8766 或 https://..."
                  className="w-full rounded-xl border border-slate-200 px-3.5 py-2 font-mono text-xs focus:border-blue-500 focus:outline-none dark:border-zinc-700 dark:bg-zinc-800"
                />
              </div>
              <div>
                <label htmlFor="pair-remote-code" className="mb-1 block text-xs font-semibold text-slate-700 dark:text-zinc-300">
                  6 位数字配对码
                </label>
                <input
                  type="text"
                  id="pair-remote-code"
                  inputMode="numeric"
                  pattern="[0-9]{6}"
                  required
                  maxLength={6}
                  value={pairCodeInput}
                  onChange={(e) => setPairCodeInput(e.target.value)}
                  placeholder="输入对方生成的 6 位配对码"
                  className="w-full rounded-xl border border-slate-200 px-3.5 py-2.5 text-center font-mono text-lg font-bold tracking-[0.35em] focus:border-blue-500 focus:outline-none dark:border-zinc-700 dark:bg-zinc-800"
                />
              </div>
              <div>
                <label htmlFor="pair-remote-label" className="mb-1 block text-xs font-semibold text-slate-700 dark:text-zinc-300">
                  本机设备备注（对方列表可见）
                </label>
                <input
                  type="text"
                  id="pair-remote-label"
                  value={pairDeviceLabel}
                  onChange={(e) => setPairDeviceLabel(e.target.value)}
                  placeholder="例如：我的办公笔记本"
                  className="w-full rounded-xl border border-slate-200 px-3.5 py-2 text-xs focus:border-blue-500 focus:outline-none dark:border-zinc-700 dark:bg-zinc-800"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setPairModalOpen(false)}
                  className="rounded-xl border border-slate-200 px-4 py-2 text-xs font-medium text-slate-600 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={pairBusy}
                  className="rounded-xl bg-blue-600 px-5 py-2 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-60"
                >
                  {pairBusy ? '正在验证绑定…' : '立即配对并连接'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
