import React, { useEffect, useMemo, useState } from 'react';
import {
  Users,
  UserCog,
  Download,
  Globe,
  RefreshCw,
  ShieldCheck,
  BarChart3,
  ChevronDown,
  ChevronUp,
  ChevronRight,
  ArrowUpDown,
  ArrowDown,
  ArrowUp
} from 'lucide-react';
import {
  AdminDashboard,
  apiFetch,
  buildSharingSummary,
  countNodeSharedLibs,
  DiscoveredLib,
  FirewallDiagnosisInfo,
  resolveNodeSharedLibraries,
} from '../api';
import { SearchHealth } from './SearchHealth';
import { OrgUsersPanel } from './OrgUsersPanel';

interface Props {
  dashboard: AdminDashboard;
  onRefresh: () => void;
  onNotify: (msg: string) => void;
  onJumpToSearchLib: (ownerName: string) => void;
  onOpenFirewallPreflight?: (note: string, diag?: FirewallDiagnosisInfo) => void;
}

export const SharingPanel: React.FC<Props> = ({ dashboard, onRefresh, onNotify, onJumpToSearchLib, onOpenFirewallPreflight }) => {
  // P2-15 同一口径（fail-closed）：isAdmin 字段缺失一律按「非管理员」处理，绝不缺省 true。
  const isAdmin = dashboard.account?.isAdmin === true;
  const isSuperAdmin = dashboard.account?.isSuperAdmin ?? false;

  const [subTab, setSubTab] = useState<'members' | 'myshare' | 'inbound'>(isAdmin ? 'members' : 'myshare');
  const [discovered, setDiscovered] = useState<DiscoveredLib[]>([]);
  const [loadingDisc, setLoadingDisc] = useState(false);
  const [syncing, setSyncing] = useState(false);
  // v1.3.9 方案 1：本机入站防火墙就绪状态（只读自检，零中心流量，未共享用户也能提前看到）
  const [localDiag, setLocalDiag] = useState<FirewallDiagnosisInfo | null>(null);
  const [loadingLocalDiag, setLoadingLocalDiag] = useState(false);

  const loadLocalInboundReadiness = () => {
    setLoadingLocalDiag(true);
    apiFetch<{ ok: boolean; diagnosis?: FirewallDiagnosisInfo }>('/api/v2/admin/sharing-health/diagnose')
      .then((res) => { if (res.diagnosis) setLocalDiag(res.diagnosis); })
      .catch(() => {})
      .finally(() => setLoadingLocalDiag(false));
  };

  useEffect(() => {
    if (subTab === 'myshare') loadLocalInboundReadiness();
  }, [subTab]);
  // 复审第十轮 F-15：首载期间不再闪现「暂无在线」空态；连点「刷新列表」时只认最新一次响应
  const [discState, setDiscState] = useState<'idle' | 'loading' | 'done' | 'error'>('idle');
  const discSeqRef = React.useRef(0);
  const discAbortRef = React.useRef<AbortController | null>(null);
  useEffect(() => () => discAbortRef.current?.abort(), []);

  const cfg = dashboard.config;
  // v1.3.2 #10：左上角与这里必须用同一口径——统一走 buildSharingSummary，不再各自按 profile 数一遍。
  const sharingView = buildSharingSummary(dashboard, false);
  const deptLibCount = dashboard.sharingSummary?.deptSharedConfigured
    ?? dashboard.libraries.filter((x) => x.profile.enabled && x.profile.scope === 'Department').length;
  const localLibCount = dashboard.sharingSummary?.localOnlyCount
    ?? dashboard.libraries.filter((x) => x.profile.enabled && x.profile.scope === 'LocalOnly').length;
  const hasDeptShared = !cfg.paused && (dashboard.sharingSummary?.deptSharedActive ?? deptLibCount) > 0;

  // 口径修正（fail-closed）：本机「有效共享篇数」统一按 dashboard 逐库计算求和 ——
  // 暂停共享 / 库未启用 / 非 Department(LocalOnly) 一律记 0，绝不把私有库篇数混入对外口径。
  // 不再信任联邦发现列表里 isSelf 行的 docCount（它可能包含 LocalOnly 私有库）。
  const selfSharedDocs = useMemo(
    () =>
      dashboard.libraries.reduce(
        (sum, item) =>
          sum + (cfg.paused ? 0 : item.profile.enabled && item.profile.scope === 'Department' ? item.progress.visibleDocs : 0),
        0,
      ),
    [dashboard.libraries, cfg.paused],
  );
  // 每行参与排序/展示的「有效共享篇数」：本机行用上面算出的值，远端行用发现列表的 docCount。
  const effectiveDocs = (lib: DiscoveredLib) => (lib.isSelf ? selfSharedDocs : Math.max(0, lib.docCount || 0));

  // 「文档篇数」三态排序：default → desc → asc → default。  // 排序生效时严格按有效共享篇数全局排序，不再把本机行（isSelf）钉在第一行；
  // 同篇数按在线状态（在线优先）→ 姓名 localeCompare 决出先后。
  const [docSort, setDocSort] = useState<'default' | 'desc' | 'asc'>('default');
  // v1.3.7：多库同事的子库明细默认全部展开（空集 = 没有收起任何一位），点主行可折叠/展开
  const [collapsedOwners, setCollapsedOwners] = useState<Set<string>>(new Set());
  const toggleOwner = (key: string) =>
    setCollapsedOwners((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  const sortedDiscovered = useMemo(() => {
    if (docSort === 'default') return discovered;
    const arr = [...discovered];
    arr.sort((a, b) => {
      const diff = effectiveDocs(a) - effectiveDocs(b);
      const primary = docSort === 'desc' ? -diff : diff;
      if (primary !== 0) return primary;
      if (a.online !== b.online) return a.online ? -1 : 1;
      return a.ownerName.localeCompare(b.ownerName, 'zh-Hans-CN');
    });
    return arr;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [discovered, docSort, selfSharedDocs]);

  // —— 管理员专属共享贡献图表数据：按个人 / 按专业所 / 按知识库 聚合（篇数 > 0 才参与榜）——
  // 本机篇数同样使用 selfSharedDocs；本机无 Department 共享库时自然不入榜。
  const [chartOpen, setChartOpen] = useState(true);
  const [chartGroupBy, setChartGroupBy] = useState<'person' | 'dept' | 'library'>('person');
  const [chartShape, setChartShape] = useState<'bar' | 'donut' | 'column'>('bar');
  const [chartShowAll, setChartShowAll] = useState(false);
  // v1.3.7：环形图悬停联动（扇区 / 图例双向高亮，中心即时显示该项）
  const [chartHover, setChartHover] = useState<number | null>(null);

  /** 一个节点的分库明细（本机走 dashboard 配置，远端走中心下发的 shared_libraries）。 */
  const nodeSubLibs = (lib: DiscoveredLib) =>
    resolveNodeSharedLibraries(lib, lib.isSelf ? dashboard.libraries : undefined, cfg.paused);

  interface ChartRow {
    label: string;
    online: boolean;
    docs: number;
    libCount: number;
    /** 悬停提示里的「各库名 + 篇数」逐行文本（空 = 该维度不展示明细） */
    libSummary: string;
    /** 归属同事（「按知识库」维度用于点击跳转检索） */
    owner?: string;
    /** 是否含「合集」（老客户端多库但分库篇数未知） */
    aggregate?: boolean;
  }
  const chartRows = useMemo(() => {
    const byPerson = new Map<string, ChartRow>();
    const byDept = new Map<string, ChartRow>();
    const byLibrary: ChartRow[] = [];
    for (const lib of discovered) {
      const docs = effectiveDocs(lib);
      if (docs <= 0) continue;
      const online = !!lib.online;
      const person = (lib.ownerName || '').trim() || '未知';
      const dept = (lib.department || '').trim() || '未知';
      const subs = nodeSubLibs(lib);

      // ---- 按个人 ----
      const p = byPerson.get(person) ?? {
        label: person, online: false, docs: 0, libCount: 0, libSummary: '',
      };
      p.docs += docs;
      p.online = p.online || online;
      p.libCount += subs.length || 1;
      const personLines = subs.length > 0
        ? subs.map((s) => (s.docCount === null ? `${s.name}（篇数待升级）` : `${s.name} ${s.docCount.toLocaleString('zh-CN')} 篇`))
        : [`${lib.libName || '资料库'} ${docs.toLocaleString('zh-CN')} 篇`];
      p.libSummary = p.libSummary ? `${p.libSummary}\n${personLines.join('\n')}` : personLines.join('\n');
      byPerson.set(person, p);

      // ---- 按专业所 ----
      const d = byDept.get(dept) ?? {
        label: dept, online: false, docs: 0, libCount: 0, libSummary: '',
      };
      d.docs += docs;
      d.online = d.online || online;
      d.libCount += subs.length || 1;
      const deptLine = `${person} ${docs.toLocaleString('zh-CN')} 篇`;
      d.libSummary = d.libSummary ? `${d.libSummary}\n${deptLine}` : deptLine;
      byDept.set(dept, d);

      // ---- 按知识库（逐座共享库单项）----
      const knownSubs = subs.filter((s) => s.docCount !== null && (s.docCount || 0) > 0);
      if (knownSubs.length > 0) {
        for (const sub of knownSubs) {
          const subDocs = Math.max(0, sub.docCount || 0);
          if (subDocs <= 0) continue;
          byLibrary.push({
            label: sub.name,
            online,
            docs: subDocs,
            libCount: 1,
            libSummary: `${person} · ${sub.name}`,
            owner: person,
          });
        }
        // 还有「篇数未知」的子库（对方客户端未升级）时，差额部分单独记一条合集
        const unknownCount = subs.filter((s) => s.docCount === null).length;
        const remainder = docs - knownSubs.reduce((s, x) => s + (x.docCount || 0), 0);
        if (unknownCount > 0 && remainder > 0) {
          byLibrary.push({
            label: `${person} 的其余共享库`,
            online,
            docs: remainder,
            libCount: unknownCount,
            libSummary: `${person} · ${unknownCount} 个未升级库合计`,
            owner: person,
            aggregate: true,
          });
        }
      } else if (subs.length >= 2) {
        // 老客户端多库但分库篇数完全未知：回退为该节点总篇数并注明「合集」
        byLibrary.push({
          label: `${person} 的共享库合集`,
          online,
          docs,
          libCount: subs.length,
          libSummary: subs.map((s) => s.name).join('、'),
          owner: person,
          aggregate: true,
        });
      } else {
        byLibrary.push({
          label: subs[0]?.name || lib.libName || `${person} 的资料库`,
          online,
          docs,
          libCount: 1,
          libSummary: person,
          owner: person,
        });
      }
    }
    const toSorted = (rows: ChartRow[]) =>
      rows.sort((a, b) => {
        if (b.docs !== a.docs) return b.docs - a.docs;
        if (a.online !== b.online) return a.online ? -1 : 1;
        return a.label.localeCompare(b.label, 'zh-Hans-CN');
      });
    return {
      person: toSorted([...byPerson.values()]),
      dept: toSorted([...byDept.values()]),
      library: toSorted(byLibrary),
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [discovered, selfSharedDocs, cfg.paused, dashboard.libraries]);
  const activeChartRows = chartRows[chartGroupBy];
  const chartTotalDocs = activeChartRows.reduce((s, r) => s + r.docs, 0);
  const chartMaxDocs = activeChartRows[0]?.docs ?? 0;
  const chartVisibleRows = chartShowAll ? activeChartRows : activeChartRows.slice(0, 10);
  // 指标卡：全院共享总篇数 / 参与共享人数 / 覆盖专业所数 / 当前在线库数（均只统计有效共享 > 0 的条目）
  const onlineLibCount = discovered.reduce(
    (sum, lib) => (lib.online && effectiveDocs(lib) > 0 ? sum + countNodeSharedLibs(lib, lib.isSelf ? dashboard.libraries : undefined, cfg.paused) : sum),
    0,
  );
  const chartMetrics = [
    { label: '全院共享总篇数', value: chartRows.person.reduce((s, r) => s + r.docs, 0) },
    { label: '参与共享人数', value: chartRows.person.length },
    { label: '覆盖专业所数', value: chartRows.dept.length },
    { label: '当前在线库数', value: onlineLibCount },
  ];
  const chartBarWidth = (docs: number) => {
    if (docs <= 0 || chartMaxDocs <= 0) return '0%';
    return `${Math.min(100, Math.max(0, docs / chartMaxDocs) * 100)}%`;
  };
  const chartPercent = (docs: number) =>
    chartTotalDocs > 0 ? ((docs / chartTotalDocs) * 100).toFixed(1) : '0.0';
  const memberCount = dashboard.departmentSync?.memberCount ?? 0;
  const rosterVersion = dashboard.departmentSync?.rosterVersion ?? 0;
  const syncedAt = dashboard.departmentSync?.syncedAt || '';

  const loadDiscovered = async () => {
    const seq = ++discSeqRef.current;
    discAbortRef.current?.abort();
    const controller = new AbortController();
    discAbortRef.current = controller;
    setLoadingDisc(true);
    setDiscState('loading');
    try {
      const res = await apiFetch<{ libraries: DiscoveredLib[] }>('/api/v2/federated/libraries', { signal: controller.signal });
      if (seq !== discSeqRef.current || controller.signal.aborted) return;
      setDiscovered(res.libraries || []);
      setDiscState('done');
    } catch (err: any) {
      if (controller.signal.aborted || seq !== discSeqRef.current) return;
      setDiscState('error');
      onNotify(err?.message || '获取部门共享知识库列表失败');
    } finally {
      if (seq === discSeqRef.current) setLoadingDisc(false);
    }
  };

  useEffect(() => {
    if (!isAdmin && subTab === 'members') setSubTab('myshare');
    if (subTab === 'inbound') loadDiscovered();
  }, [subTab, isAdmin]);

  const syncDepartmentRoster = async () => {
    setSyncing(true);
    try {
      const res = await apiFetch<{ pulled: number; total: number; note?: string }>('/api/v2/admin/address-book/pull-hub', {
        method: 'POST',
        body: '{}',
      });
      onNotify(res.note || `已从登记中心同步部门全员名单（共 ${res.total} 人）`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message || '同步部门名单失败');
    } finally {
      setSyncing(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* 顶部子页签 + 工作区两档共享上限 */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200/90 bg-white p-4 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
        <div className="inline-flex flex-wrap rounded-xl bg-slate-100 p-1 dark:bg-zinc-800">
          {isAdmin && (
            <button
              type="button"
              onClick={() => setSubTab('members')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-4 py-1.5 text-xs font-semibold transition ${
                subTab === 'members'
                  ? 'bg-white text-blue-600 shadow-xs dark:bg-zinc-900 dark:text-blue-400'
                  : 'text-slate-600 dark:text-zinc-400'
              }`}
            >
              <UserCog className="h-3.5 w-3.5" />
              部门成员与角色（{memberCount || '管理'}）
            </button>
          )}
          <button
            type="button"
            onClick={() => setSubTab('myshare')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-4 py-1.5 text-xs font-semibold transition ${
              subTab === 'myshare'
                ? 'bg-white text-blue-600 shadow-xs dark:bg-zinc-900 dark:text-blue-400'
                : 'text-slate-600 dark:text-zinc-400'
            }`}
          >
            <Users className="h-3.5 w-3.5" />
            我的共享设置
          </button>
          <button
            type="button"
            onClick={() => setSubTab('inbound')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-4 py-1.5 text-xs font-semibold transition ${
              subTab === 'inbound'
                ? 'bg-white text-blue-600 shadow-xs dark:bg-zinc-900 dark:text-blue-400'
                : 'text-slate-600 dark:text-zinc-400'
            }`}
          >
            <Globe className="h-3.5 w-3.5" />
            部门已开放共享的知识库
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600 dark:text-zinc-300">
          <span className={`inline-flex items-center rounded-lg px-2.5 py-1 font-semibold ${
            hasDeptShared
              ? 'bg-blue-50 text-blue-700 dark:bg-blue-950/40 dark:text-blue-300'
              : 'bg-slate-100 text-slate-600 dark:bg-zinc-800 dark:text-zinc-300'
          }`}>
            {sharingView.summary}
            {sharingView.extras.length > 0 && ` · ${sharingView.extras.join(' · ')}`}
            {!hasDeptShared && cfg.paused && ' · 对外共享已暂停（对外 0 库）'}
            {!hasDeptShared && !cfg.paused && sharingView.status !== '部门共享中' && ` · ${sharingView.detail}`}
          </span>
        </div>
      </div>

      {/* 1. 管理员/超管专属：部门成员与角色管理（原「全院账号与角色」合并到此） */}
      {isAdmin && subTab === 'members' && (
        <OrgUsersPanel
          isSuperAdmin={isSuperAdmin}
          onNotify={onNotify}
          onRefreshDashboard={onRefresh}
        />
      )}

      {/* 2. 我的共享设置与中心名单同步 */}
      {subTab === 'myshare' && (
        <div className="rounded-2xl border border-slate-200/90 bg-white p-6 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-blue-600" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
                  部门全员名单自动实时同步（由管理员统一管理）
                </h3>
              </div>
              <p className="text-xs text-slate-500">
                已同步中心部门名单：共 <strong className="text-slate-800 dark:text-zinc-200">{memberCount}</strong> 人
                {cfg.department && (
                  <>
                    {' · '}
                    所属专业所：<strong className="text-slate-800 dark:text-zinc-200">{cfg.department}</strong>
                  </>
                )}
                {' · '}
                名单版本 <code>v{rosterVersion}</code>
                {syncedAt && ` · 上次同步 ${syncedAt}`}
              </p>
            </div>
            <button
              type="button"
              disabled={syncing}
              onClick={syncDepartmentRoster}
              className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-50"
            >
              <Download className={`h-3.5 w-3.5 ${syncing ? 'animate-bounce' : ''}`} />
              {syncing ? '同步中…' : '从中心同步名单'}
            </button>
          </div>

          {/* v1.3.9 方案 1：本机入站就绪预检状态（未开启共享时也能提前知道防火墙是否放行） */}
          <div
            className={`mt-4 flex flex-wrap items-center justify-between gap-2 rounded-xl border px-3.5 py-2.5 text-xs ${
              localDiag && !localDiag.inboundReady
                ? 'border-amber-300 bg-amber-50/80 text-amber-950 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200'
                : 'border-slate-200 bg-slate-50/70 text-slate-700 dark:border-zinc-800 dark:bg-zinc-800/40 dark:text-zinc-300'
            }`}
          >
            <div className="min-w-0 flex-1">
              <span className="font-semibold">本机入站连接预检：</span>
              {loadingLocalDiag && !localDiag ? (
                <span className="text-slate-400">正在检查本机防火墙规则…</span>
              ) : localDiag ? (
                localDiag.inboundReady ? (
                  <span className="text-emerald-700 dark:text-emerald-400">
                    已就绪（防火墙：{localDiag.firewallProfilesEnabled || '未知'} · 网络：{localDiag.networkCategory}）
                  </span>
                ) : (
                  <span>
                    <strong className="text-amber-800 dark:text-amber-300">
                      {hasDeptShared ? '检测到防火墙可能阻止他人访问' : '防火墙尚未放行（不影响查他人库，将来开启共享前需修复）'}
                    </strong>
                    {' · '}
                    {localDiag.diagnosticNote}
                  </span>
                )
              ) : (
                <span className="text-slate-400">暂未读取到本机防火墙状态</span>
              )}
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <button
                type="button"
                disabled={loadingLocalDiag}
                onClick={loadLocalInboundReadiness}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-600 hover:bg-slate-50 disabled:opacity-50 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300"
              >
                {loadingLocalDiag ? '检查中…' : '刷新预检'}
              </button>
              {localDiag && (
                <button
                  type="button"
                  onClick={() => onOpenFirewallPreflight?.(
                    localDiag.inboundReady ? '' : localDiag.diagnosticNote,
                    localDiag
                  )}
                  className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold ${
                    localDiag.inboundReady
                      ? 'border border-slate-200 bg-white text-slate-600 hover:bg-slate-50 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300'
                      : 'bg-amber-600 text-white hover:bg-amber-700'
                  }`}
                >
                  {localDiag.inboundReady ? '查看详情' : '修复 / 查看详情'}
                </button>
              )}
            </div>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
            <div
              className={`rounded-xl border p-4 text-xs transition ${
                hasDeptShared
                  ? 'border-blue-500 bg-blue-50/60 dark:border-blue-700 dark:bg-blue-950/30'
                  : 'border-slate-200 bg-slate-50/50 dark:border-zinc-800 dark:bg-zinc-800/30'
              }`}
            >
              <div className="font-semibold text-slate-900 dark:text-zinc-100">部门共享（按单库设置生效）</div>
              <p className="mt-1 leading-relaxed text-slate-600 dark:text-zinc-300">
                在左侧「{isAdmin ? '我的知识库' : '我的资料库'}」中将具体知识库设为「部门共享」后，即向登记中心花名册中的全部启用成员（含各专业所共 {memberCount || '40+'} 人）开放检索；未在中心名单里的任何外部 IP 均自动拦截。
              </p>
            </div>

            <div
              className={`rounded-xl border p-4 text-xs transition ${
                !hasDeptShared
                  ? 'border-amber-500 bg-amber-50/60 dark:border-amber-700 dark:bg-amber-950/30'
                  : 'border-slate-200 bg-slate-50/50 dark:border-zinc-800 dark:bg-zinc-800/30'
              }`}
            >
              <div className="font-semibold text-slate-900 dark:text-zinc-100">仅本机自用 / 一键暂停</div>
              <p className="mt-1 leading-relaxed text-slate-600 dark:text-zinc-300">
                可在「{isAdmin ? '我的知识库' : '我的资料库'}」中将任意单个库设为「仅本机自用」；如需临时关闭本机全部对外共享，直接点击左上角「暂停」按钮即可。
              </p>
            </div>
          </div>

          {!isAdmin && (
            <p className="mt-3 text-[11px] text-slate-400">
              为保护同事网络隐私，普通用户界面不展示全员通讯录明细与内网 IP；成员增删与设备绑定由管理员在中心统一维护。
            </p>
          )}
        </div>
      )}

      {/* 3. 当前部门已开放共享的知识库 */}
      {subTab === 'inbound' && (
        <div className="rounded-2xl border border-slate-200/90 bg-white p-5 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
                当前部门已开放共享的知识库
              </h3>
              <p className="text-xs text-slate-500">
                库主任选择「部门共享」后默认对中心名单内全体同事开放检索（仅返回命中片段与内嵌表格，绝不开放原文下载）
              </p>
            </div>
            <button
              type="button"
              onClick={loadDiscovered}
              disabled={loadingDisc}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 px-3.5 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-200"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingDisc ? 'animate-spin' : ''}`} />
              刷新列表
            </button>
          </div>

          {isAdmin && <SearchHealth />}

          {/* 管理员专属：共享贡献图表（可折叠，默认展开；普通用户完全不渲染） */}
          {isAdmin && (
            <div className="mb-4 rounded-xl border border-slate-200/80 bg-slate-50/60 dark:border-zinc-800 dark:bg-zinc-800/30">
              <button
                type="button"
                onClick={() => setChartOpen((o) => !o)}
                aria-expanded={chartOpen}
                className="flex w-full items-center justify-between gap-2 px-4 py-3 text-left"
              >
                <span className="inline-flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-zinc-100">
                  <BarChart3 className="h-4 w-4 text-blue-600" />
                  共享贡献图表
                </span>
                <span className="text-slate-400">
                  {chartOpen ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                </span>
              </button>

              {chartOpen && (
                <div className="space-y-3 px-4 pb-4">
                  {/* 顶部 4 项指标卡 */}
                  <div className="grid grid-cols-2 gap-2.5 md:grid-cols-4">
                    {chartMetrics.map((m) => (
                      <div
                        key={m.label}
                        className="rounded-lg border border-slate-200/80 bg-white px-3 py-2 dark:border-zinc-700 dark:bg-zinc-900"
                      >
                        <div className="text-[11px] text-slate-500 dark:text-zinc-400">{m.label}</div>
                        <div className="mt-0.5 text-lg font-bold tabular-nums text-slate-900 dark:text-zinc-100">
                          {m.value.toLocaleString('zh-CN')}
                        </div>
                      </div>
                    ))}
                  </div>

                  {/* 右上两组切换：聚合维度（3 项）+ 呈现形式（3 种，纯原生 SVG/div，无第三方图表库） */}
                  <div className="flex flex-wrap items-center justify-end gap-2 text-xs">
                    <div className="inline-flex rounded-lg bg-slate-100 p-0.5 dark:bg-zinc-800">
                      {(
                        [
                          ['person', '按个人贡献'],
                          ['dept', '按专业所贡献'],
                          ['library', '按知识库'],
                        ] as const
                      ).map(([k, label]) => (
                        <button
                          key={k}
                          type="button"
                          onClick={() => {
                            setChartGroupBy(k);
                            setChartShowAll(false);
                            setChartHover(null);
                          }}
                          className={`rounded-md px-2.5 py-1 font-semibold transition ${
                            chartGroupBy === k
                              ? 'bg-white text-blue-600 shadow-xs dark:bg-zinc-900 dark:text-blue-400'
                              : 'text-slate-500 hover:text-slate-700 dark:text-zinc-400'
                          }`}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                    <div className="inline-flex rounded-lg bg-slate-100 p-0.5 dark:bg-zinc-800">
                      {(
                        [
                          ['bar', '条形排行'],
                          ['donut', '环形占比'],
                          ['column', '柱状对比'],
                        ] as const
                      ).map(([k, label]) => (
                        <button
                          key={k}
                          type="button"
                          onClick={() => {
                            setChartShape(k);
                            setChartHover(null);
                          }}
                          className={`rounded-md px-2.5 py-1 font-semibold transition ${
                            chartShape === k
                              ? 'bg-white text-blue-600 shadow-xs dark:bg-zinc-900 dark:text-blue-400'
                              : 'text-slate-500 hover:text-slate-700 dark:text-zinc-400'
                          }`}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>

                  {activeChartRows.length === 0 && (
                    <div className="py-6 text-center text-xs text-slate-400">暂无共享贡献数据</div>
                  )}

                  {/* ① 条形排行：前三名金银铜序号 + 在线绿点 + 多库徽标 + 比例条 */}
                  {chartShape === 'bar' && activeChartRows.length > 0 && (
                    <div className="space-y-1">
                      {chartVisibleRows.map((row, idx) => {
                        const clickable = chartGroupBy !== 'dept' && !!row.owner;
                        const medal = [
                          'bg-amber-100 text-amber-700 dark:bg-amber-950/60 dark:text-amber-300',
                          'bg-slate-200 text-slate-600 dark:bg-zinc-700 dark:text-zinc-200',
                          'bg-orange-100 text-orange-700 dark:bg-orange-950/60 dark:text-orange-300',
                        ][idx] ?? '';
                        return (
                          <div
                            key={`${row.label}-${idx}`}
                            title={`${row.label}：共享 ${row.docs.toLocaleString('zh-CN')} 篇，占全院 ${chartPercent(row.docs)}%${
                              row.libCount > 1 ? `（含 ${row.libCount} 个库）` : ''
                            }${row.libSummary ? `\n${row.libSummary}` : ''}${clickable ? '\n（点击检索其资料）' : ''}`}
                            onClick={clickable ? () => onJumpToSearchLib(row.owner!) : undefined}
                            className={`flex items-center gap-2 rounded-lg px-2 py-1 text-xs ${
                              clickable ? 'cursor-pointer hover:bg-slate-100/80 dark:hover:bg-zinc-800/60' : ''
                            }`}
                          >
                            <span
                              className={`inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-md text-[11px] font-bold tabular-nums ${
                                idx < 3 ? medal : 'text-slate-400 dark:text-zinc-500'
                              }`}
                            >
                              {idx + 1}
                            </span>
                            <span
                              className={`h-2 w-2 shrink-0 rounded-full ${row.online ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-zinc-600'}`}
                              title={row.online ? '在线' : '离线'}
                            />
                            <span className="flex min-w-0 shrink-0 items-center gap-1" style={{ width: '10rem' }}>
                              <span
                                className={`min-w-0 truncate rounded-md border px-1.5 py-0.5 font-semibold ${
                                  chartGroupBy === 'dept'
                                    ? 'border-indigo-200 bg-indigo-50 text-indigo-700 dark:border-indigo-900 dark:bg-indigo-950/50 dark:text-indigo-300'
                                    : chartGroupBy === 'library'
                                      ? 'border-sky-200 bg-sky-50 text-sky-700 dark:border-sky-900 dark:bg-sky-950/50 dark:text-sky-300'
                                      : 'border-slate-200 bg-white text-slate-800 shadow-xs dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-100'
                                }`}
                              >
                                {row.label}
                              </span>
                              {row.libCount > 1 && (
                                <span className="shrink-0 rounded bg-slate-100 px-1 py-0.5 text-[10px] font-semibold text-slate-500 dark:bg-zinc-800 dark:text-zinc-400">
                                  {row.libCount} 库
                                </span>
                              )}
                            </span>
                            <span className="hidden min-w-0 shrink truncate text-[11px] text-slate-400 lg:inline" style={{ maxWidth: '7rem' }}>
                              {chartGroupBy === 'library' ? row.owner : ''}
                            </span>
                            <div className="h-4 min-w-0 flex-1 overflow-hidden rounded bg-slate-200/70 dark:bg-zinc-800">
                              <div
                                className={`h-full rounded ${
                                  chartGroupBy === 'dept' ? 'bg-indigo-500' : chartGroupBy === 'library' ? 'bg-sky-500' : 'bg-blue-500'
                                }`}
                                style={{ width: chartBarWidth(row.docs), minWidth: row.docs > 0 ? '6px' : 0 }}
                              />
                            </div>
                            <span className="w-16 shrink-0 text-right font-mono tabular-nums text-slate-800 dark:text-zinc-100">
                              {row.docs.toLocaleString('zh-CN')}
                            </span>
                            <span className="w-14 shrink-0 text-right tabular-nums text-slate-400">
                              {chartPercent(row.docs)}%
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  )}

                  {/* ② 环形占比：纯 SVG（前 7 项 + 其他），扇区与图例双向联动 */}
                  {chartShape === 'donut' && activeChartRows.length > 0 && (
                    <DonutChart
                      rows={activeChartRows}
                      total={chartTotalDocs}
                      hover={chartHover}
                      onHover={setChartHover}
                      onClickRow={(row) => {
                        if (chartGroupBy !== 'dept' && row.owner) onJumpToSearchLib(row.owner);
                      }}
                    />
                  )}

                  {/* ③ 柱状对比：原生竖柱（前 10），浅色刻度线 + 柱顶篇数标签 */}
                  {chartShape === 'column' && activeChartRows.length > 0 && (
                    <div className="overflow-x-auto">
                      <div className="relative min-w-full pt-6" style={{ height: 240 }}>
                        {[0, 0.5, 1].map((r) => (
                          <div
                            key={r}
                            className="absolute left-0 right-0 border-t border-dashed border-slate-200 dark:border-zinc-700"
                            style={{ bottom: `${28 + r * 170}px` }}
                          >
                            <span className="absolute -top-4 left-0 text-[10px] tabular-nums text-slate-400">
                              {Math.round(r * 100)}%
                            </span>
                          </div>
                        ))}
                        <div className="absolute left-8 right-0 bottom-0 top-0 flex items-end justify-around gap-1.5">
                          {chartVisibleRows.map((row, idx) => {
                            const clickable = chartGroupBy !== 'dept' && !!row.owner;
                            const h = chartMaxDocs > 0 ? Math.max(2, (row.docs / chartMaxDocs) * 170) : 2;
                            const color = chartGroupBy === 'dept' ? 'bg-indigo-500' : chartGroupBy === 'library' ? 'bg-sky-500' : 'bg-blue-500';
                            return (
                              <div
                                key={`${row.label}-${idx}`}
                                title={`${row.label}：共享 ${row.docs.toLocaleString('zh-CN')} 篇，占全院 ${chartPercent(row.docs)}%${
                                  row.libCount > 1 ? `（含 ${row.libCount} 个库）` : ''
                                }${row.libSummary ? `\n${row.libSummary}` : ''}${clickable ? '\n（点击检索其资料）' : ''}`}
                                onClick={clickable ? () => onJumpToSearchLib(row.owner!) : undefined}
                                className={`group flex min-w-0 flex-1 flex-col items-center justify-end ${clickable ? 'cursor-pointer' : ''}`}
                              >
                                <span className="mb-1 text-[10px] font-semibold tabular-nums text-slate-600 dark:text-zinc-300">
                                  {row.docs.toLocaleString('zh-CN')}
                                </span>
                                <div
                                  className={`w-full max-w-[52px] rounded-t-md ${color} transition group-hover:opacity-80`}
                                  style={{ height: `${h}px` }}
                                />
                                <span className="mt-1.5 h-7 w-full truncate text-center text-[10px] text-slate-500 dark:text-zinc-400">
                                  {row.label}
                                </span>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    </div>
                  )}

                  {activeChartRows.length > 10 && chartShape !== 'donut' && (
                    <button
                      type="button"
                      onClick={() => setChartShowAll((s) => !s)}
                      className="w-full rounded-lg border border-slate-200 bg-white py-1.5 text-xs font-semibold text-blue-600 hover:bg-blue-50 dark:border-zinc-700 dark:bg-zinc-900 dark:text-blue-400"
                    >
                      {chartShowAll ? `仅看前 10（共 ${activeChartRows.length} 项）` : `展开全部（共 ${activeChartRows.length} 项）`}
                    </button>
                  )}
                </div>
              )}
            </div>
          )}

          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 dark:border-zinc-800">
                  <th className="py-2.5 pr-4 font-semibold">状态</th>
                  <th className="px-4 py-2.5 font-semibold">同事姓名</th>
                  <th className="px-4 py-2.5 font-semibold">专业所</th>
                  <th className="px-4 py-2.5 font-semibold">知识库名称</th>
                  <th
                    className="px-4 py-2.5 font-semibold"
                    aria-sort={docSort === 'desc' ? 'descending' : docSort === 'asc' ? 'ascending' : 'none'}
                  >
                    <button
                      type="button"
                      onClick={() => setDocSort((c) => (c === 'default' ? 'desc' : c === 'desc' ? 'asc' : 'default'))}
                      title="按文档篇数排序（默认 → 降序 → 升序）"
                      className="inline-flex items-center gap-1 rounded transition hover:text-blue-600"
                    >
                      文档篇数
                      {docSort === 'default' && <ArrowUpDown className="h-3 w-3" />}
                      {docSort === 'desc' && <ArrowDown className="h-3 w-3 text-blue-600" />}
                      {docSort === 'asc' && <ArrowUp className="h-3 w-3 text-blue-600" />}
                    </button>
                  </th>
                  {isAdmin && <th className="px-4 py-2.5 font-semibold">节点地址</th>}
                  <th className="py-2.5 pl-4 text-right font-semibold">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-zinc-800">
                {discovered.length === 0 && discState === 'loading' && (
                  <tr>
                    <td colSpan={isAdmin ? 7 : 6} className="py-8 text-center text-slate-400" role="status">
                      <RefreshCw className="mr-1.5 inline h-3.5 w-3.5 animate-spin align-middle" />
                      正在获取部门已开放共享的知识库…
                    </td>
                  </tr>
                )}
                {discovered.length === 0 && discState === 'error' && (
                  <tr>
                    <td colSpan={isAdmin ? 7 : 6} className="py-8 text-center text-rose-600">
                      获取共享知识库列表失败，请点击「刷新列表」重试
                    </td>
                  </tr>
                )}
                {discovered.length === 0 && discState !== 'loading' && discState !== 'error' && (
                  <tr>
                    <td colSpan={isAdmin ? 7 : 6} className="py-8 text-center text-slate-400">
                      当前暂无在线的部门共享知识库
                    </td>
                  </tr>
                )}
                {sortedDiscovered.map((lib) => {
                  const subLibs = resolveNodeSharedLibraries(
                    lib,
                    lib.isSelf ? dashboard.libraries : undefined,
                    cfg.paused,
                  );
                  const collapsed = collapsedOwners.has(lib.key);
                  // —— 情况 1：单库（或拿不到分库明细）—— 保持原有的简洁单行体验 ——
                  if (subLibs.length <= 1) {
                    return (
                      <tr key={lib.key} className="hover:bg-slate-50/70 dark:hover:bg-zinc-800/40">
                        <td className="py-3 pr-4">
                          <span
                            className={`inline-flex items-center gap-1.5 font-semibold ${
                              lib.online ? 'text-emerald-600' : 'text-slate-400'
                            }`}
                          >
                            <span className={`h-2 w-2 rounded-full ${lib.online ? 'bg-emerald-500' : 'bg-slate-300'}`} />
                            {lib.online ? '在线' : '离线'}
                          </span>
                        </td>
                        <td className="px-4 py-3 font-semibold text-slate-900 dark:text-zinc-100">
                          {lib.ownerName} {lib.isSelf ? '（本机）' : ''}
                        </td>
                        <td className="px-4 py-3 text-slate-500">{lib.department || '—'}</td>
                        <td className="px-4 py-3 text-slate-700 dark:text-zinc-300">
                          {subLibs[0]?.name || lib.libName}
                        </td>
                        <td className="px-4 py-3 font-mono tabular-nums">
                          {effectiveDocs(lib) > 0 ? (
                            `${effectiveDocs(lib).toLocaleString('zh-CN')} 篇`
                          ) : lib.isSelf && !hasDeptShared ? (
                            <span
                              className="inline-flex items-center rounded bg-amber-50 px-1.5 py-0.5 font-sans text-[10px] font-semibold text-amber-700 dark:bg-amber-950/50 dark:text-amber-300"
                              title="本机未开放部门共享（库未启用 / 仅本机自用 / 已暂停），篇数不计入部门口径"
                            >
                              未开放部门共享
                            </span>
                          ) : (
                            '—'
                          )}
                        </td>
                        {isAdmin && <td className="px-4 py-3 font-mono text-slate-500">{lib.url}</td>}
                        <td className="py-3 pl-4 text-right">
                          {lib.online && (
                            <button
                              type="button"
                              onClick={() => onJumpToSearchLib(lib.ownerName)}
                              className="rounded-lg bg-blue-50 px-2.5 py-1 font-semibold text-blue-700 hover:bg-blue-100 dark:bg-blue-950/60 dark:text-blue-300"
                            >
                              检索其资料
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  }

                  // —— 情况 2：多库同事 —— 主行汇总 + 默认展开的子行明细 ——
                  const ordered = [...subLibs].sort((a, b) => (b.docCount ?? -1) - (a.docCount ?? -1));
                  return (
                    <React.Fragment key={lib.key}>
                      <tr className="bg-white hover:bg-slate-50/70 dark:bg-zinc-900 dark:hover:bg-zinc-800/40">
                        <td className="py-3 pr-4">
                          <span
                            className={`inline-flex items-center gap-1.5 font-semibold ${
                              lib.online ? 'text-emerald-600' : 'text-slate-400'
                            }`}
                          >
                            <span className={`h-2 w-2 rounded-full ${lib.online ? 'bg-emerald-500' : 'bg-slate-300'}`} />
                            {lib.online ? '在线' : '离线'}
                          </span>
                        </td>
                        <td className="px-4 py-3 font-semibold text-slate-900 dark:text-zinc-100">
                          <span className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => toggleOwner(lib.key)}
                              aria-expanded={!collapsed}
                              title={collapsed ? '展开各库明细' : '收起各库明细'}
                              className="rounded p-0.5 text-slate-400 transition hover:bg-slate-100 hover:text-slate-600 dark:hover:bg-zinc-800"
                            >
                              <ChevronRight className={`h-3.5 w-3.5 transition-transform ${collapsed ? '' : 'rotate-90'}`} />
                            </button>
                            {lib.ownerName} {lib.isSelf ? '（本机）' : ''}
                            <span className="rounded bg-blue-50 px-1.5 py-0.5 text-[10px] font-semibold text-blue-700 dark:bg-blue-950/60 dark:text-blue-300">
                              共 {subLibs.length} 库
                            </span>
                          </span>
                        </td>
                        <td className="px-4 py-3 text-slate-500">{lib.department || '—'}</td>
                        <td className="px-4 py-3">
                          <button
                            type="button"
                            onClick={() => toggleOwner(lib.key)}
                            title="点击收起 / 展开明细"
                            className="rounded text-slate-700 underline decoration-dotted decoration-slate-300 underline-offset-2 hover:text-blue-600 dark:text-zinc-300"
                          >
                            共 {subLibs.length} 个部门共享库
                          </button>
                        </td>
                        <td className="px-4 py-3 font-mono font-bold tabular-nums">
                          {effectiveDocs(lib) > 0 ? `${effectiveDocs(lib).toLocaleString('zh-CN')} 篇` : '—'}
                        </td>
                        {isAdmin && <td className="px-4 py-3 font-mono text-slate-500">{lib.url}</td>}
                        <td className="py-3 pl-4 text-right">
                          {lib.online && (
                            <button
                              type="button"
                              onClick={() => onJumpToSearchLib(lib.ownerName)}
                              className="rounded-lg bg-blue-50 px-2.5 py-1 font-semibold text-blue-700 hover:bg-blue-100 dark:bg-blue-950/60 dark:text-blue-300"
                            >
                              检索其资料
                            </button>
                          )}
                        </td>
                      </tr>
                      {!collapsed &&
                        ordered.map((sub, subIdx) => (
                          <tr
                            key={`${lib.key}::${sub.id}`}
                            className="bg-slate-50/70 text-slate-600 dark:bg-zinc-800/30 dark:text-zinc-300"
                          >
                            <td className="py-2 pr-4 pl-6">
                              <span
                                className="inline-block h-4 w-3.5 border-b border-l border-slate-300 dark:border-zinc-600"
                                style={{ borderBottomLeftRadius: 4 }}
                                aria-hidden="true"
                              />
                            </td>
                            <td className="px-4 py-2">
                              <span className="inline-flex items-center gap-1.5 text-[11px] text-slate-400 dark:text-zinc-500">
                                <span className="font-mono">{subIdx === subLibs.length - 1 ? '└' : '├'}</span>
                                <span>共享库 {subIdx + 1}</span>
                              </span>
                            </td>
                            <td className="px-4 py-2 text-[11px] text-slate-400 dark:text-zinc-500">
                              {subIdx === 0 ? lib.department || '—' : ''}
                            </td>
                            <td className="px-4 py-2">
                              <span className="inline-flex items-center gap-1.5 font-semibold text-slate-700 dark:text-zinc-200">
                                <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-sky-500" aria-hidden="true" />
                                {sub.name}
                              </span>
                            </td>
                            <td className="px-4 py-2 font-mono tabular-nums">
                              {sub.docCount === null ? (
                                <span
                                  className="inline-flex items-center rounded bg-slate-100 px-1.5 py-0.5 font-sans text-[10px] font-semibold text-slate-500 dark:bg-zinc-800 dark:text-zinc-400"
                                  title="对方客户端升级至 v1.3.7 后将显示分库篇数"
                                >
                                  待升级显示
                                </span>
                              ) : sub.docCount > 0 ? (
                                `${sub.docCount.toLocaleString('zh-CN')} 篇`
                              ) : (
                                <span className="text-slate-400 dark:text-zinc-500">0 篇</span>
                              )}
                            </td>
                            {isAdmin && (
                              <td className="px-4 py-2 font-mono text-[10px] text-slate-300 dark:text-zinc-600">—</td>
                            )}
                            <td className="py-2 pl-4 text-right">
                              {lib.online && (
                                <button
                                  type="button"
                                  onClick={() => onJumpToSearchLib(lib.ownerName)}
                                  className="rounded-md border border-slate-200 px-2 py-0.5 text-[11px] font-semibold text-blue-600 hover:bg-blue-50 dark:border-zinc-700 dark:text-blue-400 dark:hover:bg-zinc-800"
                                >
                                  检索
                                </button>
                              )}
                            </td>
                          </tr>
                        ))}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};

/**
 * v1.3.7：共享贡献「环形占比」图 —— 纯原生 React + SVG，零第三方库（CSP 只允许 default-src 'self'）。
 * 取前 7 项配鲜明协调调色板，超出部分自动合并为「其他」；扇区与右侧图例双向悬停联动，
 * 悬停时环形中心即时显示该项名称、篇数与占比。浅色/深色主题各一套配色。
 */
interface DonutRow {
  label: string;
  docs: number;
  libCount: number;
  owner?: string;
}

const DonutChart: React.FC<{
  rows: DonutRow[];
  total: number;
  hover: number | null;
  onHover: (index: number | null) => void;
  onClickRow: (row: DonutRow) => void;
}> = ({ rows, total, hover, onHover, onClickRow }) => {
  const PALETTE = [
    '#2563eb', '#0ea5e9', '#14b8a6', '#8b5cf6', '#f59e0b', '#ec4899', '#22c55e', '#94a3b8',
  ];
  const TOP = 7;
  const head = rows.slice(0, TOP);
  const rest = rows.slice(TOP);
  const items = [
    ...head.map((r, i) => ({ ...r, color: PALETTE[i % PALETTE.length], idx: i })),
    ...(rest.length > 0
      ? [{
          label: `其他（${rest.length} 项）`,
          docs: rest.reduce((s, r) => s + r.docs, 0),
          libCount: rest.reduce((s, r) => s + r.libCount, 0),
          owner: undefined as string | undefined,
          color: PALETTE[PALETTE.length - 1],
          idx: head.length,
        }]
      : []),
  ];
  const sum = items.reduce((s, r) => s + r.docs, 0) || 1;
  const CX = 110;
  const CY = 110;
  const R_OUT = 88;
  const R_IN = 55;
  const toPt = (deg: number, r: number) => {
    const rad = ((deg - 90) * Math.PI) / 180;
    return [CX + r * Math.cos(rad), CY + r * Math.sin(rad)];
  };
  let cursor = 0;
  const arcs = items.map((it) => {
    const sweep = (it.docs / sum) * 360;
    const a0 = cursor;
    const a1 = cursor + sweep;
    cursor = a1;
    const large = sweep > 180 ? 1 : 0;
    const [x0o, y0o] = toPt(a0, R_OUT);
    const [x1o, y1o] = toPt(a1, R_OUT);
    const [x1i, y1i] = toPt(a1, R_IN);
    const [x0i, y0i] = toPt(a0, R_IN);
    const d = sweep >= 359.999
      ? `M ${CX} ${CY - R_OUT} A ${R_OUT} ${R_OUT} 0 1 1 ${CX - 0.01} ${CY - R_OUT} Z M ${CX} ${CY - R_IN} A ${R_IN} ${R_IN} 0 1 0 ${CX - 0.01} ${CY - R_IN} Z`
      : `M ${x0o} ${y0o} A ${R_OUT} ${R_OUT} 0 ${large} 1 ${x1o} ${y1o} L ${x1i} ${y1i} A ${R_IN} ${R_IN} 0 ${large} 0 ${x0i} ${y0i} Z`;
    return { ...it, d, pct: ((it.docs / sum) * 100).toFixed(1) };
  });
  const active = hover !== null ? arcs.find((a) => a.idx === hover) : undefined;
  const centerLabel = active ? active.label : '共享总篇数';
  const centerValue = active ? active.docs : total;
  const centerSub = active ? `${active.pct}% · ${active.libCount} 库` : `${items.length} 项`;

  return (
    <div className="flex flex-col items-center gap-4 md:flex-row md:items-start">
      <svg viewBox="0 0 220 220" className="h-52 w-52 shrink-0" role="img" aria-label="共享贡献环形占比图">
        {arcs.map((a) => (
          <path
            key={`${a.label}-${a.idx}`}
            d={a.d}
            fill={a.color}
            opacity={hover === null || hover === a.idx ? 1 : 0.35}
            stroke="none"
            className="transition-opacity duration-150"
            style={{ cursor: a.owner ? 'pointer' : 'default' }}
            onMouseEnter={() => onHover(a.idx)}
            onMouseLeave={() => onHover(null)}
            onClick={() => onClickRow(a)}
          />
        ))}
        <text x={CX} y={CY - 8} textAnchor="middle" className="fill-slate-500 text-[10px] dark:fill-zinc-400">
          {centerLabel}
        </text>
        <text x={CX} y={CY + 14} textAnchor="middle" className="fill-slate-900 text-[18px] font-bold dark:fill-zinc-100">
          {centerValue.toLocaleString('zh-CN')}
        </text>
        <text x={CX} y={CY + 30} textAnchor="middle" className="fill-slate-400 text-[10px] dark:fill-zinc-500">
          {centerSub}
        </text>
      </svg>
      <ul className="min-w-0 flex-1 space-y-1">
        {arcs.map((a) => (
          <li
            key={`legend-${a.label}-${a.idx}`}
            onMouseEnter={() => onHover(a.idx)}
            onMouseLeave={() => onHover(null)}
            onClick={() => onClickRow(a)}
            title={`${a.label}：${a.docs.toLocaleString('zh-CN')} 篇（${a.pct}%）${a.libCount > 1 ? ` · ${a.libCount} 个库` : ''}`}
            className={`flex items-center gap-2 rounded-md px-1.5 py-1 text-xs transition ${
              hover === a.idx ? 'bg-slate-100 dark:bg-zinc-800' : ''
            } ${a.owner ? 'cursor-pointer' : ''}`}
          >
            <span className="h-2.5 w-2.5 shrink-0 rounded-sm" style={{ backgroundColor: a.color }} />
            <span className="min-w-0 flex-1 truncate text-slate-700 dark:text-zinc-200">{a.label}</span>
            <span className="shrink-0 font-mono tabular-nums text-slate-800 dark:text-zinc-100">
              {a.docs.toLocaleString('zh-CN')}
            </span>
            <span className="w-12 shrink-0 text-right tabular-nums text-slate-400">{a.pct}%</span>
          </li>
        ))}
      </ul>
    </div>
  );
};
