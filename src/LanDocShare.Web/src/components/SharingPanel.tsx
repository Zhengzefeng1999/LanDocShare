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
  ArrowUpDown,
  ArrowDown,
  ArrowUp
} from 'lucide-react';
import { AdminDashboard, apiFetch, buildSharingSummary, DiscoveredLib } from '../api';
import { OrgUsersPanel } from './OrgUsersPanel';

interface Props {
  dashboard: AdminDashboard;
  onRefresh: () => void;
  onNotify: (msg: string) => void;
  onJumpToSearchLib: (ownerName: string) => void;
}

export const SharingPanel: React.FC<Props> = ({ dashboard, onRefresh, onNotify, onJumpToSearchLib }) => {
  // P2-15 同一口径（fail-closed）：isAdmin 字段缺失一律按「非管理员」处理，绝不缺省 true。
  const isAdmin = dashboard.account?.isAdmin === true;
  const isSuperAdmin = dashboard.account?.isSuperAdmin ?? false;

  const [subTab, setSubTab] = useState<'members' | 'myshare' | 'inbound'>(isAdmin ? 'members' : 'myshare');
  const [discovered, setDiscovered] = useState<DiscoveredLib[]>([]);
  const [loadingDisc, setLoadingDisc] = useState(false);
  const [syncing, setSyncing] = useState(false);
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

  // 「文档篇数」三态排序：default → desc → asc → default。
  // 排序生效时严格按有效共享篇数全局排序，不再把本机行（isSelf）钉在第一行；
  // 同篇数按在线状态（在线优先）→ 姓名 localeCompare 决出先后。
  const [docSort, setDocSort] = useState<'default' | 'desc' | 'asc'>('default');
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

  // —— 管理员专属共享贡献图表数据：按个人 / 按专业所聚合（篇数 > 0 才参与榜）——
  // 本机篇数同样使用 selfSharedDocs；本机无 Department 共享库时自然不入榜。
  const [chartOpen, setChartOpen] = useState(true);
  const [chartGroupBy, setChartGroupBy] = useState<'person' | 'dept'>('person');
  const [chartScale, setChartScale] = useState<'linear' | 'log'>('linear');
  const [chartShowAll, setChartShowAll] = useState(false);
  const chartRows = useMemo(() => {
    const byPerson = new Map<string, { label: string; online: boolean; docs: number }>();
    const byDept = new Map<string, { label: string; online: boolean; docs: number }>();
    for (const lib of discovered) {
      const docs = effectiveDocs(lib);
      if (docs <= 0) continue;
      const online = !!lib.online;
      const person = (lib.ownerName || '').trim() || '未知';
      const dept = (lib.department || '').trim() || '未知';
      const p = byPerson.get(person) ?? { label: person, online: false, docs: 0 };
      p.docs += docs;
      p.online = p.online || online;
      byPerson.set(person, p);
      const d = byDept.get(dept) ?? { label: dept, online: false, docs: 0 };
      d.docs += docs;
      d.online = d.online || online;
      byDept.set(dept, d);
    }
    const toSorted = (m: Map<string, { label: string; online: boolean; docs: number }>) =>
      [...m.values()].sort((a, b) => {
        if (b.docs !== a.docs) return b.docs - a.docs;
        if (a.online !== b.online) return a.online ? -1 : 1;
        return a.label.localeCompare(b.label, 'zh-Hans-CN');
      });
    return { person: toSorted(byPerson), dept: toSorted(byDept) };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [discovered, selfSharedDocs]);
  const activeChartRows = chartRows[chartGroupBy];
  const chartTotalDocs = activeChartRows.reduce((s, r) => s + r.docs, 0);
  const chartMaxDocs = activeChartRows[0]?.docs ?? 0;
  const chartVisibleRows = chartShowAll ? activeChartRows : activeChartRows.slice(0, 10);
  // 指标卡：全院共享总篇数 / 参与共享人数 / 覆盖专业所数 / 当前在线库数（均只统计有效共享 > 0 的条目）
  const chartMetrics = [
    { label: '全院共享总篇数', value: activeChartRows.reduce((s, r) => s + r.docs, 0) },
    { label: '参与共享人数', value: chartRows.person.length },
    { label: '覆盖专业所数', value: chartRows.dept.length },
    {
      label: '当前在线库数',
      value: discovered.filter((l) => l.online && effectiveDocs(l) > 0).length,
    },
  ];
  const chartBarWidth = (docs: number) => {
    if (docs <= 0 || chartMaxDocs <= 0) return '0%';
    const ratio =
      chartScale === 'log'
        ? Math.log10(docs + 1) / Math.log10(chartMaxDocs + 1)
        : docs / chartMaxDocs;
    return `${Math.min(100, Math.max(0, ratio) * 100)}%`;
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

                  {/* 右上两组切换：聚合维度 + 比例尺 */}
                  <div className="flex flex-wrap items-center justify-end gap-2 text-xs">
                    <div className="inline-flex rounded-lg bg-slate-100 p-0.5 dark:bg-zinc-800">
                      {(
                        [
                          ['person', '按个人贡献'],
                          ['dept', '按专业所贡献'],
                        ] as const
                      ).map(([k, label]) => (
                        <button
                          key={k}
                          type="button"
                          onClick={() => {
                            setChartGroupBy(k);
                            setChartShowAll(false);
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
                          ['linear', '线性'],
                          ['log', '对数 (log10)'],
                        ] as const
                      ).map(([k, label]) => (
                        <button
                          key={k}
                          type="button"
                          onClick={() => setChartScale(k)}
                          title={k === 'log' ? '条形宽度按 log10(篇数+1) / log10(最大+1) 计算' : '条形宽度按篇数 / 最大篇数 计算'}
                          className={`rounded-md px-2.5 py-1 font-semibold transition ${
                            chartScale === k
                              ? 'bg-white text-blue-600 shadow-xs dark:bg-zinc-900 dark:text-blue-400'
                              : 'text-slate-500 hover:text-slate-700 dark:text-zinc-400'
                          }`}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>

                  {/* 水平条形图（原生 div，无第三方图表库） */}
                  <div className="space-y-1">
                    {chartVisibleRows.length === 0 && (
                      <div className="py-6 text-center text-xs text-slate-400">暂无共享贡献数据</div>
                    )}
                    {chartVisibleRows.map((row, idx) => {
                      const isPerson = chartGroupBy === 'person';
                      return (
                        <div
                          key={row.label}
                          title={`${row.label}：共享 ${row.docs.toLocaleString('zh-CN')} 篇，占全院 ${chartPercent(row.docs)}%${
                            isPerson ? '（点击检索其资料）' : ''
                          }`}
                          onClick={isPerson ? () => onJumpToSearchLib(row.label) : undefined}
                          className={`flex items-center gap-2 rounded-lg px-2 py-1 text-xs ${
                            isPerson
                              ? 'cursor-pointer hover:bg-slate-100/80 dark:hover:bg-zinc-800/60'
                              : ''
                          }`}
                        >
                          <span className="w-6 shrink-0 text-right tabular-nums text-slate-400">{idx + 1}</span>
                          <span
                            className={`h-2 w-2 shrink-0 rounded-full ${row.online ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-zinc-600'}`}
                            title={row.online ? '在线' : '离线'}
                          />
                          <span
                            className={`w-24 shrink-0 truncate rounded-md border px-1.5 py-0.5 font-semibold ${
                              isPerson
                                ? 'border-slate-200 bg-white text-slate-800 shadow-xs dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-100'
                                : 'border-indigo-200 bg-indigo-50 text-indigo-700 dark:border-indigo-900 dark:bg-indigo-950/50 dark:text-indigo-300'
                            }`}
                          >
                            {row.label}
                          </span>
                          <div className="h-4 min-w-0 flex-1 overflow-hidden rounded bg-slate-200/70 dark:bg-zinc-800">
                            <div
                              className={`h-full rounded ${
                                isPerson ? 'bg-blue-500' : 'bg-indigo-500'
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

                  {activeChartRows.length > 10 && (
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
                    <td className="px-4 py-3 text-slate-700 dark:text-zinc-300">{lib.libName}</td>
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
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
