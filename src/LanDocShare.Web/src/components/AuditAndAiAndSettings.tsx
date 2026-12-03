import React, { useEffect, useRef, useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  CheckCircle2,
  XCircle,
  Server,
  Activity,
  Search,
  RotateCcw,
  ChevronLeft,
  ChevronRight
} from 'lucide-react';
import { AdminDashboard, ApiError, apiFetch } from '../api';

export const AuditPanel: React.FC<{
  isAdmin: boolean;
  onNotify: (msg: string) => void;
  onRefreshDashboard: () => void;
}> = ({ isAdmin, onNotify, onRefreshDashboard }) => {
  const [range, setRange] = useState<'today' | '3d' | '7d' | '30d' | 'custom'>('7d');
  const [fromDate, setFromDate] = useState('');
  const [toDate, setToDate] = useState('');
  const [visitorFilter, setVisitorFilter] = useState('');
  const [ipFilter, setIpFilter] = useState('');
  const [queryFilter, setQueryFilter] = useState('');
  const [hitFilter, setHitFilter] = useState<'all' | 'hits' | 'zero'>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | 'ok' | 'denied'>('all');
  const [page, setPage] = useState(1);
  const pageSize = 50;

  const [data, setData] = useState<{
    recentEvents: any[];
    totalCount: number;
    page: number;
    pageSize: number;
    distinctVisitors: string[];
    deniedEvents: any[];
    zeroHitTerms: { query: string; missCount: number; lastAskedAt: string }[];
    recordedTotal?: number;
    pageableLimitReached?: boolean;
    hasMore?: boolean;
    maskedCount?: number;
  }>({
    recentEvents: [],
    totalCount: 0,
    page: 1,
    pageSize,
    distinctVisitors: [],
    deniedEvents: [],
    zeroHitTerms: [],
  });

  // 「已应用的筛选条件」：表单只改这里，load 只读这里。
  // 之前 load 直接读表单状态，而 useEffect 依赖 [range, hitFilter, statusFilter]，
  // 于是只改访问人/IP/关键词时不会重新请求；点重置清空表单但 range 本来就是 7d，
  // 也不会触发刷新，结果和计数停在旧筛选上（复审报告体验项 2）。
  const [applied, setApplied] = useState({
    range: '7d',
    hitFilter: 'all',
    statusFilter: 'all',
    fromDate: '',
    toDate: '',
    visitor: '',
    ip: '',
    q: '',
  });

  // 复审第十轮 F-8：请求序号 + AbortController。只有最新一次请求可以写状态，组件卸载时中止在途请求。
  // load 只由下方 effect 调用（单一触发源）：表单操作只改 applied / page / reloadKey，不再手动 load，
  // 否则「筛选 / 重置」会双发请求，快速切换时旧响应还会覆盖新响应。
  const seqRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  const load = (targetPage: number, cond: typeof applied) => {
    const params = new URLSearchParams({
      range: cond.range,
      page: String(targetPage),
      pageSize: String(pageSize),
      hit: cond.hitFilter,
    });
    if (cond.range === 'custom') {
      if (cond.fromDate) params.set('from', cond.fromDate);
      if (cond.toDate) params.set('to', cond.toDate);
    }
    if (cond.visitor.trim()) params.set('visitor', cond.visitor.trim());
    if (isAdmin && cond.ip.trim()) params.set('ip', cond.ip.trim());
    if (cond.q.trim()) params.set('q', cond.q.trim());
    if (isAdmin && cond.statusFilter !== 'all') params.set('status', cond.statusFilter);

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const seq = ++seqRef.current;

    apiFetch(`/api/v2/admin/audit?${params.toString()}`, { signal: controller.signal })
      .then((res) => {
        if (seq !== seqRef.current || controller.signal.aborted) return;
        setData(res);
      })
      .catch((e) => {
        if (seq !== seqRef.current || controller.signal.aborted) return;
        onNotify(e?.message || '读取审计记录失败');
      });
  };

  useEffect(() => {
    load(page, applied);
  }, [applied, page, isAdmin, reloadKey]);

  useEffect(() => () => abortRef.current?.abort(), []);

  // 把表单条件应用为「已应用条件」并回到第 1 页；overrides 用于快捷按钮（如只换时间范围）。
  // 只改状态，由上面的 effect 统一发一次请求。
  const applyFilters = (targetPage = 1, overrides: Partial<typeof applied> = {}) => {
    const next: typeof applied = {
      range,
      hitFilter,
      statusFilter,
      fromDate,
      toDate,
      visitor: visitorFilter,
      ip: ipFilter,
      q: queryFilter,
      ...overrides,
    };
    setPage(targetPage);
    setApplied(next);
    // 条件完全相同时也重新请求（用户明确点了「筛选」）
    setReloadKey((k) => k + 1);
  };

  const resetFilters = () => {
    setRange('7d');
    setFromDate('');
    setToDate('');
    setVisitorFilter('');
    setIpFilter('');
    setQueryFilter('');
    setHitFilter('all');
    setStatusFilter('all');
    setPage(1);
    // 关键：一并重置「已应用条件」，否则表单清了但请求仍用旧条件
    const cleared = { range: '7d', hitFilter: 'all', statusFilter: 'all', fromDate: '', toDate: '', visitor: '', ip: '', q: '' };
    setApplied(cleared);
    setReloadKey((k) => k + 1);
  };

  // 复审第八轮 #3 / 第九轮 #2（第十轮 T4）：翻页以服务端 hasMore 为准，不再附加本地禁用条件；
  // 只有旧服务端（单库路径不下发 hasMore）才回退到按 totalCount 估算。
  const hasMoreFromServer = typeof data.hasMore === 'boolean' ? data.hasMore : null;
  const canGoNext = hasMoreFromServer ?? (page * pageSize < (data.totalCount || 0));
  // 「另有 N 条较早记录未参与分页」只在服务端明确表示已到取数上限（pageableLimitReached）
  // 或已翻到底（hasMore=false）却仍有未取到的记录时提示；还能翻页时不能把这些行说成「未参与分页」。
  const unpageableCount = Math.max(0, (data.recordedTotal ?? 0) - (data.totalCount ?? 0));
  const showUnpageableNote =
    unpageableCount > 0 && (data.pageableLimitReached === true || hasMoreFromServer === false);

  return (
    <div className="space-y-5">
      <div className={`grid grid-cols-1 gap-5 ${isAdmin ? 'lg:grid-cols-2' : ''}`}>
        {/* 0 命中资料缺口榜：等价于「别人搜了什么」，仅管理员可见 */}
        {isAdmin && (
        <div className="rounded-2xl border border-slate-200/90 bg-white p-5 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
            📊 零命中检索热词榜（团队资料缺口线索）
          </h3>
          <p className="mt-0.5 text-xs text-slate-500">
            同事或 AI 助手搜过但你库里没有命中的关键词（按上方所选时间范围统计，系统最多保留 30 天）
          </p>
          <div className="mt-3 divide-y divide-slate-100 text-xs dark:divide-zinc-800">
            {data.zeroHitTerms.length === 0 && (
              <div className="py-8 text-center text-slate-400">当前时间范围内暂无 0 命中查询记录</div>
            )}
            {data.zeroHitTerms.map((z, i) => (
              <div key={i} className="flex items-center justify-between py-2">
                <span className="font-medium text-slate-800 dark:text-zinc-200">“{z.query}”</span>
                <span className="text-slate-400">
                  未命中 {z.missCount} 次 · 最近 {z.lastAskedAt}
                </span>
              </div>
            ))}
          </div>
        </div>
        )}

        {/* 被拦截的访问尝试（仅管理员/超级管理员可见） */}
        {isAdmin && (
          <div className="rounded-2xl border border-slate-200/90 bg-white p-5 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
              🛡️ 最近被拒访问记录（未登记 IP / 越权拦截）
            </h3>
            <p className="mt-0.5 text-xs text-slate-500">
              未在中心部门花名册中的 IP 会自动拦截；如本部门同事更换了办公 IP，请在「共享与成员管理」中更新其登记 IP
            </p>
            <div className="mt-3 max-h-64 divide-y divide-slate-100 overflow-y-auto text-xs dark:divide-zinc-800">
              {data.deniedEvents.length === 0 && (
                <div className="py-8 text-center text-slate-400">暂无未授权拦截记录</div>
              )}
              {data.deniedEvents.map((ev) => (
                <div key={ev.id} className="flex items-center justify-between gap-2 py-2">
                  <div>
                    <span className="rounded bg-rose-50 px-1.5 py-0.5 font-mono font-semibold text-rose-700">
                      HTTP {ev.status}
                    </span>
                    <span className="ml-2 font-mono text-slate-800 dark:text-zinc-200">{ev.ip}</span>
                    {ev.name && ev.name !== '-' && <span className="ml-1 text-slate-500">({ev.name})</span>}
                    <div className="mt-0.5 text-[11px] text-slate-400">
                      {ev.ts} · {ev.api}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* 检索审计流水（支持 30 天保留、快捷时间范围与多字段筛选） */}
      <div className="rounded-2xl border border-slate-200/90 bg-white p-5 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
              {isAdmin ? '实时检索访问流水' : '我的库被访问情况'}
            </h3>
            <p className="text-[11px] text-slate-400">
              {/* P2-17：多库聚合时 totalCount 是「可分页总数」，recordedTotal 才是各库真实总量；
                  只显示前者会让人以为记录丢了。 */}
              系统自动仅保留最近 30 天访问记录 · 当前共 {data.recordedTotal ?? data.totalCount} 条匹配记录
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            {(
              [
                ['today', '今天'],
                ['3d', '近三天'],
                ['7d', '近 7 天'],
                ['30d', '近 30 天'],
                ['custom', '自定义'],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                // 复审第十轮 F-7：快捷范围按钮要立即以新范围重新请求（之前只改高亮、不刷新）
                onClick={() => {
                  setRange(k);
                  applyFilters(1, { range: k });
                }}
                className={`rounded-lg px-2.5 py-1 font-semibold transition ${
                  range === k
                    ? 'bg-blue-600 text-white'
                    : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-zinc-800 dark:text-zinc-300'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {/* 多维度筛选栏 */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            applyFilters(1);
          }}
          className={`mb-4 grid grid-cols-1 gap-2 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 text-xs sm:grid-cols-2 ${
            // P1-9a：普通用户也开放「访问人」「查询词」筛选（后端对非管理员会自动限定为点名本机库的记录），
            // 普通用户共 4 项：访问人 / 查询词 / 命中情况 / 操作按钮。
            isAdmin ? 'lg:grid-cols-6' : 'lg:grid-cols-4'
          } dark:border-zinc-800 dark:bg-zinc-800/40`}
        >
          {range === 'custom' && (
            <div className="flex items-center gap-1.5 sm:col-span-2">
              <input
                type="date"
                aria-label="开始日期"
                value={fromDate}
                onChange={(e) => setFromDate(e.target.value)}
                className="w-full rounded-lg border border-slate-200 bg-white px-2 py-1.5 dark:border-zinc-700 dark:bg-zinc-900"
              />
              <span className="text-slate-400">至</span>
              <input
                type="date"
                aria-label="结束日期"
                value={toDate}
                onChange={(e) => setToDate(e.target.value)}
                className="w-full rounded-lg border border-slate-200 bg-white px-2 py-1.5 dark:border-zinc-700 dark:bg-zinc-900"
              />
            </div>
          )}

          {/* P1-9a：访问人筛选对所有用户开放。管理员可看全员 distinctVisitors 联想；
              普通用户输入后由后端限定为「点名我库」的记录（P2-8 探针下推），联想列表为空不报错。 */}
          <div>
            <input
              list="audit-visitors-list"
              value={visitorFilter}
              onChange={(e) => setVisitorFilter(e.target.value)}
              placeholder="按访问人筛选…"
              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 dark:border-zinc-700 dark:bg-zinc-900"
            />
            <datalist id="audit-visitors-list">
              {data.distinctVisitors.map((v) => (
                <option key={v} value={v} />
              ))}
            </datalist>
          </div>

          {isAdmin && (
            <input
              type="text"
              value={ipFilter}
              onChange={(e) => setIpFilter(e.target.value)}
              placeholder="按来源 IP 筛选…"
              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono dark:border-zinc-700 dark:bg-zinc-900"
            />
          )}

          {/* P1-9a：查询词筛选对所有用户开放（来源 IP 与状态筛选仍仅管理员可见） */}
          <input
            type="search"
            value={queryFilter}
            onChange={(e) => setQueryFilter(e.target.value)}
            placeholder="按查询词 / 接口筛选…"
            className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 dark:border-zinc-700 dark:bg-zinc-900"
          />

          <select
            aria-label="按命中数筛选"
            value={hitFilter}
            onChange={(e) => {
              setHitFilter(e.target.value as any);
              applyFilters(1, { hitFilter: e.target.value as typeof hitFilter });
            }}
            className="w-full rounded-lg border border-slate-200 bg-white px-2 py-1.5 dark:border-zinc-700 dark:bg-zinc-900"
          >
            <option value="all">全部命中情况</option>
            <option value="hits">仅看有命中 (&gt;0)</option>
            <option value="zero">仅看零命中 (0)</option>
          </select>

          {isAdmin && (
            <select
              aria-label="按状态筛选"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as any);
                applyFilters(1, { statusFilter: e.target.value as typeof statusFilter });
              }}
              className="w-full rounded-lg border border-slate-200 bg-white px-2 py-1.5 dark:border-zinc-700 dark:bg-zinc-900"
            >
              <option value="all">全部状态</option>
              <option value="ok">仅看正常 (200)</option>
              <option value="denied">仅看拦截 (&gt;=400)</option>
            </select>
          )}

          <div className="flex items-center gap-1.5">
            <button
              type="submit"
              className="inline-flex flex-1 items-center justify-center gap-1 rounded-lg bg-blue-600 px-3 py-1.5 font-semibold text-white hover:bg-blue-700"
            >
              <Search className="h-3.5 w-3.5" />
              筛选
            </button>
            <button
              type="button"
              onClick={resetFilters}
              title="重置筛选条件"
              className="inline-flex items-center justify-center rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-slate-600 hover:bg-slate-100 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300"
            >
              <RotateCcw className="h-3.5 w-3.5" />
            </button>
          </div>
        </form>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500 dark:border-zinc-800">
                <th className="py-2 pr-3">时间</th>
                {/* 第九轮 #7b / 第十轮 T2：普通库主也显示访问人与查询词——按行判断服务端是否允许展示 */}
                <th className="px-3 py-2">访问人</th>
                {isAdmin && <th className="px-3 py-2">来源 IP</th>}
                <th className="px-3 py-2">接口 / 查询词</th>
                <th className="px-3 py-2">命中数</th>
                <th className="py-2 pl-3">状态</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-zinc-800">
              {data.recentEvents.length === 0 && (
                <tr>
                  {/* 普通用户没有「来源 IP」列：时间、访问人、接口/查询词、命中数、状态 = 5 列（复审 R10：此前写的是 4） */}
                  <td colSpan={isAdmin ? 6 : 5} className="py-8 text-center text-slate-400">
                    当前筛选条件下暂无访问记录
                  </td>
                </tr>
              )}
              {data.recentEvents.map((ev) => {
                // 服务端 BuildAuditPayload 对普通用户的泛搜记录返回 name="已保护隐私" 且 query/dir/ip 为空；
                // 点名只搜本机某个库的记录保留 name/query/dir（这是产品允许展示的）。
                // P1-9a：脱敏占位行不再渲染灰色「（已隐藏）」占位，直接整行跳过，列表只保留有信息量的记录。
                const rowHidden = !isAdmin && (!ev.name || ev.name === '已保护隐私');
                if (rowHidden) return null;
                return (
                <tr key={ev.id}>
                  <td className="py-2 pr-3 font-mono whitespace-nowrap text-slate-400">{ev.ts}</td>
                  <td className="px-3 py-2 font-medium text-slate-800 dark:text-zinc-200">
                    {ev.name || '—'}
                  </td>
                  {isAdmin && <td className="px-3 py-2 font-mono text-slate-500">{ev.ip}</td>}
                  <td className="px-3 py-2">
                    {ev.query ? (
                      isAdmin ? (
                        <span>
                          搜 <strong className="text-blue-600 dark:text-blue-400">“{ev.query}”</strong>
                          {ev.dir ? ` (目录: ${ev.dir})` : ''}
                        </span>
                      ) : (
                        // 普通库主：默认收起，点开看查询词，保持列表简洁
                        <details className="text-slate-600 dark:text-zinc-300">
                          <summary className="cursor-pointer text-blue-600 hover:underline dark:text-blue-400">查询详情</summary>
                          <div className="mt-1 rounded-lg bg-slate-50 px-2 py-1 dark:bg-zinc-800/60">
                            搜 <strong className="text-blue-600 dark:text-blue-400">“{ev.query}”</strong>
                            {ev.dir ? <span className="text-slate-500">（目录: {ev.dir}）</span> : null}
                          </div>
                        </details>
                      )
                    ) : (
                      <span className="font-mono text-slate-500">{ev.api || '—'}</span>
                    )}
                  </td>
                  <td className="px-3 py-2 font-mono">{ev.count}</td>
                  <td className="py-2 pl-3">
                    <span className={ev.status < 400 ? 'text-emerald-600' : 'font-semibold text-rose-600'}>
                      {ev.status}
                    </span>
                  </td>
                </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {/* 分页 */}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-3 text-xs text-slate-500 dark:border-zinc-800">
          <span>
            第 {page} 页（每页 {pageSize} 条，本次范围 {data.recordedTotal ?? data.totalCount ?? 0} 条
            {/* P2-17：多库聚合的取数上限实际是 5000 条（needed = min(page*pageSize+1, 5000)），
                原来写「最近 1000 条」会让人以为翻两页就到头了。 */}
            {showUnpageableNote ? `，另有 ${unpageableCount} 条较早记录未参与分页（服务端最多取最近 5000 条）` : ''}
            ）
          </span>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 font-medium hover:bg-slate-50 disabled:opacity-40 dark:border-zinc-700"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              上一页
            </button>
            <button
              type="button"
              disabled={!canGoNext}
              onClick={() => setPage((p) => p + 1)}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 font-medium hover:bg-slate-50 disabled:opacity-40 dark:border-zinc-700"
            >
              下一页
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

export const SettingsAndFencePanel: React.FC<{
  dashboard: AdminDashboard;
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}> = ({ dashboard, onRefresh, onNotify }) => {
  const cfg = dashboard.config;
  const env = dashboard.environment;

  const [ownerName, setOwnerName] = useState(cfg.ownerName);
  const [department, setDepartment] = useState(cfg.department || '');
  const [registryUrl, setRegistryUrl] = useState(cfg.registryUrl || '');
  const [backupRegistryUrls, setBackupRegistryUrls] = useState((cfg.backupRegistryUrls || []).join(', '));
  const [enforceIntranet, setEnforceIntranet] = useState(cfg.fence?.enforceIntranetOnly ?? false);
  const [requireAnchor, setRequireAnchor] = useState(cfg.fence?.requireAnchorProbe ?? false);
  const [allowedCidrs, setAllowedCidrs] = useState((cfg.fence?.allowedIntranetCidrs ?? []).join(', '));
  const [deniedCidrs, setDeniedCidrs] = useState((cfg.fence?.deniedCidrs ?? []).join(', '));
  const [ocrScanned, setOcrScanned] = useState(cfg.ocrScannedPdfs);
  const [idleOnly, setIdleOnly] = useState(cfg.idleOnlyHeavyConversion);
  // v1.3.2 #4：大文件转换上限（分类型可配；普通成员作为本机库主也可修改，不要求中心管理员）
  const [maxPdfTextMb, setMaxPdfTextMb] = useState(String(cfg.maxPdfTextMb ?? 200));
  const [maxPdfOcrMb, setMaxPdfOcrMb] = useState(String(cfg.maxPdfOcrMb ?? 100));
  const [maxOfficeDocMb, setMaxOfficeDocMb] = useState(String(cfg.maxOfficeDocMb ?? 100));
  const [maxLegacyOfficeMb, setMaxLegacyOfficeMb] = useState(String(cfg.maxLegacyOfficeMb ?? 200));
  const [maxPlainTextMb, setMaxPlainTextMb] = useState(String(cfg.maxPlainTextMb ?? 20));
  const [maxFlatOpcMillionChars, setMaxFlatOpcMillionChars] = useState(String(cfg.maxFlatOpcMillionChars ?? 128));
  const [autostart, setAutostart] = useState(dashboard.autostartEnabled);
  const [enableHub, setEnableHub] = useState(cfg.enableHubServer);
  const [hubPort, setHubPort] = useState(String(cfg.hubPort));
  const [hubRosterPublic, setHubRosterPublic] = useState(cfg.hubRosterPublic);
  const [hubCertPath, setHubCertPath] = useState(cfg.hubCertPath || '');
  const [hubCertPassword, setHubCertPassword] = useState('');
  const hubUsesHttps = !!(dashboard as any).hubUsesHttps;
  const hubCertError = ((dashboard as any).hubCertError as string) || '';
  const hubCertPasswordSet = !!(dashboard as any).hubCertPasswordSet;
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<ApiError | null>(null);
  const [saveWarnings, setSaveWarnings] = useState<string[]>([]);

  // 复审第十轮 F-9：只提交用户真正改过的字段。
  // 之前「base 取实时 props、cur 取挂载时的表单」→ 3 秒轮询把托盘里改的开机自启刷进 props 后，
  // 旧表单值就被当成「用户改动」提交回去，外部改动被回滚。
  // 现在：用户没碰过的字段始终跟随最新 props（下方 effect 同步），提交时「实时 props vs 表单」的差集就正好是用户改动。
  const snapshotOf = (d: AdminDashboard) => ({
    ownerName: d.config.ownerName || '',
    department: d.config.department || '',
    registryUrl: d.config.registryUrl || '',
    backupRegistryUrlsText: (d.config.backupRegistryUrls || []).join(', '),
    ocrScannedPdfs: d.config.ocrScannedPdfs,
    idleOnlyHeavyConversion: d.config.idleOnlyHeavyConversion,
    maxPdfTextMb: String(d.config.maxPdfTextMb ?? 200),
    maxPdfOcrMb: String(d.config.maxPdfOcrMb ?? 100),
    maxOfficeDocMb: String(d.config.maxOfficeDocMb ?? 100),
    maxLegacyOfficeMb: String(d.config.maxLegacyOfficeMb ?? 200),
    maxPlainTextMb: String(d.config.maxPlainTextMb ?? 20),
    maxFlatOpcMillionChars: String(d.config.maxFlatOpcMillionChars ?? 128),
    autostart: d.autostartEnabled,
    enableHubServer: d.config.enableHubServer,
    hubPort: String(d.config.hubPort),
    hubRosterPublic: d.config.hubRosterPublic,
    enforceIntranetOnly: d.config.fence?.enforceIntranetOnly ?? false,
    requireAnchorProbe: d.config.fence?.requireAnchorProbe ?? false,
    allowedCidrsText: (d.config.fence?.allowedIntranetCidrs ?? []).join(', '),
    deniedCidrsText: (d.config.fence?.deniedCidrs ?? []).join(', '),
    hubCertPath: d.config.hubCertPath || '',
    hubCertPassword: '',
  });
  type SettingsSnapshot = ReturnType<typeof snapshotOf>;
  const formGetters: Record<keyof SettingsSnapshot, () => unknown> = {
    ownerName: () => ownerName,
    department: () => department,
    registryUrl: () => registryUrl,
    backupRegistryUrlsText: () => backupRegistryUrls,
    ocrScannedPdfs: () => ocrScanned,
    idleOnlyHeavyConversion: () => idleOnly,
    maxPdfTextMb: () => maxPdfTextMb,
    maxPdfOcrMb: () => maxPdfOcrMb,
    maxOfficeDocMb: () => maxOfficeDocMb,
    maxLegacyOfficeMb: () => maxLegacyOfficeMb,
    maxPlainTextMb: () => maxPlainTextMb,
    maxFlatOpcMillionChars: () => maxFlatOpcMillionChars,
    autostart: () => autostart,
    enableHubServer: () => enableHub,
    hubPort: () => String(hubPort),
    hubRosterPublic: () => hubRosterPublic,
    enforceIntranetOnly: () => enforceIntranet,
    requireAnchorProbe: () => requireAnchor,
    allowedCidrsText: () => allowedCidrs,
    deniedCidrsText: () => deniedCidrs,
    hubCertPath: () => hubCertPath,
    hubCertPassword: () => hubCertPassword,
  };
  // 各字段类型不同（string/boolean），按快照值统一写入
  const formSetters: Record<keyof SettingsSnapshot, (v: any) => void> = {
    ownerName: setOwnerName,
    department: setDepartment,
    registryUrl: setRegistryUrl,
    backupRegistryUrlsText: setBackupRegistryUrls,
    ocrScannedPdfs: setOcrScanned,
    idleOnlyHeavyConversion: setIdleOnly,
    maxPdfTextMb: setMaxPdfTextMb,
    maxPdfOcrMb: setMaxPdfOcrMb,
    maxOfficeDocMb: setMaxOfficeDocMb,
    maxLegacyOfficeMb: setMaxLegacyOfficeMb,
    maxPlainTextMb: setMaxPlainTextMb,
    maxFlatOpcMillionChars: setMaxFlatOpcMillionChars,
    autostart: setAutostart,
    enableHubServer: setEnableHub,
    hubPort: setHubPort,
    hubRosterPublic: setHubRosterPublic,
    enforceIntranetOnly: setEnforceIntranet,
    requireAnchorProbe: setRequireAnchor,
    allowedCidrsText: setAllowedCidrs,
    deniedCidrsText: setDeniedCidrs,
    hubCertPath: setHubCertPath,
    hubCertPassword: setHubCertPassword,
  };
  const lastSnapshotRef = useRef(snapshotOf(dashboard));
  useEffect(() => {
    const next = snapshotOf(dashboard);
    const prev = lastSnapshotRef.current;
    (Object.keys(next) as (keyof SettingsSnapshot)[]).forEach((key) => {
      if (key === 'hubCertPassword') return; // 口令不回传，永不同步
      if (prev[key] === next[key]) return;
      // 表单值仍等于「上一次展示给用户的值」= 用户没改过 → 跟随最新 props；改过则保留用户输入
      if (formGetters[key]() === prev[key]) formSetters[key](next[key]);
    });
    lastSnapshotRef.current = next;
  }, [dashboard]);

  const saveAll = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setSaveError(null);
    setSaveWarnings([]);
    try {
      // 只提交与本页初始值不同的字段。
      // 整份提交会覆盖掉「系统托盘里刚改的开机自启」等外部改动（复审报告体验项 2）。
      const patch: Record<string, unknown> = {};
      // 提交时的实时 props（未改动的字段已由上方 effect 同步成同样的值）
      const base = snapshotOf(dashboard);
      const cur: SettingsSnapshot = {
        ownerName, department, registryUrl,
        backupRegistryUrlsText: backupRegistryUrls,
        ocrScannedPdfs: ocrScanned,
        idleOnlyHeavyConversion: idleOnly,
        maxPdfTextMb,
        maxPdfOcrMb,
        maxOfficeDocMb,
        maxLegacyOfficeMb,
        maxPlainTextMb,
        maxFlatOpcMillionChars,
        autostart,
        enableHubServer: enableHub,
        hubPort: String(hubPort),
        hubRosterPublic,
        enforceIntranetOnly: enforceIntranet,
        requireAnchorProbe: requireAnchor,
        allowedCidrsText: allowedCidrs,
        deniedCidrsText: deniedCidrs,
        hubCertPath,
        hubCertPassword,
      };
      // 口令留空表示不修改，不能当成「改成空口令」
      if (!hubCertPassword.trim()) delete (cur as any).hubCertPassword;
      for (const key of Object.keys(cur) as (keyof typeof cur)[]) {
        if (cur[key] !== base[key]) patch[key] = cur[key];
      }
      const fencePatch: Record<string, unknown> = {};
      for (const key of ['enforceIntranetOnly', 'requireAnchorProbe', 'allowedCidrsText', 'deniedCidrsText'] as const) {
        if (key in patch) {
          fencePatch[key] = patch[key];
          delete patch[key];
        }
      }
      if (Object.keys(fencePatch).length > 0) patch.fence = fencePatch;
      if (patch.hubPort !== undefined) patch.hubPort = Number(patch.hubPort);
      // v1.3.2 #4：限额字段是数字型，字符串输入转成数字再提交（服务端再做范围裁剪）
      for (const k of ['maxPdfTextMb', 'maxPdfOcrMb', 'maxOfficeDocMb', 'maxLegacyOfficeMb', 'maxPlainTextMb', 'maxFlatOpcMillionChars'] as const) {
        if (patch[k] !== undefined) {
          const n = Number(patch[k]);
          if (!Number.isFinite(n)) delete (patch as Record<string, unknown>)[k];
          else patch[k] = n;
        }
      }
      if (Object.keys(patch).length === 0) {
        onNotify('没有需要保存的改动');
        setSaving(false);
        return;
      }
      const certChanged = 'hubCertPath' in patch || 'hubCertPassword' in patch;
      const result = await apiFetch<{ warnings?: string[] }>('/api/v2/admin/settings', {
        method: 'POST',
        body: JSON.stringify(patch),
      });
      setSaveWarnings(result.warnings ?? []);
      if (certChanged) {
        // P3-9：口令不能被无限期留在组件内存里。保存成功后立刻清空输入框里的明文；
        // 服务端已存下（DPAPI 加密），下次回写走「留空 = 不修改」的语义。
        setHubCertPassword('');
        onNotify('证书设置已保存，登记中心正在按新配置重启；如未生效请稍候查看状态');
      } else if (!result.warnings?.length) {
        onNotify('设置已保存');
      }
      onRefresh();
    } catch (err) {
      const error = err instanceof ApiError ? err : new ApiError(err instanceof Error ? err.message : '保存设置失败');
      setSaveError(error);
      if (error.field) document.getElementById(error.field)?.focus();
    } finally {
      setSaving(false);
    }
  };

  const fieldError = (field: string) => saveError?.field === field && (
    <p role="alert" id={field + '-error'} className="mt-1 text-xs text-rose-700 dark:text-rose-300">{saveError.message}</p>
  );
  const inputErrorProps = (field: string) => ({
    id: field,
    'aria-invalid': saveError?.field === field || undefined,
    'aria-describedby': saveError?.field === field ? field + '-error' : undefined,
  });

  return (
    <form onSubmit={saveAll} className="space-y-5">
      {/* 1. 强制内网运行围栏 */}
      <div className="rounded-2xl border border-slate-200/90 bg-white p-6 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            {dashboard.fence?.isAllowedToShare ? (
              <ShieldCheck className="h-5 w-5 text-emerald-600" />
            ) : (
              <ShieldAlert className="h-5 w-5 text-amber-600" />
            )}
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-zinc-100">
                强制单位内网运行围栏（家庭网 / 公共热点自动熔断锁死）
              </h3>
              <p className="text-xs text-slate-500">{dashboard.fence?.reason || '围栏状态未知'}</p>
            </div>
          </div>

          <span
            className={`rounded-full px-3 py-1 text-xs font-semibold ${
              dashboard.fence?.isAllowedToShare
                ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300'
                : 'bg-amber-100 text-amber-800'
            }`}
          >
            {dashboard.fence?.isAllowedToShare ? '内网围栏已通过' : '离网熔断保护中'}
          </span>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-4 text-xs md:grid-cols-2">
          <div>
            <label htmlFor="fence.allowedCidrsText" className="mb-1 block font-semibold text-slate-700 dark:text-zinc-300">
              允许的单位内网网段（含办公有线 + 内部办公 Wi-Fi 网段，默认拒绝 192.168.0.0/16 家用网）
            </label>
            <input
              {...inputErrorProps('fence.allowedCidrsText')}
              type="text"
              value={allowedCidrs}
              onChange={(e) => setAllowedCidrs(e.target.value)}
              className="w-full rounded-xl border border-slate-200 px-3 py-2 font-mono dark:border-zinc-700 dark:bg-zinc-800"
            />
            {fieldError('fence.allowedCidrsText')}
          </div>
          <div>
            <label htmlFor="fence.deniedCidrsText" className="mb-1 block font-semibold text-slate-700 dark:text-zinc-300">
              显式拒绝的黑名单网段（优先级最高，含个人手机热点段）
            </label>
            <input
              {...inputErrorProps('fence.deniedCidrsText')}
              type="text"
              value={deniedCidrs}
              onChange={(e) => setDeniedCidrs(e.target.value)}
              className="w-full rounded-xl border border-slate-200 px-3 py-2 font-mono dark:border-zinc-700 dark:bg-zinc-800"
            />
            {fieldError('fence.deniedCidrsText')}
          </div>
        </div>

        <div className="mt-3 flex flex-wrap gap-6 text-xs">
          <label className="inline-flex items-center gap-2 font-medium text-slate-700 dark:text-zinc-300">
            <input
              type="checkbox"
              checked={enforceIntranet}
              onChange={(e) => setEnforceIntranet(e.target.checked)}
              className="rounded text-blue-600"
            />
            强制仅在单位内网环境开放共享（强烈建议保持开启）
          </label>
          <label className="inline-flex items-center gap-2 font-medium text-slate-700 dark:text-zinc-300">
            <input
              type="checkbox"
              checked={requireAnchor}
              onChange={(e) => setRequireAnchor(e.target.checked)}
              className="rounded text-blue-600"
            />
            叠加院内登记中心公钥签名锚点校验（防止外部路由器撞同号私有网段）
          </label>
        </div>
      </div>

      {/* 2. 本机环境体检面板 */}
      <div className="rounded-2xl border border-slate-200/90 bg-white p-6 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
        <div className="mb-3 flex items-center gap-2">
          <Activity className="h-4 w-4 text-blue-600" />
          <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
            本机透明加密与扫描件转换环境体检
          </h3>
        </div>
        <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
          {[
            { ok: env.hasOfficeOrWpsWriter, title: 'Word / WPS 文字 COM', desc: env.writerProvider },
            { ok: env.hasPowerPointOrWpp, title: 'PPT / WPP 演示 COM', desc: env.pptProvider },
            {
              ok: env.hasAdobeAcrobat || env.hasDisguisePdfTool,
              title: '加密 PDF 提取通道',
              desc: env.hasAdobeAcrobat ? 'Adobe Acrobat 原生可用' : env.hasDisguisePdfTool ? '辅助工具可用' : '仅明文 PDF（未装 Acrobat）',
            },
            {
              ok: env.hasWindowsNativeOcr || env.hasTesseractFallback,
              title: '扫描件中文 OCR',
              desc: env.ocrDescription,
            },
          ].map((item, idx) => (
            <div
              key={idx}
              className="rounded-xl border border-slate-200/80 bg-slate-50/60 p-3 dark:border-zinc-800 dark:bg-zinc-800/40"
            >
              <div className="flex items-center gap-1.5 font-semibold text-slate-800 dark:text-zinc-200">
                {item.ok ? (
                  <CheckCircle2 className="h-4 w-4 text-emerald-600" />
                ) : (
                  <XCircle className="h-4 w-4 text-amber-500" />
                )}
                {item.title}
              </div>
              <div className="mt-1 text-slate-500">{item.desc}</div>
            </div>
          ))}
        </div>
      </div>

      {/* 3. 基本身份、调度与一键登记中心（Hub）模式 */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="rounded-2xl border border-slate-200/90 bg-white p-6 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
          <h3 className="mb-3 text-sm font-semibold text-slate-900 dark:text-zinc-100">个人身份与后台转换策略</h3>
          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="mb-1 block font-semibold text-slate-700 dark:text-zinc-300">我的姓名</label>
                <input
                  type="text"
                  value={ownerName}
                  onChange={(e) => setOwnerName(e.target.value)}
                  className="w-full rounded-xl border border-slate-200 px-3 py-2 dark:border-zinc-700 dark:bg-zinc-800"
                />
              </div>
              <div>
                <label className="mb-1 block font-semibold text-slate-700 dark:text-zinc-300">所属专业所</label>
                <input
                  type="text"
                  value={department}
                  onChange={(e) => setDepartment(e.target.value)}
                  placeholder="如：水文所"
                  className="w-full rounded-xl border border-slate-200 px-3 py-2 dark:border-zinc-700 dark:bg-zinc-800"
                />
              </div>
            </div>

            <div>
              <label htmlFor="registryUrl" className="mb-1 block font-semibold text-slate-700 dark:text-zinc-300">
                院内主登记中心地址（用于跨子网与办公 Wi-Fi 互发现，留空则仅用同子网自动发现）
              </label>
              <input
                {...inputErrorProps('registryUrl')}
                type="text"
                value={registryUrl}
                onChange={(e) => setRegistryUrl(e.target.value)}
                placeholder="例如：https://10.0.0.10:8769"
                className="w-full rounded-xl border border-slate-200 px-3 py-2 font-mono dark:border-zinc-700 dark:bg-zinc-800"
              />
              {fieldError('registryUrl')}
              <div className="mt-1 text-[11px] text-slate-400">当前中心状态：{dashboard.registryStatus}</div>
            </div>

            <div>
              <label htmlFor="backupRegistryUrlsText" className="mb-1 block font-semibold text-slate-700 dark:text-zinc-300">
                协同 / 备用登记中心地址（多个用逗号分隔，可同时兼容旧版中心）
              </label>
              <input
                {...inputErrorProps('backupRegistryUrlsText')}
                type="text"
                value={backupRegistryUrls}
                onChange={(e) => setBackupRegistryUrls(e.target.value)}
                placeholder="例如：https://10.0.0.10:8769"
                className="w-full rounded-xl border border-slate-200 px-3 py-2 font-mono dark:border-zinc-700 dark:bg-zinc-800"
              />
              {fieldError('backupRegistryUrlsText')}
              <div className="mt-1 text-[11px] text-slate-400">
                开启本机中心后会自动从上述地址同步协同管理员账号并桥接旧版在线库
              </div>
            </div>

            <div>
              <label htmlFor="hubCertPath" className="mb-1 block font-semibold text-slate-700 dark:text-zinc-300">
                中心 HTTPS 证书（PFX 路径，留空则登记中心走 HTTP）
              </label>
              <input
                id="hubCertPath"
                type="text"
                value={hubCertPath}
                onChange={(e) => setHubCertPath(e.target.value)}
                placeholder="例如：D:\LanDocShare-v1\certs\hub.pfx"
                aria-invalid={saveError?.field === 'hubCertPath' || undefined}
                aria-describedby={saveError?.field === 'hubCertPath' ? 'hubCertPath-error' : undefined}
                className="w-full rounded-xl border border-slate-200 px-3 py-2 font-mono dark:border-zinc-700 dark:bg-zinc-800"
              />
              {/* P2-17：证书路径是后端会做校验的字段（证书校验未通过时返回 field=hubCertPath），
                  此前这一项没有 fieldError，报错只显示在页面底部的通用提示里，用户不知道是哪个输入框的问题。 */}
              {fieldError('hubCertPath')}
              <div className="mt-1 text-[11px] text-slate-400">
                {hubUsesHttps
                  ? '当前已启用 HTTPS。客户端按 site_defaults.json 里的证书指纹校验。'
                  : '当前为 HTTP，一次性激活码会明文过网，建议配置证书。'}
                {hubCertError && <span className="ml-1 text-rose-600">{hubCertError}</span>}
              </div>
              <label htmlFor="hubCertPass" className="mt-2 mb-1 block font-semibold text-slate-700 dark:text-zinc-300">
                证书口令（留空表示不修改）
              </label>
              <input
                id="hubCertPass"
                type="password"
                value={hubCertPassword}
                onChange={(e) => setHubCertPassword(e.target.value)}
                placeholder={hubCertPasswordSet ? '已设置（留空保持不变）' : '未设置'}
                className="w-full rounded-xl border border-slate-200 px-3 py-2 font-mono dark:border-zinc-700 dark:bg-zinc-800"
              />
            </div>

            <div className="space-y-2 pt-1">
              <label className="flex items-center gap-2 font-medium text-slate-700 dark:text-zinc-300">
                <input
                  type="checkbox"
                  checked={ocrScanned}
                  onChange={(e) => setOcrScanned(e.target.checked)}
                  className="rounded text-blue-600"
                />
                自动对扫描件 PDF 执行中文 OCR 识别
              </label>
              <label className="flex items-center gap-2 font-medium text-slate-700 dark:text-zinc-300">
                <input
                  type="checkbox"
                  checked={idleOnly}
                  onChange={(e) => setIdleOnly(e.target.checked)}
                  className="rounded text-blue-600"
                />
                重度加密转换仅在离开电脑空闲 5 分钟/锁屏时自动运行（明文文档始终实时秒级入库）
              </label>
              <label className="flex items-center gap-2 font-medium text-slate-700 dark:text-zinc-300">
                <input
                  type="checkbox"
                  checked={autostart}
                  onChange={(e) => setAutostart(e.target.checked)}
                  className="rounded text-blue-600"
                />
                随 Windows 开机自动后台驻留托盘运行
              </label>
            </div>

            {/* v1.3.2 #4：大文件转换上限（分类型可配；普通成员作为本机库主也可修改） */}
            <div className="mt-3 rounded-xl border border-slate-200/80 bg-slate-50/60 p-3 dark:border-zinc-800 dark:bg-zinc-800/40">
              <div className="mb-1 text-xs font-semibold text-slate-700 dark:text-zinc-200">大文件转换上限</div>
              <p className="mb-2 text-[11px] leading-relaxed text-slate-500 dark:text-zinc-400">
                超过上限的文档会记入失败清单（不会卡住整轮扫描）。调高后保存，之前被上限拦住的文档会自动重新排队；也可以在知识库卡片里对单篇用「提高本篇限额并重试」。
              </p>
              <div className="grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-3">
                {([
                  ['maxPdfTextMb', setMaxPdfTextMb, maxPdfTextMb, 'PDF 明文（文字层）', 20, 2048],
                  ['maxPdfOcrMb', setMaxPdfOcrMb, maxPdfOcrMb, 'PDF 扫描件 OCR', 10, 1024],
                  ['maxOfficeDocMb', setMaxOfficeDocMb, maxOfficeDocMb, 'Word/PPT OOXML', 10, 1024],
                  ['maxLegacyOfficeMb', setMaxLegacyOfficeMb, maxLegacyOfficeMb, 'doc/wps/ppt/dps', 10, 1024],
                  ['maxPlainTextMb', setMaxPlainTextMb, maxPlainTextMb, 'txt/md 纯文本', 1, 256],
                  ['maxFlatOpcMillionChars', setMaxFlatOpcMillionChars, maxFlatOpcMillionChars, '加密 Word 内容（百万字符）', 16, 512],
                ] as const).map(([key, setter, value, label, min, max]) => (
                  <label key={key} htmlFor={'limit-' + key} className="block text-[11px] font-medium text-slate-600 dark:text-zinc-400">
                    {label}
                    <div className="mt-0.5 flex items-center gap-1">
                      <input
                        id={'limit-' + key}
                        type="number"
                        min={min}
                        max={max}
                        value={value}
                        onChange={(e) => setter(e.target.value)}
                        className="w-full rounded-lg border border-slate-200 px-2 py-1 font-mono text-xs focus:border-blue-500 focus:outline-none dark:border-zinc-700 dark:bg-zinc-900"
                      />
                      <span className="shrink-0 text-slate-400">{key === 'maxFlatOpcMillionChars' ? '百万字' : 'MB'}</span>
                    </div>
                  </label>
                ))}
              </div>
            </div>
          </div>
        </div>

        <div className="rounded-2xl border border-slate-200/90 bg-white p-6 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
          <div className="mb-3 flex items-center gap-2">
            <Server className="h-4 w-4 text-blue-600" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
              内置院内登记中心（Hub）模式（常开机器一键开启，告别复杂命令行）
            </h3>
          </div>
          <p className="text-xs leading-relaxed text-slate-500">
            {/* P2-17：端口文案按实际配置渲染。写死 8767 时，把中心改到 8769（HTTPS 默认）的人会照着
                8767 去配防火墙和同事的地址，怎么都不通。 */}
            若你这台电脑是部门/院里的常开机器，开启下方开关即可同时在端口 <code>{hubPort || 8769}</code> 提供全院目录登记、办公 Wi-Fi 跨网段发现、全院通讯录同步与 AI Skill 分发服务（100% 兼容旧版客户端心跳）。
            {hubUsesHttps && <>（当前以 HTTPS 提供服务，同事需访问 <code>https://本机IP:{hubPort || 8769}</code>）</>}
          </p>

          <div className="mt-4 space-y-3 text-xs">
            <label className="flex items-center gap-2 font-semibold text-slate-800 dark:text-zinc-200">
              <input
                type="checkbox"
                checked={enableHub}
                onChange={(e) => setEnableHub(e.target.checked)}
                className="rounded text-blue-600"
              />
              在本机开启院内登记中心服务（Hub）
            </label>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="hubPort" className="mb-1 block font-semibold text-slate-700 dark:text-zinc-300">中心端口</label>
                <input
                  {...inputErrorProps('hubPort')}
                  type="number"
                  required
                  min={1}
                  max={65535}
                  value={hubPort}
                  onChange={(e) => setHubPort(e.target.value)}
                  className="w-full rounded-xl border border-slate-200 px-3 py-2 font-mono dark:border-zinc-700 dark:bg-zinc-800"
                />
                {fieldError('hubPort')}
              </div>
              <div className="flex items-end pb-2">
                <label className="flex items-center gap-2 font-medium text-slate-700 dark:text-zinc-300">
                  <input
                    type="checkbox"
                    checked={hubRosterPublic}
                    onChange={(e) => setHubRosterPublic(e.target.checked)}
                    className="rounded text-blue-600"
                  />
                  允许院内客户端一键同步通讯录
                </label>
              </div>
            </div>

            {dashboard.activeHubPort && (
              <div className="rounded-xl bg-emerald-50 p-3 text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-300">
                ● 登记中心正在运行：<code>http://{dashboard.fence?.activeIp || '本机'}:{dashboard.activeHubPort}/</code>
              </div>
            )}
            {dashboard.hubError && (
              <div className="rounded-xl bg-rose-50 p-3 text-rose-700">{dashboard.hubError}</div>
            )}
          </div>
        </div>
      </div>

      {saveError && !['fence.allowedCidrsText', 'fence.deniedCidrsText', 'hubPort', 'registryUrl', 'backupRegistryUrlsText'].includes(saveError.field ?? '') && (
        <p role="alert" className="rounded-xl bg-rose-50 p-3 text-sm text-rose-700 dark:bg-rose-950/50 dark:text-rose-300">{saveError.message}</p>
      )}
      {saveWarnings.length > 0 && (
        <ul role="status" className="space-y-1 rounded-xl bg-amber-50 p-3 text-sm text-amber-800 dark:bg-amber-950/50 dark:text-amber-200">
          {saveWarnings.map((warning) => <li key={warning}>{warning}</li>)}
        </ul>
      )}
      <div className="flex justify-end">
        <button
          type="submit"
          disabled={saving}
          className="rounded-xl bg-blue-600 px-6 py-2.5 text-sm font-semibold text-white shadow-xs hover:bg-blue-700 disabled:opacity-60"
        >
          {saving ? '保存中…' : '保存全部设置'}
        </button>
      </div>
    </form>
  );
};
