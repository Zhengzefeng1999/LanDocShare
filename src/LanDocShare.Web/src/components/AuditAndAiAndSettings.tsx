import React, { useEffect, useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  CheckCircle2,
  XCircle,
  Server,
  Activity,
  UserPlus,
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

  const load = (
    targetPage = page,
    cond: typeof applied = applied
  ) => {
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

    apiFetch(`/api/v2/admin/audit?${params.toString()}`)
      .then((res) => setData(res))
      .catch((e) => onNotify(e.message));
  };

  useEffect(() => {
    load(page, applied);
  }, [applied, page, isAdmin]);

  const applyFilters = (targetPage = 1) => {
    const next = {
      range,
      hitFilter,
      statusFilter,
      fromDate,
      toDate,
      visitor: visitorFilter,
      ip: ipFilter,
      q: queryFilter,
    };
    setPage(targetPage);
    setApplied(next);
    load(targetPage, next);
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
    load(1, cleared);
  };

  const quickAuthorizeIp = async (ip: string, suggestedName: string) => {
    const name = prompt('确认将该同事 IP 加入授权名单？请输入同事姓名备注：', suggestedName !== '-' ? suggestedName : '');
    if (!name || !name.trim()) return;
    try {
      await apiFetch('/api/v2/admin/peers/upsert', {
        method: 'POST',
        body: JSON.stringify({ name: name.trim(), department: '', ipsText: ip }),
      });
      onNotify(`已将 ${name.trim()} (${ip}) 加入授权名单`);
      onRefreshDashboard();
      load();
    } catch (err: any) {
      onNotify(err.message);
    }
  };

  // 复审第八轮 #3：不再用 totalCount 估页数（后端按需取数，总数会随页变化），
  // 改用后端明确给出的 hasMore。
  const canGoNext = data.hasMore ?? (page * pageSize < (data.totalCount || 0));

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

        {/* 普通用户：隐私说明 + 可见范围 */}
        {!isAdmin && (
          <div className="rounded-2xl border border-slate-200/90 bg-white p-5 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
              🔒 检索隐私说明
            </h3>
            <p className="mt-0.5 text-xs text-slate-500">
              为了保护同事的检索隐私，这里只显示「别人明确指定只搜我这个库」的访问记录；
              泛搜（同时搜了多个库）的记录只保留时间和命中数，访问人和查询词会隐藏。
            </p>
            <ul className="mt-2 space-y-1 text-xs text-slate-500">
              <li>· 管理员可见访问人、来源 IP、查询词与被拦截记录</li>
              <li>· 零命中热词榜涉及他人检索内容，仅管理员可见</li>
            </ul>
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
            <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">实时检索访问流水</h3>
            <p className="text-[11px] text-slate-400">
              系统自动仅保留最近 30 天访问记录 · 当前共 {data.totalCount} 条匹配记录
              {!isAdmin && (data.maskedCount ?? 0) > 0 && (
                <span className="ml-1 text-amber-600 dark:text-amber-500">
                  （其中 {data.maskedCount} 条已按隐私规则隐藏访问人与查询词）
                </span>
              )}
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
                onClick={() => {
                  setRange(k);
                  setPage(1);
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
          className="mb-4 grid grid-cols-1 gap-2 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 text-xs sm:grid-cols-2 lg:grid-cols-6 dark:border-zinc-800 dark:bg-zinc-800/40"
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
              setPage(1);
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
                setPage(1);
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
                  <td colSpan={isAdmin ? 6 : 5} className="py-8 text-center text-slate-400">
                    当前筛选条件下暂无访问记录
                  </td>
                </tr>
              )}
              {data.recentEvents.map((ev) => (
                <tr key={ev.id}>
                  <td className="py-2 pr-3 font-mono whitespace-nowrap text-slate-400">{ev.ts}</td>
                  <td className="px-3 py-2 font-medium text-slate-800 dark:text-zinc-200">{ev.name}</td>
                  {isAdmin && <td className="px-3 py-2 font-mono text-slate-500">{ev.ip}</td>}
                  <td className="px-3 py-2">
                    {ev.query ? (
                      <span>
                        搜 <strong className="text-blue-600 dark:text-blue-400">“{ev.query}”</strong>
                        {ev.dir ? ` (目录: ${ev.dir})` : ''}
                      </span>
                    ) : (
                      <span className="font-mono text-slate-500">{ev.api}</span>
                    )}
                    {!isAdmin && !ev.query && ev.api === '/api/search' && (
                      <span className="ml-1 text-[11px] text-slate-400">（查询词已隐藏）</span>
                    )}
                  </td>
                  <td className="px-3 py-2 font-mono">{ev.count}</td>
                  <td className="py-2 pl-3">
                    <span className={ev.status < 400 ? 'text-emerald-600' : 'font-semibold text-rose-600'}>
                      {ev.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* 分页 */}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-3 text-xs text-slate-500 dark:border-zinc-800">
          <span>
            第 {page} 页（每页 {pageSize} 条，本次范围 {data.totalCount} 条
            {data.recordedTotal && data.recordedTotal > data.totalCount
              ? `，另有 ${data.recordedTotal - data.totalCount} 条较早记录未参与分页`
              : ''}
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
  const [enforceIntranet, setEnforceIntranet] = useState(cfg.fence.enforceIntranetOnly);
  const [requireAnchor, setRequireAnchor] = useState(cfg.fence.requireAnchorProbe);
  const [allowedCidrs, setAllowedCidrs] = useState(cfg.fence.allowedIntranetCidrs.join(', '));
  const [deniedCidrs, setDeniedCidrs] = useState(cfg.fence.deniedCidrs.join(', '));
  const [ocrScanned, setOcrScanned] = useState(cfg.ocrScannedPdfs);
  const [idleOnly, setIdleOnly] = useState(cfg.idleOnlyHeavyConversion);
  const [autostart, setAutostart] = useState(dashboard.autostartEnabled);
  const [enableHub, setEnableHub] = useState(cfg.enableHubServer);
  const [hubPort, setHubPort] = useState(String(cfg.hubPort));
  const [hubRosterPublic, setHubRosterPublic] = useState(cfg.hubRosterPublic);
  const [allowHttpPairing, setAllowHttpPairing] = useState(!!cfg.allowIntranetHttpPairing);
  const [hubCertPath, setHubCertPath] = useState(cfg.hubCertPath || '');
  const [hubCertPassword, setHubCertPassword] = useState('');
  const hubUsesHttps = !!(dashboard as any).hubUsesHttps;
  const hubCertError = ((dashboard as any).hubCertError as string) || '';
  const hubCertPasswordSet = !!(dashboard as any).hubCertPasswordSet;
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<ApiError | null>(null);
  const [saveWarnings, setSaveWarnings] = useState<string[]>([]);

  const saveAll = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setSaveError(null);
    setSaveWarnings([]);
    try {
      // 只提交与本页初始值不同的字段。
      // 整份提交会覆盖掉「系统托盘里刚改的开机自启」等外部改动（复审报告体验项 2）。
      const patch: Record<string, unknown> = {};
      const base = {
        ownerName: cfg.ownerName || '',
        department: cfg.department || '',
        registryUrl: cfg.registryUrl || '',
        backupRegistryUrlsText: (cfg.backupRegistryUrls || []).join(', '),
        ocrScannedPdfs: cfg.ocrScannedPdfs,
        idleOnlyHeavyConversion: cfg.idleOnlyHeavyConversion,
        autostart: dashboard.autostartEnabled,
        enableHubServer: cfg.enableHubServer,
        hubPort: String(cfg.hubPort),
        hubRosterPublic: cfg.hubRosterPublic,
        allowIntranetHttpPairing: !!cfg.allowIntranetHttpPairing,
        enforceIntranetOnly: cfg.fence.enforceIntranetOnly,
        requireAnchorProbe: cfg.fence.requireAnchorProbe,
        allowedCidrsText: cfg.fence.allowedIntranetCidrs.join(', '),
        deniedCidrsText: cfg.fence.deniedCidrs.join(', '),
        hubCertPath: cfg.hubCertPath || '',
        hubCertPassword: '',
      };
      const cur = {
        ownerName, department, registryUrl,
        backupRegistryUrlsText: backupRegistryUrls,
        ocrScannedPdfs: ocrScanned,
        idleOnlyHeavyConversion: idleOnly,
        autostart,
        enableHubServer: enableHub,
        hubPort: String(hubPort),
        hubRosterPublic,
        allowIntranetHttpPairing: allowHttpPairing,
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
            {dashboard.fence.isAllowedToShare ? (
              <ShieldCheck className="h-5 w-5 text-emerald-600" />
            ) : (
              <ShieldAlert className="h-5 w-5 text-amber-600" />
            )}
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-zinc-100">
                强制单位内网运行围栏（家庭网 / 公共热点自动熔断锁死）
              </h3>
              <p className="text-xs text-slate-500">{dashboard.fence.reason}</p>
            </div>
          </div>

          <span
            className={`rounded-full px-3 py-1 text-xs font-semibold ${
              dashboard.fence.isAllowedToShare
                ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300'
                : 'bg-amber-100 text-amber-800'
            }`}
          >
            {dashboard.fence.isAllowedToShare ? '内网围栏已通过' : '离网熔断保护中'}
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
                placeholder="例如：http://10.91.1.206:8769"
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
                placeholder="例如：http://10.91.1.206:8769"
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
                className="w-full rounded-xl border border-slate-200 px-3 py-2 font-mono dark:border-zinc-700 dark:bg-zinc-800"
              />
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
              <label className="flex items-start gap-2 font-medium text-amber-800 dark:text-amber-300">
                <input
                  type="checkbox"
                  checked={allowHttpPairing}
                  onChange={(e) => setAllowHttpPairing(e.target.checked)}
                  className="mt-0.5 rounded text-amber-600"
                />
                <span>
                  允许无 HTTPS 证书时在单位隔离内网使用 HTTP 配对（存在明文传输风险，默认关闭，仅建议过渡期使用）
                </span>
              </label>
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
            若你这台电脑是部门/院里的常开机器，开启下方开关即可同时在端口 <code>8767</code> 提供全院目录登记、办公 Wi-Fi 跨网段发现、全院通讯录同步与 AI Skill 分发服务（100% 兼容旧版客户端心跳）。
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
                ● 登记中心正在运行：<code>http://{dashboard.fence.activeIp}:{dashboard.activeHubPort}/</code>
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
