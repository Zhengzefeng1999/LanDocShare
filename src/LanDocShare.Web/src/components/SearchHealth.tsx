import { useEffect, useState } from 'react';
import { Activity, ChevronDown, RefreshCw } from 'lucide-react';
import { apiFetch } from '../api';

interface NodeHealth {
  libKey: string;
  name: string;
  online: boolean;
  total: number;
  answered: number;
  avgMs: number | null;
  timeout: number;
  denied: number;
  queued: number;
  limited: number;
  retries: number;
}
interface ReachabilityNode {
  key: string;
  libKey: string;
  name: string;
  libName: string;
  version: string;
  reachability: string;
  consecutiveFailures: number;
  lastProbeError: string;
  lastProbeAt: string;
  lastProbeLatencyMs: number;
}
interface HealthResponse { nodes: NodeHealth[]; incomplete: boolean; reachabilityNodes?: ReachabilityNode[] }

export function SearchHealth() {
  const [open, setOpen] = useState(false);
  const [data, setData] = useState<HealthResponse>();
  const [error, setError] = useState(false);
  const [loading, setLoading] = useState(false);
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    if (!open) return;
    let active = true;
    setError(false);
    setLoading(true);
    apiFetch<HealthResponse>('/api/v2/admin/search-health')
      .then((response) => { if (active) setData(response); })
      .catch(() => { if (active) setError(true); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [open, revision]);

  return (
    <section className="mb-4 rounded-xl border border-slate-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
      <div className="flex items-center gap-2 px-4">
        <button type="button" aria-expanded={open} onClick={() => setOpen(!open)}
          className="flex flex-1 items-center gap-2 py-3 text-left text-sm font-semibold text-slate-900 dark:text-zinc-100">
          <Activity size={16} className="text-teal-600 dark:text-teal-400" />
          检索健康统计
          <span className="text-xs font-normal text-slate-500 dark:text-zinc-400">近 7 天</span>
          <ChevronDown size={14} className={open ? 'rotate-180' : ''} />
        </button>
        {open && <button type="button" disabled={loading} onClick={() => setRevision(v => v + 1)}
          className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-xs text-slate-600 hover:bg-slate-100 dark:text-zinc-300 dark:hover:bg-zinc-800">
          <RefreshCw size={13} className={loading ? 'animate-spin' : ''} /> 刷新</button>}
      </div>
      {open && <div className="px-4 pb-4 text-xs text-slate-600 dark:text-zinc-300">
        <p className="mb-3 leading-5">仅统计本机发起的联合检索和本机中心代理的请求。同一节点共享多个库时计一次。平均耗时只计成功应答，不含排队时间。</p>
        <div role="status">
          {error && <p className="mb-2 text-amber-700 dark:text-amber-400">统计加载失败，请刷新重试。{data && '下表为上次加载的数据。'}</p>}
          {data?.incomplete && <p className="mb-2 text-amber-700 dark:text-amber-400">部分诊断记录不可用，统计可能不完整。</p>}
          {loading && !data && '正在读取检索记录…'}
          {data && !data.nodes.length && '暂无可统计的节点。'}
        </div>
        {!!data?.nodes.length && <div className="overflow-x-auto rounded-lg border border-slate-200 dark:border-zinc-700">
          <table aria-label="近七天各节点检索统计" className="w-full whitespace-nowrap text-right tabular-nums">
            <thead className="bg-slate-50 dark:bg-zinc-800"><tr>
              {['共享节点', '当前状态', '应答 / 请求', '应答率', '平均耗时', '超时', '身份或权限拒绝', '排队超时', '限流', '补查'].map((col) =>
                <th scope="col" key={col} className="px-3 py-2 font-medium first:text-left">{col}</th>)}
            </tr></thead>
            <tbody className="divide-y divide-slate-100 dark:divide-zinc-800">
              {data.nodes.map(n => <tr key={n.libKey} className="hover:bg-slate-50 dark:hover:bg-zinc-800/50">
                <th scope="row" className="max-w-48 truncate px-3 py-2.5 text-left font-medium" title={n.libKey}>{n.name}</th>
                <td className={n.online ? 'px-3 text-teal-700 dark:text-teal-400' : 'px-3'}>{n.online ? '在线' : '待确认'}</td>
                <td className="px-3">{n.answered} / {n.total}</td>
                <td className="px-3">{n.total ? (100 * n.answered / n.total).toFixed(1) + '%' : '—'}</td>
                <td className="px-3">{n.avgMs == null ? '—' : n.avgMs + ' ms'}</td>
                <td className={n.timeout ? 'px-3 text-amber-700 dark:text-amber-400' : 'px-3'}>{n.timeout}</td>
                <td className="px-3">{n.denied}</td>
                <td className="px-3">{n.queued}</td>
                <td className="px-3">{n.limited}</td>
                <td className="px-3">{n.retries}</td>
              </tr>)}
            </tbody>
          </table>
        </div>}
        {!!data?.reachabilityNodes?.length && <div className="mt-4">
          <h4 className="mb-2 text-xs font-semibold text-slate-700 dark:text-zinc-200">全院活跃共享节点双向可达性（中心反向检测）</h4>
          <div className="overflow-x-auto rounded-lg border border-slate-200 dark:border-zinc-700">
            <table aria-label="全院共享节点双向可达性" className="w-full whitespace-nowrap text-left tabular-nums">
              <thead className="bg-slate-50 dark:bg-zinc-800"><tr>
                {['库主人', '节点地址', '版本', '可达状态', '连续失败', '最近错误', '最近探测'].map((col) =>
                  <th scope="col" key={col} className="px-3 py-2 font-medium">{col}</th>)}
              </tr></thead>
              <tbody className="divide-y divide-slate-100 dark:divide-zinc-800">
                {data.reachabilityNodes.map((r) => <tr key={r.key} className="hover:bg-slate-50 dark:hover:bg-zinc-800/50">
                  <th scope="row" className="px-3 py-2 font-medium">{r.name}</th>
                  <td className="px-3 py-2 font-mono text-[11px]">{r.key}</td>
                  <td className="px-3 py-2">{r.version || '—'}</td>
                  <td className={`px-3 py-2 font-semibold ${
                    r.reachability === 'unreachable' ? 'text-red-600 dark:text-red-400'
                    : r.reachability === 'reachable' ? 'text-emerald-600 dark:text-emerald-400'
                    : 'text-amber-600 dark:text-amber-400'
                  }`}>
                    {r.reachability === 'reachable' ? '双向正常'
                      : r.reachability === 'unreachable' ? '单向不可达（已移出）'
                      : r.reachability === 'degraded' ? '探测异常'
                      : r.reachability === 'auth_issue' ? '鉴权/名单异常'
                      : r.reachability === 'tls_issue' ? 'TLS证书异常'
                      : '待检测'}
                  </td>
                  <td className="px-3 py-2">{r.consecutiveFailures}</td>
                  <td className="px-3 py-2 font-mono text-[11px]">{r.lastProbeError || '—'}</td>
                  <td className="px-3 py-2">{r.lastProbeAt || '—'}</td>
                </tr>)}
              </tbody>
            </table>
          </div>
        </div>}
      </div>}
    </section>
  );
}
