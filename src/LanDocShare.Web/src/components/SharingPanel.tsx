import React, { useEffect, useState } from 'react';
import {
  Users,
  UserCog,
  Download,
  Globe,
  RefreshCw,
  ShieldCheck
} from 'lucide-react';
import { AdminDashboard, apiFetch, DiscoveredLib } from '../api';
import { OrgUsersPanel } from './OrgUsersPanel';

interface Props {
  dashboard: AdminDashboard;
  onRefresh: () => void;
  onNotify: (msg: string) => void;
  onJumpToSearchLib: (ownerName: string) => void;
}

export const SharingPanel: React.FC<Props> = ({ dashboard, onRefresh, onNotify, onJumpToSearchLib }) => {
  const isAdmin = dashboard.account?.isAdmin ?? true;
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
  const deptLibCount = dashboard.libraries.filter((x) => x.profile.enabled && x.profile.scope === 'Department').length;
  const localLibCount = dashboard.libraries.filter((x) => x.profile.enabled && x.profile.scope === 'LocalOnly').length;
  const hasDeptShared = !cfg.paused && deptLibCount > 0;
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
            {cfg.paused
              ? '对外共享已暂停（左上角可恢复）'
              : `已开部门共享 ${deptLibCount} 个库 · 仅本机自用 ${localLibCount} 个库`}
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

          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 dark:border-zinc-800">
                  <th className="py-2.5 pr-4 font-semibold">状态</th>
                  <th className="px-4 py-2.5 font-semibold">同事姓名</th>
                  <th className="px-4 py-2.5 font-semibold">专业所</th>
                  <th className="px-4 py-2.5 font-semibold">知识库名称</th>
                  <th className="px-4 py-2.5 font-semibold">文档篇数</th>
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
                {discovered.map((lib) => (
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
                    <td className="px-4 py-3 font-mono">{lib.docCount > 0 ? `${lib.docCount} 篇` : '—'}</td>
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
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
