import React, { useEffect, useState } from 'react';
import {
  Search,
  Database,
  Users,
  Shield,
  Settings,
  Copy,
  Check,
  PauseCircle,
  PlayCircle,
  KeyRound,
  ShieldAlert,
  ShieldCheck,
  UserCog,
  LogOut,
  HelpCircle,
  ArrowUpCircle,
  RefreshCw,
  X
} from 'lucide-react';
import { AdminDashboard, apiFetch, getEffectiveShareScope, SessionInfo, UpdateStatusInfo } from './api';
import { BrandLogo } from './components/BrandLogo';
import { SearchWorkspace } from './components/SearchWorkspace';
import { LibrariesPanel } from './components/LibrariesPanel';
import { SharingPanel } from './components/SharingPanel';
import { AuditPanel, SettingsAndFencePanel } from './components/AuditAndAiAndSettings';
import { LoginGate } from './components/LoginGate';
import { OrgUsersPanel } from './components/OrgUsersPanel';
import { HelpModal } from './components/HelpModal';

type NavKey = 'search' | 'libraries' | 'sharing' | 'org' | 'audit' | 'settings';

export const App: React.FC = () => {
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [dashboard, setDashboard] = useState<AdminDashboard | null>(null);
  const [loadingError, setLoadingError] = useState('');
  const [dashboardStale, setDashboardStale] = useState(false);
  const [nav, setNav] = useState<NavKey>('search');
  const [helpOpen, setHelpOpen] = useState(false);
  const [jumpOwnerFilter, setJumpOwnerFilter] = useState<string | undefined>(undefined);
  const [toast, setToast] = useState('');
  const [copiedUrl, setCopiedUrl] = useState(false);
  const [changingShare, setChangingShare] = useState(false);

  // 软件内自更新状态
  const [updateBannerDismissed, setUpdateBannerDismissed] = useState(false);
  const [updateModalOpen, setUpdateModalOpen] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [applyingUpdate, setApplyingUpdate] = useState(false);

  // 访客办公 Wi-Fi 配对码状态
  const [pairCode, setPairCode] = useState('');
  const [pairLabel, setPairLabel] = useState('办公Wi-Fi浏览器');
  const [pairSubmitting, setPairSubmitting] = useState(false);

  const notify = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? '' : cur)), 3400);
  };

  const loadSessionAndDashboard = async () => {
    setLoadingError('');
    try {
      const sess = await apiFetch<SessionInfo>('/api/v2/session');
      if (sess.isOwnerWorkbench) {
        if (!sess.account?.requiresLogin) {
          const dash = await apiFetch<AdminDashboard>('/api/v2/admin/dashboard');
          setDashboard(dash);
          setDashboardStale(false);
          if (dash.libraries.length === 0 && nav === 'search') {
            setNav('libraries');
          }
          const isSuper = !!dash.account?.isSuperAdmin;
          const isAdm = !!dash.account?.isAdmin;
          if (!isSuper && nav === 'settings') {
            setNav('search');
          } else if (!isAdm && nav === 'org') {
            setNav('search');
          }
        }
      }
      setSession(sess);
    } catch (err) {
      const message = err instanceof Error ? err.message : '连接知识库服务失败';
      setLoadingError(message);
      if (session?.isOwnerWorkbench) setDashboardStale(true);
      if (session && !session.isOwnerWorkbench) notify(message);
    }
  };

  useEffect(() => {
    loadSessionAndDashboard();
  }, []);

  useEffect(() => {
    if (!session?.isOwnerWorkbench || session.account?.requiresLogin) return;
    const timer = setInterval(() => {
      apiFetch<AdminDashboard>('/api/v2/admin/dashboard')
        .then((dash) => {
          setDashboard(dash);
          setDashboardStale(false);
        })
        .catch(() => setDashboardStale(true));
    }, 3000);
    return () => clearInterval(timer);
  }, [session?.isOwnerWorkbench, session?.account?.requiresLogin]);

  const handleLogout = async () => {
    if (!confirm('确定退出当前院内账号并重新校验登录吗？')) return;
    try {
      await apiFetch('/api/v2/account/logout', { method: 'POST' });
      setDashboard(null);
      setNav('search');
      await loadSessionAndDashboard();
    } catch (err) {
      notify(err instanceof Error ? err.message : '退出失败');
    }
  };

  const togglePauseShare = async () => {
    if (!dashboard) return;
    const nextPaused = !dashboard.config.paused;
    setChangingShare(true);
    try {
      await apiFetch('/api/v2/admin/settings', {
        method: 'POST',
        body: JSON.stringify({ paused: nextPaused }),
      });
      notify(nextPaused ? '已暂停对外共享' : '已解除共享暂停');
      await loadSessionAndDashboard();
    } catch (err) {
      notify(err instanceof Error ? err.message : '更改共享状态失败');
    } finally {
      setChangingShare(false);
    }
  };

  const submitVisitorPairCode = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pairCode.trim()) return;
    setPairSubmitting(true);
    try {
      const res = await apiFetch<{ ok: boolean; message: string }>('/api/v2/auth/pair', {
        method: 'POST',
        body: JSON.stringify({ code: pairCode.trim(), deviceLabel: pairLabel.trim() || '办公Wi-Fi浏览器' }),
      });
      notify(res.message || '配对成功');
      setPairCode('');
      await loadSessionAndDashboard();
    } catch (err: any) {
      notify(err.message || '配对码无效');
    } finally {
      setPairSubmitting(false);
    }
  };

  if (!session) {
    return (
      <main className="flex min-h-screen items-center justify-center p-5">
        {loadingError ? (
          <div role="alert" className="w-full max-w-sm rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-zinc-800 dark:bg-zinc-900">
            <h1 className="text-lg font-semibold">无法连接知识库</h1>
            <p className="mt-2 break-words text-sm text-slate-600 dark:text-zinc-400">{loadingError}</p>
            <button type="button" onClick={loadSessionAndDashboard} className="mt-5 rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white hover:bg-blue-700">
              重新连接
            </button>
          </div>
        ) : (
          <p role="status" className="text-sm text-slate-600 dark:text-zinc-400">正在连接 LanDocShare 知识库…</p>
        )}
      </main>
    );
  }

  // ============================================================================
  // 访客端（同事浏览器打开）：已授权则展示清爽联合检索工作台，未授权则展示配对/提示页
  // ============================================================================
  if (!session.isOwnerWorkbench) {
    const canPair = !session.strictStaticIpOnly &&
      !['local only', 'sharing paused'].includes(session.denialReason) &&
      !session.denialReason.includes('cidr') &&
      !session.denialReason.includes('fence');
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-zinc-950">
        <header className="sticky top-0 z-20 border-b border-slate-200/80 bg-white/95 backdrop-blur-xs dark:border-zinc-800 dark:bg-zinc-900/95">
          <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-3.5 sm:px-6">
            <div className="flex items-center gap-2.5">
              <BrandLogo className="h-8 w-8 shrink-0 drop-shadow-xs" />
              <div>
                <div className="text-sm font-bold text-slate-900 dark:text-zinc-100">
                  {session.primaryLibraryName || 'LanDocShare'}
                </div>
                <div className="text-xs text-slate-500">
                  {session.ownerName ? `库主 ${session.ownerName}` : '内网知识库'}
                  {session.isAuthorized && ` · ${session.totalDocs} 篇可检索文档`}
                </div>
              </div>
            </div>

            <div className="text-xs text-slate-500">
              当前来源：<code className="rounded bg-slate-100 px-1.5 py-0.5 dark:bg-zinc-800">{session.viewerIp}</code>
              {session.isAuthorized && (
                <span className="ml-2 font-medium text-emerald-700 dark:text-emerald-400">
                  {session.authMethod === 'LanOpen' || !session.viewerName || session.viewerName === '-' ? '已取得访问权限' : `已授权（${session.viewerName}）`}
                </span>
              )}
            </div>
          </div>
        </header>

        <main className="mx-auto max-w-6xl px-4 py-6 sm:px-6">
          {session.isAuthorized ? (
            <SearchWorkspace isOwnerWorkbench={false} onNotify={notify} />
          ) : (
            <div className="mx-auto mt-12 max-w-lg rounded-2xl border border-slate-200 bg-white p-7 shadow-sm dark:border-zinc-800 dark:bg-zinc-900">
              <div className="mb-3 inline-flex rounded-xl bg-amber-50 p-3 text-amber-600">
                <KeyRound className="h-6 w-6" />
              </div>
              <h2 className="text-lg font-bold text-slate-900 dark:text-zinc-100">
                需要库主人授权后方可检索该知识库
              </h2>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-500">
                你当前的内网 IP 为 <code className="font-mono font-semibold text-slate-800 dark:text-zinc-200">{session.viewerIp}</code>（拦截原因：{session.denialReason}）。
              </p>

              {canPair && !session.pairingRequiresHttps ? (
                <form onSubmit={submitVisitorPairCode} className="mt-5 space-y-3 border-t border-slate-100 pt-5 dark:border-zinc-800">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-semibold text-slate-800 dark:text-zinc-200">
                    <span>如果你正在连接院内办公 Wi-Fi（动态 IP），请输入库主人发给你的 6 位配对码：</span>
                    <span className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                      session.pairingProtocol === 'HTTPS'
                        ? 'bg-emerald-100 text-emerald-700'
                        : 'bg-amber-100 text-amber-800'
                    }`}>
                      当前传输：{session.pairingProtocol === 'HTTPS' ? 'HTTPS 加密' : '院内 HTTP（10.91 网段）'}
                    </span>
                  </div>
                  <div className="flex flex-col gap-2 sm:flex-row">
                    <input
                      type="text"
                      maxLength={6}
                      aria-label="6 位数字配对码"
                      inputMode="numeric"
                      pattern="[0-9]{6}"
                      required
                      value={pairCode}
                      onChange={(e) => setPairCode(e.target.value)}
                      placeholder="6 位数字配对码"
                      className="rounded-xl border border-slate-200 px-3.5 py-2 text-center font-mono text-base font-bold tracking-widest focus:border-blue-500 focus:outline-none sm:w-40 dark:border-zinc-700 dark:bg-zinc-800"
                    />
                    <input
                      type="text"
                      aria-label="设备备注"
                      value={pairLabel}
                      onChange={(e) => setPairLabel(e.target.value)}
                      placeholder="设备备注（如：会议室笔记本）"
                      className="flex-1 rounded-xl border border-slate-200 px-3 py-2 text-xs focus:border-blue-500 focus:outline-none dark:border-zinc-700 dark:bg-zinc-800"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={pairSubmitting}
                    className="w-full rounded-xl bg-blue-600 py-2.5 text-xs font-semibold text-white hover:bg-blue-700"
                  >
                    {pairSubmitting ? '验证绑定中…' : '验证配对码并绑定当前浏览器'}
                  </button>
                </form>
              ) : canPair && session.pairingRequiresHttps ? (
                <p className="mt-4 rounded-xl bg-slate-50 p-3.5 text-sm text-slate-700 dark:bg-zinc-800 dark:text-zinc-300">
                  浏览器配对需要 HTTPS。请向库主索取 HTTPS 共享地址，打开后再输入配对码。
                </p>
              ) : (
                <div className="mt-4 rounded-xl bg-slate-50 p-3.5 text-xs text-slate-600 dark:bg-zinc-800 dark:text-zinc-300">
                  请确认你已接入单位内部办公网络，并将你的固定内网 IP（<code>{session.viewerIp}</code>）发给库主人（{session.ownerName}）添加授权。
                </div>
              )}
            </div>
          )}
        </main>

        <footer className="mx-auto max-w-6xl px-6 py-6 text-center text-xs text-slate-400">
          安全边界：全院统一仅开放命中片段与文档内嵌表格查询，不提供原文查看与下载。
        </footer>

        {toast && (
          <div role="status" className="fixed right-4 bottom-4 left-4 z-50 rounded-xl bg-slate-900 px-4 py-2.5 text-sm font-medium text-white shadow-lg sm:left-auto">
            {toast}
          </div>
        )}
      </div>
    );
  }

  // ============================================================================
  // 主人桌面/本地一体化管理工作台（未登录院内账号时先进入极简登录门禁）
  // ============================================================================
  if (session.account?.requiresLogin) {
    return <LoginGate onLoggedIn={loadSessionAndDashboard} onNotify={notify} />;
  }

  const account = dashboard?.account ?? session.account;
  const isAdminRole = account?.isAdmin ?? true;
  const isSuperAdminRole = account?.isSuperAdmin ?? false;
  const updateInfo = dashboard?.update;
  const hasUpdate = !!updateInfo?.hasUpdate;
  const totalVisible = dashboard?.libraries.reduce((s, x) => s + x.progress.visibleDocs, 0) ?? 0;
  const totalFailed = dashboard?.libraries.reduce((s, x) => s + x.progress.failedDocs, 0) ?? 0;
  const fenceOk = dashboard?.fence.isAllowedToShare ?? false;
  const paused = dashboard?.config.paused ?? false;
  const librarySharing = dashboard?.libraries.map(({ profile }) => ({ profile, scope: getEffectiveShareScope(profile, dashboard) })) ?? [];
  const allStaffLibraries = librarySharing.filter(({ scope }) => scope === 'Lan');
  const deptLibraries = librarySharing.filter(({ scope }) => scope === 'Department');
  const restrictedLibraries = librarySharing.filter(({ scope }) => scope === 'People');
  const namedPeers = new Set(restrictedLibraries.flatMap(({ profile }) => {
    const peers = profile.useCustomAccess ? profile.customAllowedPeers : dashboard?.config.allowedPeers ?? [];
    return peers.map((peer) => peer.name.trim().toLowerCase());
  }));
  const deptCount = dashboard?.departmentSync?.memberCount ?? 0;
  const deptName = dashboard?.departmentSync?.department || dashboard?.config.department || account?.department || '';
  let shareStatus = '仅本机自用';
  let shareDetail = '';
  let sharingActive = false;
  if (dashboardStale) {
    shareStatus = '共享状态待确认';
    shareDetail = '连接暂时中断，以下为上次获取的设置。';
  } else if (!fenceOk) {
    shareDetail = '内网围栏已锁定共享';
  } else if (paused) {
    shareDetail = '对外共享已暂停';
  } else if (allStaffLibraries.length > 0) {
    shareStatus = allStaffLibraries.length === librarySharing.filter(({ profile }) => profile.enabled).length
      ? '单位内网全员可查'
      : '部分库对内网全员开放';
    sharingActive = true;
  } else if (deptLibraries.length > 0) {
    shareStatus = '部门内共享中';
    shareDetail = deptName ? `${deptName}${deptCount > 0 ? ` · ${deptCount} 位同事` : ''}` : '本部门同事自动可查';
    sharingActive = true;
  } else if (namedPeers.size > 0) {
    shareStatus = '仅限指定同事';
    shareDetail = `已授权 ${namedPeers.size} 位同事`;
    sharingActive = true;
  } else if (restrictedLibraries.length > 0) {
    shareDetail = '尚未添加授权同事';
  } else if (dashboard?.libraries.length === 0) {
    shareDetail = '尚未创建知识库';
  } else if (dashboard?.config.defaultScope === 'LocalOnly') {
    shareDetail = '所有资料库仅自己可见';
  }

  const handleCheckUpdate = async () => {
    setCheckingUpdate(true);
    try {
      const res = await apiFetch<UpdateStatusInfo>('/api/v2/admin/update/check', { method: 'POST', body: '{}' });
      await loadSessionAndDashboard();
      if (res.hasUpdate) {
        setUpdateBannerDismissed(false);
        setUpdateModalOpen(true);
      } else if (res.error) {
        notify(res.error);
      } else {
        notify(`当前已是最新版本 v${res.currentVersion}`);
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : '检查更新失败');
    } finally {
      setCheckingUpdate(false);
    }
  };

  const handleApplyUpdate = async () => {
    if (!confirm(`确定下载并升级到 v${updateInfo?.latestVersion} 吗？软件将在校验签名后自动重启（您的账号配置与本地知识库索引将完整保留）。`)) return;
    setApplyingUpdate(true);
    try {
      const res = await apiFetch<{ ok: boolean; message: string }>('/api/v2/admin/update/apply', { method: 'POST', body: '{}' });
      notify(res.message || '正在应用更新并自动重启…');
      setUpdateModalOpen(false);
    } catch (err) {
      notify(err instanceof Error ? err.message : '应用更新失败');
    } finally {
      setApplyingUpdate(false);
    }
  };

  const navItems: { key: NavKey; label: string; icon: React.ReactNode; badge?: string | number }[] = [
    { key: 'search', label: '联合检索', icon: <Search className="h-4 w-4" /> },
    { key: 'libraries', label: isAdminRole ? '我的知识库' : '我的资料库', icon: <Database className="h-4 w-4" />, badge: totalVisible },
    {
      key: 'sharing',
      label: '共享与同事',
      icon: <Users className="h-4 w-4" />,
      badge: isAdminRole ? (dashboard?.config.allowedPeers.length || 0) : (deptCount || undefined),
    },
    ...(isAdminRole ? [{ key: 'org' as const, label: '全院账号与角色', icon: <UserCog className="h-4 w-4" /> }] : []),
    { key: 'audit', label: '访问与缺口审计', icon: <Shield className="h-4 w-4" /> },
    ...(isSuperAdminRole
      ? [{
          key: 'settings' as const,
          label: '内网围栏与设置',
          icon: <Settings className="h-4 w-4" />,
          badge: totalFailed > 0 ? '!' : undefined,
        }]
      : []),
  ];

  return (
    <div className="flex min-h-screen flex-col bg-slate-50/80 text-slate-900 md:flex-row dark:bg-zinc-950 dark:text-zinc-100">
      <aside className="flex w-full shrink-0 flex-col border-b border-slate-200/80 bg-white px-4 py-3 md:sticky md:top-0 md:h-screen md:w-64 md:overflow-hidden md:border-r md:border-b-0 md:py-5 dark:border-zinc-800 dark:bg-zinc-900">
        <div className="flex items-center gap-2.5 md:px-2">
          <BrandLogo className="h-9 w-9 shrink-0 drop-shadow-xs" />
          <div className="min-w-0 flex-1">
            <div className="text-sm font-bold tracking-tight">LanDocShare</div>
            <div className="flex items-center gap-1.5 text-[11px] text-slate-400">
              <span>内网个人知识库 · v{session.version}</span>
              {hasUpdate && (
                <button
                  type="button"
                  onClick={() => setUpdateModalOpen(true)}
                  title={`发现新版本 v${updateInfo?.latestVersion}，点击查看更新`}
                  className="inline-flex items-center gap-0.5 rounded-full bg-emerald-100 px-1.5 py-0.5 text-[10px] font-bold text-emerald-700 hover:bg-emerald-200 dark:bg-emerald-950/70 dark:text-emerald-300"
                >
                  <ArrowUpCircle className="h-3 w-3 animate-pulse text-emerald-600" />
                  v{updateInfo?.latestVersion}
                </button>
              )}
            </div>
          </div>
          <button
            type="button"
            onClick={() => setHelpOpen(true)}
            title="产品使用说明"
            aria-label="打开产品使用说明"
            className="rounded-lg border border-slate-200 p-2 text-slate-600 hover:bg-slate-100 md:hidden dark:border-zinc-700 dark:text-zinc-300 dark:hover:bg-zinc-800"
          >
            <HelpCircle className="h-4 w-4" />
          </button>
          <select
            aria-label="工作台导航"
            value={nav}
            onChange={(e) => {
              if (e.target.value === 'search') setJumpOwnerFilter(undefined);
              setNav(e.target.value as NavKey);
            }}
            className="max-w-[46%] rounded-lg border border-slate-200 bg-white px-2 py-2 text-sm md:hidden dark:border-zinc-700 dark:bg-zinc-900"
          >
            {navItems.map((item) => <option key={item.key} value={item.key}>{item.label}</option>)}
          </select>
        </div>

        <div className="mt-3 rounded-xl border border-slate-200/80 bg-slate-50/80 p-3 text-xs md:mt-5 dark:border-zinc-800 dark:bg-zinc-800/50">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-sm font-semibold" aria-live="polite">
              {sharingActive
                ? <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-600" />
                : <ShieldAlert className="h-4 w-4 shrink-0 text-amber-600" />}
              {shareStatus}
            </span>

            <button
              type="button"
              onClick={togglePauseShare}
              disabled={changingShare || dashboardStale}
              className="inline-flex shrink-0 items-center gap-1 rounded-md border border-slate-200 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-200"
            >
              {paused ? <PlayCircle className="h-3 w-3 text-emerald-600" /> : <PauseCircle className="h-3 w-3" />}
              {paused ? '恢复' : '暂停'}
            </button>
          </div>
          {shareDetail && <p className="mt-1 text-slate-600 dark:text-zinc-400">{shareDetail}</p>}

          {dashboard && sharingActive && (
            <div className="mt-2 flex items-center justify-between border-t border-slate-200/60 pt-2 font-mono text-[11px] text-slate-500 dark:border-zinc-700">
              <span className="truncate" title={dashboard.shareUrl}>{dashboard.shareUrl}</span>
              <button
                type="button"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(dashboard.shareUrl);
                    setCopiedUrl(true);
                    setTimeout(() => setCopiedUrl(false), 1500);
                  } catch {
                    notify('自动复制失败，请手动选中共享地址复制');
                  }
                }}
                className="ml-1 shrink-0 text-blue-600 hover:underline"
                title="复制本机共享地址"
                aria-label={copiedUrl ? '已复制共享地址' : '复制本机共享地址'}
              >
                {copiedUrl ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
              </button>
            </div>
          )}
        </div>

        <nav aria-label="工作台导航" className="mt-5 hidden min-h-0 flex-1 space-y-1 overflow-y-auto pr-0.5 md:block">
          {navItems.map((item) => {
            const active = nav === item.key;
            return (
              <button
                key={item.key}
                type="button"
                aria-current={active ? 'page' : undefined}
                onClick={() => {
                  if (item.key === 'search') setJumpOwnerFilter(undefined);
                  setNav(item.key);
                }}
                className={`flex w-full items-center justify-between rounded-xl px-3 py-2.5 text-xs font-semibold transition ${
                  active
                    ? 'bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300'
                    : 'text-slate-600 hover:bg-slate-100/80 hover:text-slate-900 dark:text-zinc-400 dark:hover:bg-zinc-800/70'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  {item.icon}
                  {item.label}
                </span>
                {item.badge !== undefined && (
                  <span
                    className={`rounded-full px-2 py-0.2 text-[11px] ${
                      active
                        ? 'bg-blue-600 text-white'
                        : 'bg-slate-100 text-slate-500 dark:bg-zinc-800 dark:text-zinc-400'
                    }`}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="mt-3 hidden shrink-0 space-y-1.5 border-t border-slate-200/70 pt-3 md:block dark:border-zinc-800">
          <button
            type="button"
            disabled={checkingUpdate}
            onClick={() => (hasUpdate ? setUpdateModalOpen(true) : handleCheckUpdate())}
            className={`flex w-full items-center justify-between rounded-xl px-3 py-2 text-xs font-semibold transition ${
              hasUpdate
                ? 'bg-emerald-50 text-emerald-700 hover:bg-emerald-100 dark:bg-emerald-950/50 dark:text-emerald-300'
                : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-zinc-300 dark:hover:bg-zinc-800'
            }`}
          >
            <span className="flex items-center gap-2">
              {hasUpdate ? (
                <ArrowUpCircle className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <RefreshCw className={`h-3.5 w-3.5 text-slate-500 ${checkingUpdate ? 'animate-spin' : ''}`} />
              )}
              {hasUpdate ? `发现新版本 v${updateInfo?.latestVersion}` : checkingUpdate ? '正在检查更新…' : '检查软件更新'}
            </span>
            {hasUpdate && (
              <span className="rounded bg-emerald-600 px-1.5 py-0.5 text-[10px] font-bold text-white">
                升级
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={() => setHelpOpen(true)}
            className="flex w-full items-center justify-between rounded-xl px-3 py-2 text-xs font-semibold text-slate-600 transition hover:bg-blue-50/70 hover:text-blue-700 dark:text-zinc-300 dark:hover:bg-blue-950/40 dark:hover:text-blue-300"
          >
            <span className="flex items-center gap-2">
              <HelpCircle className="h-4 w-4 text-blue-600 dark:text-blue-400" />
              产品使用说明
            </span>
            <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-500 dark:bg-zinc-800 dark:text-zinc-400">
              帮助
            </span>
          </button>

          {account && (
            <div className="flex items-center justify-between gap-2 rounded-xl border border-slate-200/80 bg-slate-50/70 px-3 py-2.5 text-xs dark:border-zinc-800 dark:bg-zinc-800/40">
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <span className="truncate font-semibold text-slate-900 dark:text-zinc-100">{account.username}</span>
                  <span
                    className={`shrink-0 rounded-full px-1.5 py-0.5 text-[10px] font-semibold ${
                      account.role === 'SuperAdmin'
                        ? 'bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300'
                        : account.isAdmin
                          ? 'bg-indigo-100 text-indigo-700 dark:bg-indigo-950/60 dark:text-indigo-300'
                          : 'bg-slate-200/80 text-slate-600 dark:bg-zinc-700 dark:text-zinc-300'
                    }`}
                  >
                    {account.role === 'SuperAdmin' ? '超级管理员' : account.isAdmin ? '管理员' : '普通成员'}
                  </span>
                </div>
                {account.verifiedIp && (
                  <div className="mt-0.5 truncate font-mono text-[10px] text-slate-400">{account.verifiedIp}</div>
                )}
              </div>
              {!dashboard?.config.enableHubServer && account.hubUrl && (
                <button
                  type="button"
                  onClick={handleLogout}
                  title="退出登录 / 切换账号"
                  className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-200/70 hover:text-slate-700 dark:hover:bg-zinc-700"
                >
                  <LogOut className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          )}
        </div>
      </aside>

      {/* 右侧主内容区 */}
      <main className="min-w-0 flex-1 p-4 sm:p-6 lg:p-8">
        <div className="mx-auto max-w-5xl">
          {hasUpdate && !updateBannerDismissed && (
            <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-emerald-200 bg-emerald-50/90 px-4 py-2.5 text-xs text-emerald-900 shadow-2xs dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200">
              <div className="flex flex-wrap items-center gap-2">
                <ArrowUpCircle className="h-4 w-4 shrink-0 text-emerald-600" />
                <span>
                  发现新版本 <strong>v{updateInfo?.latestVersion}</strong>
                </span>
                <button
                  type="button"
                  onClick={() => setUpdateModalOpen(true)}
                  className="font-medium text-emerald-700 underline hover:text-emerald-800 dark:text-emerald-300"
                >
                  （查看更新内容）
                </button>
                <span className="text-emerald-400">·</span>
                <button
                  type="button"
                  disabled={applyingUpdate}
                  onClick={handleApplyUpdate}
                  className="rounded-lg bg-emerald-600 px-2.5 py-1 font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
                >
                  {applyingUpdate ? '准备更新中…' : '立即更新'}
                </button>
              </div>
              <button
                type="button"
                onClick={() => setUpdateBannerDismissed(true)}
                aria-label="收起更新提示"
                className="rounded p-1 text-emerald-700/70 hover:bg-emerald-200/50"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {!fenceOk && dashboard && (
            <div className="mb-5 flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-900 dark:border-amber-900 dark:bg-amber-950/50 dark:text-amber-200">
              <span>
                <strong>内网围栏 · </strong>
                {dashboard.fence.reason}
              </span>
              {isSuperAdminRole && (
                <button
                  type="button"
                  onClick={() => setNav('settings')}
                  className="shrink-0 font-semibold underline"
                >
                  查看围栏设置
                </button>
              )}
            </div>
          )}

          {nav === 'search' && (
            <SearchWorkspace
              isOwnerWorkbench={true}
              isAdmin={isAdminRole}
              userDepartment={deptName}
              initialOwnerFilter={jumpOwnerFilter}
              onNotify={notify}
            />
          )}

          {nav === 'libraries' && dashboard && (
            <LibrariesPanel dashboard={dashboard} onRefresh={loadSessionAndDashboard} onNotify={notify} />
          )}

          {nav === 'sharing' && dashboard && (
            <SharingPanel
              dashboard={dashboard}
              onRefresh={loadSessionAndDashboard}
              onNotify={notify}
              onJumpToSearchLib={(ownerName) => {
                setJumpOwnerFilter(ownerName);
                setNav('search');
              }}
            />
          )}

          {isAdminRole && nav === 'org' && (
            <OrgUsersPanel
              isSuperAdmin={isSuperAdminRole}
              onNotify={notify}
              onRefreshDashboard={loadSessionAndDashboard}
            />
          )}

          {nav === 'audit' && (
            <AuditPanel
              isAdmin={isAdminRole}
              onNotify={notify}
              onRefreshDashboard={loadSessionAndDashboard}
            />
          )}

          {isSuperAdminRole && nav === 'settings' && dashboard && (
            <SettingsAndFencePanel
              dashboard={dashboard}
              onRefresh={loadSessionAndDashboard}
              onNotify={notify}
            />
          )}
        </div>
      </main>

      {updateModalOpen && updateInfo && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4 backdrop-blur-xs"
          onClick={(e) => {
            if (e.target === e.currentTarget) setUpdateModalOpen(false);
          }}
        >
          <div
            role="dialog"
            aria-modal="true"
            className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl dark:border-zinc-800 dark:bg-zinc-900"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <div className="rounded-xl bg-emerald-50 p-2 text-emerald-600 dark:bg-emerald-950/60 dark:text-emerald-300">
                  <ArrowUpCircle className="h-5 w-5" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-slate-900 dark:text-zinc-100">
                    发现新版本 v{updateInfo.latestVersion}
                  </h3>
                  <p className="text-xs text-slate-500">
                    当前版本 v{updateInfo.currentVersion}
                    {updateInfo.size > 0 && ` · 包大小 ${(updateInfo.size / 1048576).toFixed(2)} MB`}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setUpdateModalOpen(false)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 text-xs dark:border-zinc-800 dark:bg-zinc-800/50">
              <div className="mb-1.5 font-semibold text-slate-800 dark:text-zinc-200">更新内容</div>
              {updateInfo.notes.length > 0 ? (
                <ul className="space-y-1 text-slate-600 dark:text-zinc-300">
                  {updateInfo.notes.map((n, i) => (
                    <li key={i}>• {n}</li>
                  ))}
                </ul>
              ) : (
                <p className="text-slate-500">包含功能优化与安全稳定性更新。</p>
              )}
              {updateInfo.sha256 && (
                <div className="mt-2.5 truncate border-t border-slate-200/70 pt-2 font-mono text-[10px] text-slate-400 dark:border-zinc-700">
                  SHA-256：{updateInfo.sha256}
                </div>
              )}
            </div>

            <p className="mt-3 text-[11px] text-slate-500">
              更新包通过院内登记中心私钥签名与 SHA-256 校验后自动热替换程序目录，不会影响您的登录账号与本地知识库索引。
            </p>

            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setUpdateModalOpen(false)}
                className="rounded-xl border border-slate-200 px-4 py-2 text-xs font-semibold text-slate-600 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300"
              >
                稍后再说
              </button>
              {hasUpdate && !dashboard?.config.enableHubServer && (
                <button
                  type="button"
                  disabled={applyingUpdate}
                  onClick={handleApplyUpdate}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
                >
                  <ArrowUpCircle className="h-3.5 w-3.5" />
                  {applyingUpdate ? '下载校验中…' : '立即更新并重启'}
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      <HelpModal
        open={helpOpen}
        isAdmin={isAdminRole}
        isSuperAdmin={isSuperAdminRole}
        onClose={() => setHelpOpen(false)}
      />

      {toast && (
        <div role="status" className="fixed right-4 bottom-4 left-4 z-50 rounded-xl bg-slate-900 px-4 py-2.5 text-sm font-medium text-white shadow-lg sm:left-auto dark:bg-zinc-100 dark:text-zinc-900">
          {toast}
        </div>
      )}
    </div>
  );
};
