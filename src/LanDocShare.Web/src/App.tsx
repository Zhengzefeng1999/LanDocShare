import React, { useCallback, useEffect, useRef, useState } from 'react';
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
  LogOut,
  HelpCircle,
  ArrowUpCircle,
  RefreshCw,
  X
} from 'lucide-react';
import { AdminDashboard, apiFetch, buildSharingSummary, FirewallDiagnosisInfo, SessionInfo, sessionVersion, SharingPreflightResult, UpdateStatusInfo } from './api';
import { BrandLogo } from './components/BrandLogo';
import { SearchWorkspace, SearchWorkspaceSession } from './components/SearchWorkspace';
import { LibrariesPanel } from './components/LibrariesPanel';
import { SharingPanel } from './components/SharingPanel';
import { AuditPanel, SettingsAndFencePanel } from './components/AuditAndAiAndSettings';
import { LoginGate } from './components/LoginGate';
import { HelpModal } from './components/HelpModal';

type NavKey = 'search' | 'libraries' | 'sharing' | 'audit' | 'settings';

export const App: React.FC = () => {
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [dashboard, setDashboard] = useState<AdminDashboard | null>(null);
  const [loadingError, setLoadingError] = useState('');
  const [dashboardStale, setDashboardStale] = useState(false);
  const [nav, setNav] = useState<NavKey>('search');
  const [helpOpen, setHelpOpen] = useState(false);
  const [jumpOwnerFilter, setJumpOwnerFilter] = useState<string | undefined>(undefined);
  // v1.3.2 #2（反馈）：搜索条件 / 最近一次已完成结果 / 滚动位置提升到工作台会话级，
  // 切到「我的知识库 / 共享与同事 / 审计」再切回联合检索时完整保留；退出登录时清空。
  const [searchSession, setSearchSession] = useState<SearchWorkspaceSession | undefined>(undefined);
  const clearSearchSession = () => setSearchSession(undefined);
  const [toast, setToast] = useState('');
  const [copiedUrl, setCopiedUrl] = useState(false);
  const [changingShare, setChangingShare] = useState(false);
  // 零库用户「切到联合检索后被刷新弹回我的知识库」：只在首次拿到 dashboard 时引导一次（复审第十轮 F-14）
  const zeroLibraryGuidedRef = useRef(false);
  // 3 秒轮询的 dashboard 序列化快照：内容没变就不 setDashboard，避免全树无谓重渲染（F-10）
  const dashboardJsonRef = useRef('');
  const applyDashboard = (dash: AdminDashboard, { allowGuide = false }: { allowGuide?: boolean } = {}) => {
    dashboardJsonRef.current = JSON.stringify(dash);
    setDashboard(dash);
    setDashboardStale(false);
    if (allowGuide && !zeroLibraryGuidedRef.current) {
      zeroLibraryGuidedRef.current = true;
      if ((dash.libraries ?? []).length === 0 && nav === 'search') setNav('libraries');
    }
  };

  // 软件内自更新状态
  const [updateBannerDismissed, setUpdateBannerDismissed] = useState(false);
  const [updateModalOpen, setUpdateModalOpen] = useState(false);
  // 更新说明默认只显示 3 条，避免把弹窗撑爆看不到按钮
  const [showAllNotes, setShowAllNotes] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [applyingUpdate, setApplyingUpdate] = useState(false);
  // v1.2.28：更新失败的原因留在弹窗里（以前只闪 3.4 秒的提示条，用户以为「点了没反应」）
  const [updateError, setUpdateError] = useState('');

  // v1.3.9：共享单向通信异常修复、复检、一键暂停与诊断详情弹窗状态
  const [probingHealth, setProbingHealth] = useState(false);
  const [repairingFirewall, setRepairingFirewall] = useState(false);
  const [pausingForEscape, setPausingForEscape] = useState(false);
  const [diagModalOpen, setDiagModalOpen] = useState(false);
  const [diagLoading, setDiagLoading] = useState(false);
  const [diagInfo, setDiagInfo] = useState<FirewallDiagnosisInfo | null>(null);
  const [diagNote, setDiagNote] = useState('');
  const [copiedRepairCmd, setCopiedRepairCmd] = useState(false);

  // 访客办公 Wi-Fi 配对码状态

  const notify = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? '' : cur)), 3400);
  };

  // 稳定引用：HelpModal 的焦点陷阱 effect 不再因为父组件重渲染而重跑（复审第十轮 F-10）。
  // 必须放在所有条件 return 之前，保证 hooks 顺序稳定。
  const closeHelp = useCallback(() => setHelpOpen(false), []);

  const loadSessionAndDashboard = async () => {
    setLoadingError('');
    try {
      const sess = await apiFetch<SessionInfo>('/api/v2/session');
      // 第十轮 B-5：匿名访问时 session 可能只有最小字段，isOwnerWorkbench 缺失按「访客」处理
      if (sess.isOwnerWorkbench === true) {
        if (!sess.account?.requiresLogin) {
          const dash = await apiFetch<AdminDashboard>('/api/v2/admin/dashboard');
          applyDashboard(dash, { allowGuide: true });
          // 旧配置迁移的一次性提示（如「仅指定同事」库被收紧为仅本机自用）
          const migNotice = (dash as any).migrationNotice as string | undefined;
          if (migNotice) notify(migNotice);
          const isAdm = !!dash.account?.isAdmin;
          if (!isAdm && nav === 'settings') {
            setNav('search');
          }
        }
      }
      setSession(sess);
    } catch (err) {
      const message = err instanceof Error ? err.message : '连接知识库服务失败';
      setLoadingError(message);
      if (session?.isOwnerWorkbench) {
        // 库主侧：dashboard 刷新失败时工作台视图没有任何位置渲染 loadingError，
        // 这里同样 toast 提示（否则侧栏只显示「待确认」，用户不知道刷新失败了）（F-14）
        setDashboardStale(true);
        notify(message);
      } else if (session) {
        notify(message);
      }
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
          // 内容没变就不触发重渲染：否则帮助弹窗等依赖父组件渲染的 effect 会被每 3 秒打断一次（F-10）
          const json = JSON.stringify(dash);
          if (json !== dashboardJsonRef.current) {
            dashboardJsonRef.current = json;
            setDashboard(dash);
          }
          setDashboardStale(false);
        })
        .catch(() => setDashboardStale(true));
    }, 3000);
    return () => clearInterval(timer);
  }, [session?.isOwnerWorkbench, session?.account?.requiresLogin]);

  // P2-15：角色降级时自动离开「内网围栏与设置」（只有超管能进）。
  // 原来只在 loadSessionAndDashboard 里判一次，3 秒轮询把 isAdmin 变成 false 之后页面仍停在设置页，
  // 先渲染出一个空壳、再靠按钮失效拦住，体验上像「设置页打不开了」。
  // 必须放在所有条件 return 之前，保证 hooks 顺序稳定。
  const effectiveAccount = dashboard?.account ?? session?.account;
  // 缺省（字段缺失）按「非管理员」处理，与下面的 isAdminRole 保持同一口径（fail-closed）
  const effectiveIsAdmin = !!effectiveAccount && effectiveAccount.isAdmin === true;
  const requiresLoginNow = effectiveAccount?.requiresLogin === true;
  useEffect(() => {
    if (session?.isOwnerWorkbench && !effectiveIsAdmin && nav === 'settings') setNav('search');
  }, [session?.isOwnerWorkbench, effectiveIsAdmin, nav]);

  // P2-15：登录态要同时看轮询回来的 dashboard.account 与初次 session.account。
  // 中心把账号吊销后，dashboard 会先变成 requiresLogin=true，而 session 还停在旧值 ——
  // 只盯 session 的话页面继续留在管理工作台，所有接口都在 401 却没人提示。
  useEffect(() => {
    if (!requiresLoginNow || !session || session.account?.requiresLogin) return;
    setDashboard(null);
    setNav('search');
    loadSessionAndDashboard();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [requiresLoginNow, session?.account?.requiresLogin]);

  const handleLogout = async () => {
    if (!confirm('确定退出当前院内账号并重新校验登录吗？')) return;
    try {
      await apiFetch('/api/v2/account/logout', { method: 'POST' });
      setDashboard(null);
      setNav('search');
      // v1.3.2 #2：退出登录 → 清空检索会话态（换人后不能把上一个人的查询与结果带过来）
      clearSearchSession();
      setJumpOwnerFilter(undefined);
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
      const res = await apiFetch<{ ok: boolean; sharingPreflight?: SharingPreflightResult }>('/api/v2/admin/settings', {
        method: 'POST',
        body: JSON.stringify({ paused: nextPaused }),
      });
      notify(nextPaused ? '已暂停对外共享' : '已解除共享暂停');
      await loadSessionAndDashboard();
      if (!nextPaused && res.sharingPreflight?.checked && !res.sharingPreflight.ok) {
        openSharingDiagModal(res.sharingPreflight.reason, res.sharingPreflight.diagnosis ?? undefined);
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : '更改共享状态失败');
    } finally {
      setChangingShare(false);
    }
  };

  const handleProbeSharingHealth = async () => {
    setProbingHealth(true);
    try {
      const res = await apiFetch<{ ok: boolean; probed?: number; sharingHealth?: { status: string; crossLibraryPaused: boolean; message?: string }; error?: string }>(
        '/api/v2/admin/sharing-health/probe-now',
        { method: 'POST', body: '{}' }
      );
      await loadSessionAndDashboard();
      if (res.sharingHealth?.status === 'ok') {
        notify('重新检测通过！双向共享已恢复正常，跨库检索已解除限制。');
      } else {
        notify(res.sharingHealth?.message || res.error || '重新检测仍未连通，请点击「修复共享连接」或查看详情。');
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : '重新检测失败');
    } finally {
      setProbingHealth(false);
    }
  };

  const openSharingDiagModal = async (extraNote = '', presetDiag?: FirewallDiagnosisInfo) => {
    setDiagModalOpen(true);
    setDiagNote(extraNote);
    if (presetDiag) {
      setDiagInfo(presetDiag);
      setDiagLoading(false);
      return;
    }
    setDiagLoading(true);
    try {
      const res = await apiFetch<{ ok: boolean; diagnosis: FirewallDiagnosisInfo }>('/api/v2/admin/sharing-health/diagnose');
      setDiagInfo(res.diagnosis);
    } catch (err) {
      setDiagNote(err instanceof Error ? err.message : '获取本机诊断详情失败');
    } finally {
      setDiagLoading(false);
    }
  };

  const handleRepairFirewall = async () => {
    setRepairingFirewall(true);
    try {
      const res = await apiFetch<{
        ok: boolean;
        userCancelled?: boolean;
        message: string;
        repairCommand?: string;
        sharingHealth?: { status: string; crossLibraryPaused: boolean };
      }>('/api/v2/admin/sharing-health/repair-firewall', { method: 'POST', body: '{}' });
      await loadSessionAndDashboard();
      if (res.ok && res.sharingHealth?.status === 'ok') {
        notify('防火墙规则已修复且复检通过，双向共享与跨库检索已自动恢复！');
      } else if (res.ok) {
        notify(`${res.message} 若仍显示异常，请点击「重新检测」或查看详情。`);
      } else {
        notify(res.message);
        await openSharingDiagModal(res.message);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : '修复共享连接失败';
      notify(msg);
      await openSharingDiagModal(msg);
    } finally {
      setRepairingFirewall(false);
    }
  };

  const handlePauseSharingToRestore = async () => {
    setPausingForEscape(true);
    try {
      const res = await apiFetch<{ ok: boolean; message: string }>(
        '/api/v2/admin/sharing-health/pause-sharing',
        { method: 'POST', body: '{}' }
      );
      await loadSessionAndDashboard();
      notify(res.message || '已暂时关闭对外共享，跨库检索已恢复。');
    } catch (err) {
      notify(err instanceof Error ? err.message : '暂时关闭共享失败');
    } finally {
      setPausingForEscape(false);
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
  // 第十轮 B-5 兼容：匿名 session 可能缺少 isAuthorized / viewerIp / denialReason / ownerName / totalDocs 等字段
  const viewerIp = session.viewerIp || '未知';
  const denialReason = session.denialReason || '当前来源未取得访问授权';
  const totalDocs = typeof session.totalDocs === 'number' ? session.totalDocs : 0;
  const appVersion = sessionVersion(session);

  if (!session.isOwnerWorkbench) {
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
                  {session.isAuthorized === true && ` · ${totalDocs} 篇可检索文档`}
                </div>
              </div>
            </div>

            <div className="text-xs text-slate-500">
              当前来源：<code className="rounded bg-slate-100 px-1.5 py-0.5 dark:bg-zinc-800">{viewerIp}</code>
              {session.isAuthorized === true && (
                <span className="ml-2 font-medium text-emerald-700 dark:text-emerald-400">
                  {session.authMethod === 'LanOpen' || !session.viewerName || session.viewerName === '-' ? '已取得访问权限' : `已授权（${session.viewerName}）`}
                </span>
              )}
            </div>
          </div>
        </header>

        <main className="mx-auto max-w-6xl px-4 py-6 sm:px-6">
          {session.isAuthorized === true ? (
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
                你当前的内网 IP 为 <code className="font-mono font-semibold text-slate-800 dark:text-zinc-200">{viewerIp}</code>（拦截原因：{denialReason}）。
              </p>

              <div className="mt-4 space-y-3">
                <div className="rounded-xl border border-blue-200 bg-blue-50/70 p-3.5 text-xs leading-relaxed text-blue-900 dark:border-blue-900 dark:bg-blue-950/40 dark:text-blue-200">
                  <div className="font-semibold">① 你已开通院内账号（推荐）</div>
                  <p className="mt-1">
                    先打开<strong>你自己的 LanDocShare</strong>，在登录页输入本人姓名。若你在办公 Wi-Fi 下（动态 IP），
                    会要求输入 <strong>「Wi-Fi 设备激活码」</strong>（管理员在「共享与成员管理」签发，6 位、10 分钟有效）。
                    首次绑定设备后，再打开本页即可直接检索。
                  </p>
                </div>
                <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs leading-relaxed text-slate-600 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                  <div className="font-semibold">② 让库主把你加进名单</div>
                  <p className="mt-1">
                    把你的内网 IP（<code className="font-mono font-semibold">{viewerIp}</code>）发给库主
                    {session.ownerName ? `（${session.ownerName}）` : ''}，
                    由他在「共享与成员管理 → 部门成员与角色」里登记。固定 IP 登记后访问即通。
                  </p>
                </div>
              </div>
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
  if (session.account?.requiresLogin === true) {
    return <LoginGate onLoggedIn={loadSessionAndDashboard} onNotify={notify} />;
  }

  const account = dashboard?.account ?? session.account;
  // P2-15：isAdmin 缺省按「非管理员」处理（fail-closed）。
  // 以前缺省 true —— 任何一次接口字段缺失（老服务端、脱敏响应、网络中间态）都会把普通成员
  // 当成管理员，界面上直接露出「内网围栏与设置」「部门成员与角色」这些入口。
  const isAdminRole = account?.isAdmin === true;
  // P2-13：isSuperAdmin 用后端独立下发的 isSuperAdmin 字段判定，不再与 isAdmin 混同——
  // 普通 Admin（中心签发的部门管理员）不能进「内网围栏与设置」这类超管专属页面。
  // 老服务端缺字段时按 false 处理（fail-closed，与 isAdmin 同样的缺省原则）。
  const isSuperAdminRole = account?.isSuperAdmin === true;
  const updateInfo = dashboard?.update;
  const hasUpdate = !!updateInfo?.hasUpdate;
  const totalVisible = dashboard?.libraries.reduce((s, x) => s + x.progress.visibleDocs, 0) ?? 0;
  const totalFailed = dashboard?.libraries.reduce((s, x) => s + x.progress.failedDocs, 0) ?? 0;
  const fenceOk = dashboard?.fence?.isAllowedToShare ?? false;
  const paused = dashboard?.config.paused ?? false;
  // v1.3.2 #10：左上角与共享页复用同一份口径（buildSharingSummary），不得各自再数一遍
  const sharingView = dashboard
    ? buildSharingSummary(dashboard, dashboardStale)
    : { summary: '', status: '共享状态待确认', detail: '', sharingActive: false, extras: [] as string[] };
  const shareStatus = sharingView.status;
  const shareDetail = sharingView.detail;
  const sharingActive = sharingView.sharingActive;
  const deptCount = dashboard?.departmentSync?.memberCount ?? 0;
  const subOfficeName = dashboard?.departmentSync?.department || dashboard?.config.department || account?.department || '';

  const handleCheckUpdate = async () => {
    setCheckingUpdate(true);
    try {
      const res = await apiFetch<UpdateStatusInfo>('/api/v2/admin/update/check', { method: 'POST', body: '{}' });
      await loadSessionAndDashboard();
      if (res.hasUpdate) {
        setUpdateBannerDismissed(false);
        setUpdateError('');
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
    setUpdateError('');
    try {
      const res = await apiFetch<{ ok: boolean; message: string }>('/api/v2/admin/update/apply', { method: 'POST', body: '{}' });
      notify(res.message || '正在应用更新并自动重启…');
      setUpdateModalOpen(false);
    } catch (err) {
      const msg = err instanceof Error ? err.message : '应用更新失败';
      // 两处都要给反馈（复审 R9）：弹窗里常显（不再一闪而过），底部也提示一次——
      // 顶部横幅那个「立即更新」按钮不在弹窗里，只写弹窗状态的话，从横幅点失败是完全没有反应的。
      setUpdateError(msg);
      notify(msg);
    } finally {
      setApplyingUpdate(false);
    }
  };

  const navItems: { key: NavKey; label: string; icon: React.ReactNode; badge?: string | number }[] = [
    { key: 'search', label: '联合检索', icon: <Search className="h-4 w-4" /> },
    { key: 'libraries', label: isAdminRole ? '我的知识库' : '我的资料库', icon: <Database className="h-4 w-4" />, badge: totalVisible },
    {
      key: 'sharing',
      label: isAdminRole ? '共享与成员管理' : '共享与同事',
      icon: <Users className="h-4 w-4" />,
      badge: deptCount || undefined,
    },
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
              <span>内网个人知识库{appVersion ? ` · v${appVersion}` : ''}</span>
              {hasUpdate && (
                <button
                  type="button"
                  onClick={() => { setUpdateError(''); setUpdateModalOpen(true); }}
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
          {sharingView.summary && (
            <p className="mt-1 text-[11px] text-slate-500 dark:text-zinc-400">
              {sharingView.summary}
              {sharingView.extras.length > 0 && ` · ${sharingView.extras.join(' · ')}`}
            </p>
          )}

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
            onClick={() => (hasUpdate ? (setUpdateError(''), setUpdateModalOpen(true)) : handleCheckUpdate())}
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
                      account.isAdmin
                        ? 'bg-indigo-100 text-indigo-700 dark:bg-indigo-950/60 dark:text-indigo-300'
                        : 'bg-slate-200/80 text-slate-600 dark:bg-zinc-700 dark:text-zinc-300'
                    }`}
                  >
                    {account.isAdmin ? '管理员' : '普通用户'}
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
          {/* P2-15：中心主机不显示「立即更新」横幅 —— 在那台机器上升级会连带重启全院登记中心；
              真正要升的是各客户端，由用户在客户端自己点。同时用 updateInfo?.applying 让按钮与后台状态一致，
              避免「点了一下、按钮没变化、又点一下」。 */}
          {hasUpdate && !updateBannerDismissed && !dashboard?.config.enableHubServer && (
            <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-emerald-200 bg-emerald-50/90 px-4 py-2.5 text-xs text-emerald-900 shadow-2xs dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-200">
              <div className="flex flex-wrap items-center gap-2">
                <ArrowUpCircle className="h-4 w-4 shrink-0 text-emerald-600" />
                <span>
                  发现新版本 <strong>v{updateInfo?.latestVersion}</strong>
                </span>
                <button
                  type="button"
                  onClick={() => { setUpdateError(''); setUpdateModalOpen(true); }}
                  className="font-medium text-emerald-700 underline hover:text-emerald-800 dark:text-emerald-300"
                >
                  （查看更新内容）
                </button>
                <span className="text-emerald-400">·</span>
                <button
                  type="button"
                  disabled={applyingUpdate || updateInfo?.applying === true}
                  onClick={handleApplyUpdate}
                  className="rounded-lg bg-emerald-600 px-2.5 py-1 font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
                >
                  {applyingUpdate || updateInfo?.applying === true ? '准备更新中…' : '立即更新'}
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

          {dashboard?.sharingHealth && dashboard.sharingHealth.status !== 'ok' && (
            <div
              role="alert"
              className={`mb-5 rounded-2xl border px-4 py-3.5 text-xs shadow-2xs ${
                dashboard.sharingHealth.crossLibraryPaused
                  ? 'border-red-300 bg-red-50 text-red-950 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-100'
                  : 'border-amber-300 bg-amber-50 text-amber-950 dark:border-amber-900/70 dark:bg-amber-950/40 dark:text-amber-100'
              }`}
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex items-center gap-1.5 text-sm font-bold">
                    <ShieldAlert className={`h-4 w-4 shrink-0 ${dashboard.sharingHealth.crossLibraryPaused ? 'text-red-600' : 'text-amber-600'}`} />
                    <span>
                      {dashboard.sharingHealth.crossLibraryPaused
                        ? '您的资料库存在单向通信异常（跨库检索已暂时暂停）'
                        : dashboard.sharingHealth.reasonCode === 'other_device_unreachable'
                          ? '您名下的另一台设备存在共享单向通信异常'
                          : '共享连接状态提醒'}
                    </span>
                  </div>
                  <p className="leading-relaxed opacity-90">{dashboard.sharingHealth.message}</p>
                  {dashboard.sharingHealth.affectedNodes?.length > 0 && (
                    <div className="flex flex-wrap gap-2 pt-0.5 text-[11px] opacity-80">
                      {dashboard.sharingHealth.affectedNodes.map((n) => (
                        <span key={n.key} className="rounded bg-black/5 px-2 py-0.5 font-mono dark:bg-white/10">
                          {n.key} · {n.reachability}{n.lastProbeError ? ` (${n.lastProbeError})` : ''}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                {(dashboard.sharingHealth.crossLibraryPaused || dashboard.sharingHealth.reasonCode === 'inbound_degraded') && (
                  <button
                    type="button"
                    disabled={repairingFirewall}
                    onClick={handleRepairFirewall}
                    className="rounded-lg bg-red-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-700 disabled:opacity-50"
                  >
                    {repairingFirewall ? '正在修复防火墙…' : '修复共享连接'}
                  </button>
                )}
                <button
                  type="button"
                  disabled={probingHealth}
                  onClick={handleProbeSharingHealth}
                  className="rounded-lg border border-current/25 bg-white/80 px-3 py-1.5 text-xs font-semibold hover:bg-white disabled:opacity-50 dark:bg-zinc-900/60"
                >
                  {probingHealth ? '正在检测…' : '重新检测'}
                </button>
                {dashboard.sharingHealth.crossLibraryPaused && (
                  <button
                    type="button"
                    disabled={pausingForEscape}
                    onClick={handlePauseSharingToRestore}
                    className="rounded-lg border border-current/25 bg-white/80 px-3 py-1.5 text-xs font-semibold hover:bg-white disabled:opacity-50 dark:bg-zinc-900/60"
                  >
                    {pausingForEscape ? '正在暂停共享…' : '暂时关闭共享（立即恢复查他人库）'}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => openSharingDiagModal()}
                  className="rounded-lg px-2.5 py-1.5 text-xs font-medium underline hover:opacity-80"
                >
                  查看详情
                </button>
              </div>
            </div>
          )}

          {!fenceOk && dashboard && (
            <div className="mb-5 flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-900 dark:border-amber-900 dark:bg-amber-950/50 dark:text-amber-200">
              <span>
                <strong>内网围栏 · </strong>
                {dashboard.fence?.reason || '围栏状态未知'}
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
              userDepartment={subOfficeName}
              initialOwnerFilter={jumpOwnerFilter}
              session={searchSession}
              onSessionChange={setSearchSession}
              onJumpConsumed={() => setJumpOwnerFilter(undefined)}
              onNotify={notify}
            />
          )}

          {nav === 'libraries' && dashboard && (
            <LibrariesPanel
              dashboard={dashboard}
              onRefresh={loadSessionAndDashboard}
              onNotify={notify}
              onOpenFirewallPreflight={(note, diag) => openSharingDiagModal(note, diag)}
            />
          )}

          {nav === 'sharing' && dashboard && (
            <SharingPanel
              dashboard={dashboard}
              onRefresh={loadSessionAndDashboard}
              onNotify={notify}
              onOpenFirewallPreflight={(note, diag) => openSharingDiagModal(note, diag)}
              onJumpToSearchLib={(ownerName) => {
                setJumpOwnerFilter(ownerName);
                setNav('search');
              }}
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
            className="flex max-h-[80vh] w-full max-w-md flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-zinc-800 dark:bg-zinc-900"
          >
            <div className="flex shrink-0 items-start justify-between gap-3 border-b border-slate-100 px-6 pt-6 pb-4 dark:border-zinc-800">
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

            {/* 内容区：独立滚动，永远不会把底部按钮挤出去 */}
            <div className="min-h-0 flex-1 overflow-y-auto px-6 py-4">
              {updateInfo.notes.length > 0 ? (
                <>
                  <ul className="space-y-1.5 text-xs text-slate-600 dark:text-zinc-300">
                    {(showAllNotes ? updateInfo.notes : updateInfo.notes.slice(0, 3)).map((n, i) => (
                      <li key={i} className="flex gap-1.5">
                        <span className="shrink-0 text-emerald-600">·</span>
                        <span>{n}</span>
                      </li>
                    ))}
                  </ul>
                  {updateInfo.notes.length > 3 && (
                    <button
                      type="button"
                      onClick={() => setShowAllNotes((v) => !v)}
                      className="mt-2 text-[11px] font-medium text-blue-600 hover:underline"
                    >
                      {showAllNotes ? '收起' : `查看全部 ${updateInfo.notes.length} 条更新说明`}
                    </button>
                  )}
                </>
              ) : (
                <p className="text-xs text-slate-500">包含功能优化与安全稳定性更新。</p>
              )}
              <p className="mt-3 text-[11px] leading-relaxed text-slate-500">
                更新不会影响你的账号与本地知识库索引。
              </p>
            </div>

            {updateError && (
              <p role="alert" className="mx-6 mb-3 rounded-lg bg-red-50 px-3 py-2 text-xs leading-relaxed text-red-700 dark:bg-red-950/40 dark:text-red-300">
                更新没有开始：{updateError}
              </p>
            )}

            <div className="flex shrink-0 justify-end gap-2 border-t border-slate-100 px-6 py-4 dark:border-zinc-800">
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

      {diagModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4 backdrop-blur-xs"
          onClick={(e) => {
            if (e.target === e.currentTarget) setDiagModalOpen(false);
          }}
        >
          <div
            role="dialog"
            aria-modal="true"
            className="flex max-h-[85vh] w-full max-w-lg flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-zinc-800 dark:bg-zinc-900"
          >
            <div className="flex items-center justify-between border-b border-slate-100 px-6 py-4 dark:border-zinc-800">
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-5 w-5 text-red-600" />
                <h3 className="text-base font-bold text-slate-900 dark:text-zinc-100">共享入站连接诊断详情</h3>
              </div>
              <button
                type="button"
                onClick={() => setDiagModalOpen(false)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="min-h-0 flex-1 space-y-3 overflow-y-auto px-6 py-4 text-xs text-slate-700 dark:text-zinc-300">
              {diagNote && (
                <div className="rounded-xl border border-amber-200 bg-amber-50 p-3 text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200">
                  {diagNote}
                </div>
              )}
              {diagLoading ? (
                <p className="py-6 text-center text-slate-400">正在检查本机网络与 Windows 防火墙规则…</p>
              ) : diagInfo ? (
                <>
                  <div className="grid grid-cols-2 gap-2 rounded-xl bg-slate-50 p-3 dark:bg-zinc-800/60">
                    <div><span className="text-slate-400">本机活动 IP：</span><code className="font-mono">{diagInfo.activeIp || '未知'}</code></div>
                    <div><span className="text-slate-400">共享端口：</span><code className="font-mono">{diagInfo.listeningPort}</code></div>
                    <div><span className="text-slate-400">网络类型：</span><code className="font-mono">{diagInfo.networkCategory}</code></div>
                    <div><span className="text-slate-400">防火墙开关：</span><code className="font-mono">{diagInfo.firewallProfilesEnabled || '未知'}</code></div>
                    <div><span className="text-slate-400">阻止规则：</span><strong>{diagInfo.hasBlockingRule ? `${diagInfo.blockingRuleNames.length} 条（需删除）` : '未检测到'}</strong></div>
                    <div><span className="text-slate-400">入站就绪：</span><strong className={diagInfo.inboundReady ? 'text-emerald-600' : 'text-red-600'}>{diagInfo.inboundReady ? '已放行' : '未就绪（建议修复）'}</strong></div>
                  </div>
                  <p className="leading-relaxed">{diagInfo.diagnosticNote}</p>
                  {diagInfo.repairCommand && (
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-slate-600 dark:text-zinc-300">管理员 PowerShell 一键修复命令（先删阻止规则、再放行内网）</span>
                        <button
                          type="button"
                          onClick={async () => {
                            try {
                              await navigator.clipboard.writeText(diagInfo.repairCommand);
                              setCopiedRepairCmd(true);
                              setTimeout(() => setCopiedRepairCmd(false), 1800);
                              notify('修复命令已复制，可在管理员 PowerShell 中粘贴运行');
                            } catch {
                              notify('复制失败，请手动选中命令复制');
                            }
                          }}
                          className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2 py-0.5 text-[11px] font-medium text-blue-600 hover:bg-blue-50 dark:border-zinc-700"
                        >
                          {copiedRepairCmd ? <Check className="h-3 w-3 text-emerald-600" /> : <Copy className="h-3 w-3" />}
                          {copiedRepairCmd ? '已复制' : '复制命令'}
                        </button>
                      </div>
                      <pre className="max-h-44 overflow-auto rounded-xl bg-slate-900 p-3 font-mono text-[11px] leading-relaxed text-slate-100">{diagInfo.repairCommand}</pre>
                    </div>
                  )}
                </>
              ) : (
                <p className="text-slate-500">暂无诊断数据。</p>
              )}
            </div>
            <div className="flex justify-end gap-2 border-t border-slate-100 px-6 py-3.5 dark:border-zinc-800">
              <button
                type="button"
                onClick={() => setDiagModalOpen(false)}
                className="rounded-xl border border-slate-200 px-4 py-1.5 text-xs font-semibold text-slate-600 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300"
              >
                关闭
              </button>
              <button
                type="button"
                disabled={repairingFirewall}
                onClick={handleRepairFirewall}
                className="rounded-xl bg-red-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-red-700 disabled:opacity-50"
              >
                {repairingFirewall ? '正在修复…' : '修复共享连接'}
              </button>
              <button
                type="button"
                disabled={probingHealth}
                onClick={handleProbeSharingHealth}
                className="rounded-xl bg-blue-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-50"
              >
                {probingHealth ? '检测中…' : '重新检测'}
              </button>
            </div>
          </div>
        </div>
      )}

      <HelpModal
        open={helpOpen}
        isAdmin={isAdminRole}
        isSuperAdmin={isSuperAdminRole}
        onClose={closeHelp}
      />

      {toast && (
        <div role="status" className="fixed right-4 bottom-4 left-4 z-50 rounded-xl bg-slate-900 px-4 py-2.5 text-sm font-medium text-white shadow-lg sm:left-auto dark:bg-zinc-100 dark:text-zinc-900">
          {toast}
        </div>
      )}
    </div>
  );
};
