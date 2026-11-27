import React, { useEffect, useState } from 'react';
import {
  Users,
  UserPlus,
  KeyRound,
  Laptop,
  Upload,
  Download,
  Copy,
  Check,
  Trash2,
  Globe,
  RefreshCw,
  ArrowRight
} from 'lucide-react';
import { AdminDashboard, apiFetch, AuthorizedPeer, DiscoveredLib, pickNativePath } from '../api';

interface Props {
  dashboard: AdminDashboard;
  onRefresh: () => void;
  onNotify: (msg: string) => void;
  onJumpToSearchLib: (libKey: string) => void;
}

export const SharingPanel: React.FC<Props> = ({ dashboard, onRefresh, onNotify, onJumpToSearchLib }) => {
  const [subTab, setSubTab] = useState<'outbound' | 'inbound'>('outbound');
  const [bookSearch, setBookSearch] = useState('');
  const [deptFilter, setDeptFilter] = useState('');
  const [peerSearch, setPeerSearch] = useState('');
  const [peerDeptFilter, setPeerDeptFilter] = useState('');
  const [selectedBookNames, setSelectedBookNames] = useState<string[]>([]);
  const [selectedPeerNames, setSelectedPeerNames] = useState<string[]>([]);

  // 手动添加/编辑授权同事
  const [peerModal, setPeerModal] = useState<{ name: string; department: string; ipsText: string } | null>(null);
  // CSV 粘贴导入通讯录
  const [csvModalOpen, setCsvModalOpen] = useState(false);
  const [csvText, setCsvText] = useState('');
  const [copiedCode, setCopiedCode] = useState('');

  // 内网同事库列表
  const [discovered, setDiscovered] = useState<DiscoveredLib[]>([]);
  const [loadingDisc, setLoadingDisc] = useState(false);

  const cfg = dashboard.config;
  const isAdmin = dashboard.account?.isAdmin ?? true;
  const authorizedNameSet = new Set(cfg.allowedPeers.map((p) => p.name.toLowerCase()));
  const authorizedIpSet = new Set(cfg.allowedPeers.flatMap((p) => p.staticIps.map((ip) => ip.trim())));

  // 部门快捷分组统计
  const deptCounts = new Map<string, number>();
  for (const item of cfg.addressBook) {
    const d = (item.department || '').trim();
    if (d) deptCounts.set(d, (deptCounts.get(d) || 0) + 1);
  }
  const departmentList = Array.from(deptCounts.entries()).sort((a, b) => b[1] - a[1]);

  const isAlreadyAuthorized = (item: { name: string; ip: string }) =>
    authorizedNameSet.has(item.name.toLowerCase()) ||
    (!!item.ip && authorizedIpSet.has(item.ip.trim()));

  const splitFilterTerms = (raw: string) =>
    raw.trim().toLowerCase().split(/[\s\u3000]+/).filter(Boolean);

  const filteredBook = cfg.addressBook.filter((item) => {
    if (deptFilter && (item.department || '').trim() !== deptFilter) return false;
    const terms = splitFilterTerms(bookSearch);
    if (terms.length === 0) return true;
    const text = `${item.name} ${item.ip} ${item.department || ''}`.toLowerCase();
    return terms.every((kw) => text.includes(kw));
  });

  const filteredSelectableNames = filteredBook.filter((b) => !isAlreadyAuthorized(b)).map((b) => b.name);
  const allFilteredSelected =
    filteredSelectableNames.length > 0 && filteredSelectableNames.every((n) => selectedBookNames.includes(n));

  const toggleSelectAllFiltered = () => {
    if (allFilteredSelected) {
      const toRemove = new Set(filteredSelectableNames);
      setSelectedBookNames((prev) => prev.filter((n) => !toRemove.has(n)));
    } else {
      setSelectedBookNames((prev) => Array.from(new Set([...prev, ...filteredSelectableNames])));
    }
  };

  const peerDeptCounts = new Map<string, number>();
  for (const p of cfg.allowedPeers) {
    const d = (p.department || '').trim();
    if (d) peerDeptCounts.set(d, (peerDeptCounts.get(d) || 0) + 1);
  }
  const peerDepartmentList = Array.from(peerDeptCounts.entries()).sort((a, b) => b[1] - a[1]);

  const filteredPeers = cfg.allowedPeers.filter((p) => {
    if (peerDeptFilter && (p.department || '').trim() !== peerDeptFilter) return false;
    const terms = splitFilterTerms(peerSearch);
    if (terms.length === 0) return true;
    const text = `${p.name} ${p.department || ''} ${p.staticIps.join(' ')}`.toLowerCase();
    return terms.every((kw) => text.includes(kw));
  });

  const filteredPeerNames = filteredPeers.map((p) => p.name);
  const allFilteredPeersSelected =
    filteredPeerNames.length > 0 && filteredPeerNames.every((n) => selectedPeerNames.includes(n));

  const toggleSelectAllFilteredPeers = () => {
    if (allFilteredPeersSelected) {
      const toRemove = new Set(filteredPeerNames);
      setSelectedPeerNames((prev) => prev.filter((n) => !toRemove.has(n)));
    } else {
      setSelectedPeerNames((prev) => Array.from(new Set([...prev, ...filteredPeerNames])));
    }
  };

  const loadDiscovered = async () => {
    setLoadingDisc(true);
    try {
      const res = await apiFetch<{ libraries: DiscoveredLib[] }>('/api/v2/federated/libraries');
      setDiscovered(res.libraries || []);
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setLoadingDisc(false);
    }
  };

  useEffect(() => {
    if (subTab === 'inbound') loadDiscovered();
  }, [subTab]);

  const updateScope = async (scope: 'People' | 'Department' | 'Lan' | 'LocalOnly', strictStatic?: boolean) => {
    try {
      const result = await apiFetch<{ warnings?: string[] }>('/api/v2/admin/settings', {
        method: 'POST',
        body: JSON.stringify(strictStatic === undefined ? { defaultScope: scope } : { strictStaticIpOnly: strictStatic }),
      });
      onNotify(result.warnings?.join('。') || '已更新共享设置');
      onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '更新共享设置失败');
    }
  };

  const authorizeSelectedFromBook = async () => {
    if (selectedBookNames.length === 0) return;
    const res = await apiFetch<{ added: number }>('/api/v2/admin/peers/authorize-from-book', {
      method: 'POST',
      body: JSON.stringify({ names: selectedBookNames }),
    });
    setSelectedBookNames([]);
    onNotify(`已将选中的同事加入授权名单（新增 ${res.added} 人）`);
    onRefresh();
  };

  const savePeerManual = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!peerModal) return;
    try {
      await apiFetch('/api/v2/admin/peers/upsert', {
        method: 'POST',
        body: JSON.stringify(peerModal),
      });
      setPeerModal(null);
      onNotify('已保存授权同事信息');
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  };

  const removePeer = async (peer: AuthorizedPeer) => {
    if (!confirm(`确定撤销「${peer.name}」的访问权限吗？撤销后立即生效。`)) return;
    await apiFetch('/api/v2/admin/peers/remove', {
      method: 'POST',
      body: JSON.stringify({ name: peer.name }),
    });
    setSelectedPeerNames((prev) => prev.filter((x) => x !== peer.name));
    onNotify(`已撤销 ${peer.name} 的访问授权`);
    onRefresh();
  };

  const batchRemovePeers = async () => {
    if (selectedPeerNames.length === 0) return;
    if (!confirm(`确定批量撤销已选中的 ${selectedPeerNames.length} 位同事的访问授权吗？撤销后立即生效。`)) return;
    const res = await apiFetch<{ removed: number }>('/api/v2/admin/peers/remove', {
      method: 'POST',
      body: JSON.stringify({ names: selectedPeerNames }),
    });
    setSelectedPeerNames([]);
    onNotify(`已批量撤销 ${res.removed} 位同事的访问授权`);
    onRefresh();
  };

  const batchRemoveBookEntries = async () => {
    if (selectedBookNames.length === 0) return;
    if (!confirm(`确定从通讯录地址簿批量移除选中的 ${selectedBookNames.length} 人吗？`)) return;
    const res = await apiFetch<{ removed: number }>('/api/v2/admin/address-book/remove', {
      method: 'POST',
      body: JSON.stringify({ names: selectedBookNames }),
    });
    setSelectedBookNames([]);
    onNotify(`已从通讯录批量移除 ${res.removed} 人`);
    onRefresh();
  };

  const generatePairCode = async (name: string) => {
    try {
      await apiFetch('/api/v2/admin/peers/pair-code', {
        method: 'POST',
        body: JSON.stringify({ name }),
      });
      onNotify(`已为「${name}」生成 10 分钟有效的配对码`);
      onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '生成配对码失败');
    }
  };

  const revokeDevice = async (name: string, deviceId: string) => {
    await apiFetch('/api/v2/admin/peers/revoke-device', {
      method: 'POST',
      body: JSON.stringify({ name, deviceId }),
    });
    onNotify('已解绑该漫游设备');
    onRefresh();
  };

  const importBookFromFile = async () => {
    const path = await pickNativePath('csv', '导入院内通讯录 CSV（姓名,IP,部门）');
    if (!path) {
      setCsvModalOpen(true);
      return;
    }
    try {
      const res = await apiFetch<{ count: number }>('/api/v2/admin/address-book/import', {
        method: 'POST',
        body: JSON.stringify({ filePath: path, replace: false }),
      });
      onNotify(`已导入院内通讯录（当前地址簿共 ${res.count} 人，尚未自动授权任何人）`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  };

  const removeBookEntry = async (name: string, ip: string) => {
    await apiFetch('/api/v2/admin/address-book/remove', {
      method: 'POST',
      body: JSON.stringify({ name, ip }),
    });
    setSelectedBookNames((prev) => prev.filter((x) => x !== name));
    onNotify(`已从通讯录移除 ${name}`);
    onRefresh();
  };

  const pullBookFromHub = async () => {
    try {
      const res = await apiFetch<{ pulled: number; total: number; warnings?: string[]; note?: string }>('/api/v2/admin/address-book/pull-hub', {
        method: 'POST',
        body: '{}',
      });
      const tip = res.warnings?.[0] || res.note || `已从登记中心同步 ${res.pulled} 人至通讯录地址簿（请勾选需要授权的同事）`;
      onNotify(tip);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  };

  const publishBookToHub = async () => {
    try {
      const res = await apiFetch<{ count: number }>('/api/v2/admin/address-book/publish-hub', {
        method: 'POST',
        body: '{}',
      });
      onNotify(`已将 ${res.count} 人通讯录发布至院内登记中心`);
    } catch (err: any) {
      onNotify(err.message);
    }
  };

  return (
    <div className="space-y-5">
      {/* 顶部二级切换 */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200/90 bg-white p-4 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
        <div className="inline-flex rounded-xl bg-slate-100 p-1 dark:bg-zinc-800">
          <button
            type="button"
            onClick={() => setSubTab('outbound')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-4 py-1.5 text-xs font-semibold transition ${
              subTab === 'outbound'
                ? 'bg-white text-blue-600 shadow-xs dark:bg-zinc-900 dark:text-blue-400'
                : 'text-slate-600 dark:text-zinc-400'
            }`}
          >
            <Users className="h-3.5 w-3.5" />
            {isAdmin ? `谁能查我的库（已授权 ${cfg.allowedPeers.length} 人）` : '我的共享范围与同步'}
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
            {isAdmin ? '我能查哪些同事的库' : '当前部门已开放共享的知识库'}
          </button>
        </div>

        {subTab === 'outbound' && (
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="font-medium text-slate-600 dark:text-zinc-300">工作区共享上限</span>
            {(
              isAdmin
                ? ([
                    ['Department', '部门共享'],
                    ['People', '仅指定同事'],
                    ['Lan', '单位内网全员'],
                    ['LocalOnly', '仅本机自用'],
                  ] as const)
                : ([
                    ['Department', '部门共享'],
                    ['LocalOnly', '仅本机自用'],
                  ] as const)
            ).map(([val, label]) => (
              <button
                key={val}
                type="button"
                onClick={() => updateScope(val)}
                className={`rounded-lg border px-3 py-1.5 font-semibold transition ${
                  cfg.defaultScope === val
                    ? 'border-blue-600 bg-blue-600 text-white'
                    : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-200'
                }`}
              >
                {label}
              </button>
            ))}
            <p className="w-full text-slate-600 dark:text-zinc-400">
              {isAdmin
                ? '各库可在「我的知识库」设置更严格的范围。提高工作区上限不会扩大限制更严格的库。'
                : '普通成员仅支持「部门共享」或「仅本机自用」，部门成员名单由超级管理员在中心统一维护并实时自动同步。'}
            </p>
          </div>
        )}
      </div>

      {subTab === 'outbound' && !isAdmin ? (
        <div className="rounded-2xl border border-slate-200/90 bg-white p-6 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
                部门协同名单自动同步（由超级管理员统一管理）
              </h3>
              <p className="text-xs text-slate-500">
                当前所属部门：
                <strong className="text-slate-800 dark:text-zinc-200">
                  {dashboard.departmentSync?.department || cfg.department || '未分配部门'}
                </strong>
                {' · '}
                已同步本部门可协同成员 <strong>{dashboard.departmentSync?.memberCount ?? 0}</strong> 人
                {' · '}
                名单版本 <code>v{dashboard.departmentSync?.rosterVersion ?? 0}</code>
                {dashboard.departmentSync?.syncedAt && ` · 上次同步 ${dashboard.departmentSync.syncedAt}`}
              </p>
            </div>
            <button
              type="button"
              onClick={pullBookFromHub}
              className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-700"
            >
              <Download className="h-3.5 w-3.5" />
              从中心同步部门名单
            </button>
          </div>

          <div className="mt-4 rounded-xl border border-blue-200/70 bg-blue-50/50 p-4 text-xs leading-relaxed text-slate-700 dark:border-blue-900/50 dark:bg-blue-950/20 dark:text-zinc-300">
            <div className="font-semibold text-blue-900 dark:text-blue-300">部门共享说明</div>
            <ul className="mt-1.5 space-y-1">
              <li>• 当你选择「<strong>部门共享</strong>」时，本部门所有同事均自动获得检索你资料库（仅命中片段与内嵌表）的权限，无需手动逐一勾选授权。</li>
              <li>• 新同事加入本部门后，中心每次心跳或来访鉴权时会自动同步最新名单并秒级生效；你也可以随时点击右上角按钮手动刷新。</li>
              <li>• 为保护同事网络隐私，普通成员界面不展示通讯录明细与内网 IP 信息。</li>
            </ul>
          </div>
        </div>
      ) : subTab === 'outbound' ? (
        <>
          {/* 同事访问方式与 Wi-Fi 笔记本开关 */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-blue-200/70 bg-blue-50/50 px-5 py-3.5 text-xs dark:border-blue-900/50 dark:bg-blue-950/20">
            <div className="space-y-0.5 text-slate-700 dark:text-zinc-300">
              <div className="font-semibold text-blue-900 dark:text-blue-300">
                同事访问方式说明
              </div>
              <div>
                {dashboard.shareUsesHttps
                  ? '已授权同事在固定办公电脑上可直接检索；如对方使用办公 Wi-Fi 笔记本，可生成 6 位配对码通过 HTTPS 地址绑定设备。'
                  : cfg.allowIntranetHttpPairing
                    ? '已授权同事在固定办公电脑上可直接检索；当前已开启内网 HTTP 配对兼容，如对方使用办公 Wi-Fi 笔记本，可点击下方「Wi-Fi 配对码」生成 6 位码（注意：HTTP 模式存在明文传输风险，建议仅限隔离内网使用）。'
                    : '已授权同事在固定办公电脑上可直接检索。当前默认要求配置 HTTPS 证书后才启用 6 位 Wi-Fi 配对；如需在无证书内网过渡使用，请管理员在「内网围栏与设置」显式开启 HTTP 配对兼容。'}
              </div>
            </div>
            <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-blue-200 bg-white px-3 py-1.5 font-medium text-slate-700 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-200">
              <input
                type="checkbox"
                checked={cfg.strictStaticIpOnly}
                onChange={(e) => updateScope(cfg.defaultScope, e.target.checked)}
                className="rounded border-slate-300 text-blue-600"
              />
              严格仅认静态 IP（关闭办公 Wi-Fi 设备漫游）
            </label>
          </div>

          {/* 有效配对码横幅 */}
          {dashboard.activePairingCodes.length > 0 && (
            <div className="rounded-2xl border border-emerald-200 bg-emerald-50/70 p-4 dark:border-emerald-900/60 dark:bg-emerald-950/30">
              <div className="mb-2 text-xs font-semibold text-emerald-900 dark:text-emerald-300">
                待使用的配对码，10 分钟内有效。请将邀请单独发给对应同事。
              </div>
              <div className="flex flex-wrap gap-3">
                {dashboard.activePairingCodes.map((pc) => (
                  <div
                    key={pc.code}
                    className="inline-flex items-center gap-2.5 rounded-xl border border-emerald-300 bg-white px-3.5 py-2 shadow-2xs dark:bg-zinc-900"
                  >
                    <span className="text-xs font-medium text-slate-600 dark:text-zinc-300">{pc.peerName}：</span>
                    <span className="font-mono text-base font-bold tracking-widest text-emerald-700 dark:text-emerald-400">
                      {pc.code}
                    </span>
                    <button
                      type="button"
                      onClick={async () => {
                        await navigator.clipboard.writeText(
                          `我的知识库地址：${dashboard.shareUrl} ，你的办公 Wi-Fi 专属配对码：${pc.code}（10 分钟内有效）`
                        );
                        setCopiedCode(pc.code);
                        setTimeout(() => setCopiedCode(''), 1500);
                      }}
                      className="inline-flex items-center gap-1 rounded-md bg-emerald-600 px-2 py-1 text-[11px] font-semibold text-white hover:bg-emerald-700"
                    >
                      {copiedCode === pc.code ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                      复制邀请词
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* 左右严格分离双栏：左侧院内通讯录地址簿 -> 右侧已获授权同事 */}
          <div className="grid grid-cols-1 gap-5 xl:grid-cols-[1fr_1.25fr]">
            {/* 左栏：只读通讯录 */}
            <div className="flex flex-col rounded-2xl border border-slate-200/90 bg-white p-5 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
              <div className="flex flex-wrap items-start justify-between gap-2.5">
                <div className="min-w-0">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
                    院内通讯录地址簿（{cfg.addressBook.length} 人）
                  </h3>
                  <p className="mt-0.5 text-[11px] text-slate-400">仅供参考选人，未勾选添加的人没有任何访问权限</p>
                </div>
                <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={pullBookFromHub}
                    className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300"
                    title="从登记中心拉取全院名单到通讯录"
                  >
                    <Download className="h-3.5 w-3.5 shrink-0" />
                    从中心同步
                  </button>
                  {isAdmin && (
                    <button
                      type="button"
                      onClick={importBookFromFile}
                      className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300"
                    >
                      <Upload className="h-3.5 w-3.5 shrink-0" />
                      导入 CSV
                    </button>
                  )}
                  {isAdmin && (dashboard.activeHubPort || cfg.registryUrl) && (
                    <button
                      type="button"
                      onClick={publishBookToHub}
                      className="shrink-0 whitespace-nowrap rounded-lg border border-blue-200 bg-blue-50 px-2.5 py-1.5 text-xs font-medium text-blue-700 hover:bg-blue-100"
                    >
                      发布到中心
                    </button>
                  )}
                </div>
              </div>

              <div className="mt-3 flex items-center gap-2">
                <input
                  type="search"
                  value={bookSearch}
                  onChange={(e) => setBookSearch(e.target.value)}
                  placeholder="按姓名、部门或 IP 筛选通讯录…"
                  className="min-w-0 flex-1 rounded-xl border border-slate-200 bg-slate-50/70 px-3 py-1.5 text-xs focus:border-blue-500 focus:bg-white focus:outline-none dark:border-zinc-700 dark:bg-zinc-800"
                />
                <button
                  type="button"
                  disabled={selectedBookNames.length === 0}
                  onClick={authorizeSelectedFromBook}
                  className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-xl bg-blue-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-40"
                >
                  授权选中 ({selectedBookNames.length})
                  <ArrowRight className="h-3.5 w-3.5 shrink-0" />
                </button>
              </div>

              {/* 部门快捷筛选胶囊（导入全院名单后可一键按部门全选） */}
              {departmentList.length >= 2 && (
                <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => setDeptFilter('')}
                    className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium transition ${
                      !deptFilter
                        ? 'bg-blue-600 text-white'
                        : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-zinc-800 dark:text-zinc-300'
                    }`}
                  >
                    全部 ({cfg.addressBook.length})
                  </button>
                  {departmentList.map(([dept, cnt]) => (
                    <button
                      key={dept}
                      type="button"
                      onClick={() => setDeptFilter(deptFilter === dept ? '' : dept)}
                      className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium transition ${
                        deptFilter === dept
                          ? 'bg-blue-600 text-white'
                          : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-zinc-800 dark:text-zinc-300'
                      }`}
                    >
                      {dept} ({cnt})
                    </button>
                  ))}
                </div>
              )}

              <div className="mt-3 max-h-96 flex-1 divide-y divide-slate-100 overflow-y-auto rounded-xl border border-slate-100 dark:divide-zinc-800 dark:border-zinc-800">
                {filteredBook.length > 0 && (
                  <div className="sticky top-0 z-10 flex items-center justify-between bg-slate-50/95 px-3 py-2 text-xs backdrop-blur-xs dark:bg-zinc-800/95">
                    <label className="flex cursor-pointer items-center gap-2 font-medium text-slate-700 dark:text-zinc-200">
                      <input
                        type="checkbox"
                        disabled={filteredSelectableNames.length === 0}
                        checked={allFilteredSelected}
                        onChange={toggleSelectAllFiltered}
                        className="rounded border-slate-300 text-blue-600"
                      />
                      <span>
                        {deptFilter || bookSearch.trim() ? '全选当前筛选结果' : '全选所有未授权同事'}
                        <span className="ml-1 text-[11px] font-normal text-slate-400">
                          （可选 {filteredSelectableNames.length} 人）
                        </span>
                      </span>
                    </label>
                    {selectedBookNames.length > 0 && (
                      <div className="flex items-center gap-2.5">
                        <button
                          type="button"
                          onClick={batchRemoveBookEntries}
                          className="text-[11px] font-medium text-rose-500 hover:underline"
                        >
                          批量移除 ({selectedBookNames.length})
                        </button>
                        <button
                          type="button"
                          onClick={() => setSelectedBookNames([])}
                          className="text-[11px] text-slate-400 hover:text-slate-600 dark:hover:text-zinc-200"
                        >
                          清空已选
                        </button>
                      </div>
                    )}
                  </div>
                )}

                {filteredBook.length === 0 && (
                  <div className="py-12 text-center text-xs text-slate-400">
                    通讯录为空。可点右上角「从中心同步」或「导入 CSV」，也可直接在右侧手动添加同事。
                  </div>
                )}
                {filteredBook.map((b) => {
                  const alreadyAuth = isAlreadyAuthorized(b);
                  const checked = selectedBookNames.includes(b.name);
                  return (
                    <div
                      key={`${b.name}|${b.ip}`}
                      className={`group flex items-center justify-between gap-2 px-3 py-2 text-xs hover:bg-slate-50 dark:hover:bg-zinc-800/60 ${
                        alreadyAuth ? 'opacity-65' : ''
                      }`}
                    >
                      <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-2.5">
                        <input
                          type="checkbox"
                          disabled={alreadyAuth}
                          checked={checked}
                          onChange={(e) =>
                            setSelectedBookNames((prev) =>
                              e.target.checked ? [...prev, b.name] : prev.filter((x) => x !== b.name)
                            )
                          }
                          className="shrink-0 rounded border-slate-300 text-blue-600"
                        />
                        <span className="truncate font-semibold text-slate-800 dark:text-zinc-200">{b.name}</span>
                        {b.department && (
                          <span className="shrink-0 whitespace-nowrap rounded bg-slate-100 px-1.5 py-0.5 text-[11px] text-slate-500 dark:bg-zinc-800">
                            {b.department}
                          </span>
                        )}
                      </label>
                      <div className="flex shrink-0 items-center gap-2 font-mono text-slate-500">
                        <span>{b.ip}</span>
                        {alreadyAuth && <span className="whitespace-nowrap font-sans text-[11px] text-emerald-600">已授权</span>}
                        <button
                          type="button"
                          onClick={() => removeBookEntry(b.name, b.ip)}
                          className="rounded p-0.5 text-slate-300 opacity-0 transition hover:text-rose-500 group-hover:opacity-100"
                          title="从通讯录移除"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* 右栏：已获授权同事列表 */}
            <div className="flex flex-col rounded-2xl border border-slate-200/90 bg-white p-5 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
              <div className="flex flex-wrap items-start justify-between gap-2.5">
                <div className="min-w-0">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
                    已获授权可检索我知识库的同事（{cfg.allowedPeers.length} 人）
                  </h3>
                  <p className="mt-0.5 text-[11px] text-slate-400">
                    {cfg.allowedPeers.length === 0 && cfg.defaultScope === 'People'
                      ? '当前列表为空：除本机外没有任何人能访问你的知识库'
                      : '支持一人配置多个固定 IP，或签发一次性配对码绑定其办公 Wi-Fi 笔记本'}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setPeerModal({ name: '', department: '', ipsText: '' })}
                  className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-xl bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 dark:bg-zinc-100 dark:text-zinc-900"
                >
                  <UserPlus className="h-3.5 w-3.5 shrink-0" />
                  手动添加同事
                </button>
              </div>

              {cfg.allowedPeers.length > 0 && (
                <div className="mt-3 flex items-center gap-2">
                  <input
                    type="search"
                    value={peerSearch}
                    onChange={(e) => setPeerSearch(e.target.value)}
                    placeholder="按姓名、部门或 IP 搜索已授权同事…"
                    className="min-w-0 flex-1 rounded-xl border border-slate-200 bg-slate-50/70 px-3 py-1.5 text-xs focus:border-blue-500 focus:bg-white focus:outline-none dark:border-zinc-700 dark:bg-zinc-800"
                  />
                  <button
                    type="button"
                    disabled={selectedPeerNames.length === 0}
                    onClick={batchRemovePeers}
                    className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-xl bg-rose-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-rose-700 disabled:opacity-40"
                  >
                    <Trash2 className="h-3.5 w-3.5 shrink-0" />
                    批量撤销 ({selectedPeerNames.length})
                  </button>
                </div>
              )}

              {peerDepartmentList.length >= 2 && (
                <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => setPeerDeptFilter('')}
                    className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium transition ${
                      !peerDeptFilter
                        ? 'bg-slate-800 text-white dark:bg-zinc-100 dark:text-zinc-900'
                        : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-zinc-800 dark:text-zinc-300'
                    }`}
                  >
                    全部 ({cfg.allowedPeers.length})
                  </button>
                  {peerDepartmentList.map(([dept, cnt]) => (
                    <button
                      key={dept}
                      type="button"
                      onClick={() => setPeerDeptFilter(peerDeptFilter === dept ? '' : dept)}
                      className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium transition ${
                        peerDeptFilter === dept
                          ? 'bg-slate-800 text-white dark:bg-zinc-100 dark:text-zinc-900'
                          : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-zinc-800 dark:text-zinc-300'
                      }`}
                    >
                      {dept} ({cnt})
                    </button>
                  ))}
                </div>
              )}

              {filteredPeers.length > 0 && (
                <div className="mt-2.5 flex items-center justify-between rounded-xl bg-slate-50/90 px-3 py-2 text-xs dark:bg-zinc-800/70">
                  <label className="flex cursor-pointer items-center gap-2 font-medium text-slate-700 dark:text-zinc-200">
                    <input
                      type="checkbox"
                      checked={allFilteredPeersSelected}
                      onChange={toggleSelectAllFilteredPeers}
                      className="rounded border-slate-300 text-rose-600"
                    />
                    <span>
                      {peerDeptFilter || peerSearch.trim() ? '全选当前筛选结果' : '全选所有已授权同事'}
                      <span className="ml-1 text-[11px] font-normal text-slate-400">
                        （共 {filteredPeers.length} 人）
                      </span>
                    </span>
                  </label>
                  {selectedPeerNames.length > 0 && (
                    <button
                      type="button"
                      onClick={() => setSelectedPeerNames([])}
                      className="text-[11px] text-slate-400 hover:text-slate-600 dark:hover:text-zinc-200"
                    >
                      清空已选
                    </button>
                  )}
                </div>
              )}

              <div className="mt-2.5 max-h-96 flex-1 space-y-2.5 overflow-y-auto">
                {cfg.allowedPeers.length === 0 && (
                  <div className="rounded-xl border border-dashed border-slate-200 py-14 text-center text-xs text-slate-400 dark:border-zinc-800">
                    尚未授权任何同事。可从左侧通讯录勾选添加，或点击右上角「手动添加同事」。
                  </div>
                )}

                {filteredPeers.map((peer) => {
                  const isPeerChecked = selectedPeerNames.includes(peer.name);
                  return (
                  <div
                    key={peer.name}
                    className={`rounded-xl border p-3.5 text-xs transition ${
                      isPeerChecked
                        ? 'border-rose-200 bg-rose-50/40 dark:border-rose-900/60 dark:bg-rose-950/20'
                        : 'border-slate-200/80 bg-slate-50/50 dark:border-zinc-800 dark:bg-zinc-800/40'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <input
                          type="checkbox"
                          checked={isPeerChecked}
                          onChange={(e) =>
                            setSelectedPeerNames((prev) =>
                              e.target.checked ? [...prev, peer.name] : prev.filter((x) => x !== peer.name)
                            )
                          }
                          className="rounded border-slate-300 text-rose-600"
                        />
                        <span className="text-sm font-semibold text-slate-900 dark:text-zinc-100">{peer.name}</span>
                        {peer.department && (
                          <span className="rounded-md bg-white px-2 py-0.5 text-[11px] text-slate-500 shadow-2xs dark:bg-zinc-800">
                            {peer.department}
                          </span>
                        )}
                        <span className="font-mono text-slate-500">
                          固定 IP：{peer.staticIps.join(', ') || '未填'}
                        </span>
                      </div>

                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => generatePairCode(peer.name)}
                          disabled={cfg.strictStaticIpOnly || (!dashboard.shareUsesHttps && !cfg.allowIntranetHttpPairing)}
                          className="inline-flex items-center gap-1 rounded-lg border border-emerald-200 bg-emerald-50 px-2.5 py-1 font-medium text-emerald-700 hover:bg-emerald-100 disabled:opacity-50 dark:border-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-300"
                          title={
                            cfg.strictStaticIpOnly
                              ? '已开启“严格仅认静态 IP”，无法签发配对码'
                              : !dashboard.shareUsesHttps && !cfg.allowIntranetHttpPairing
                                ? '默认要求 HTTPS 配对；如需过渡期启用，请在设置中显式开启 HTTP 配对兼容'
                                : dashboard.shareUsesHttps
                                  ? '生成 6 位配对码（HTTPS 加密校验）'
                                  : '生成 6 位配对码（院内 HTTP 兼容模式）'
                          }
                        >
                          <KeyRound className="h-3 w-3" />
                          Wi-Fi 配对码
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            setPeerModal({
                              name: peer.name,
                              department: peer.department || '',
                              ipsText: peer.staticIps.join(', '),
                            })
                          }
                          className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-slate-600 hover:bg-slate-50 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300"
                        >
                          编辑 IP
                        </button>
                        <button
                          type="button"
                          onClick={() => removePeer(peer)}
                          className="rounded-lg p-1 text-slate-400 hover:text-rose-600"
                          title="移除授权"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </div>

                    {peer.boundDevices && peer.boundDevices.length > 0 && (
                      <div className="mt-2.5 flex flex-wrap gap-2 border-t border-slate-200/60 pt-2 dark:border-zinc-700/60">
                        {peer.boundDevices.map((dev) => (
                          <div
                            key={dev.deviceId}
                            className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-2 py-1 text-[11px] text-slate-600 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300"
                          >
                            <Laptop className="h-3 w-3 text-blue-600" />
                            <span>{dev.deviceLabel}</span>
                            {dev.lastIp && <span className="font-mono text-slate-400">({dev.lastIp})</span>}
                            <button
                              type="button"
                              onClick={() => revokeDevice(peer.name, dev.deviceId)}
                              className="ml-1 text-rose-500 hover:underline"
                            >
                              解绑
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                  );
                })}
              </div>
            </div>
          </div>
        </>
      ) : (
        /* 可访问的同事 / 部门共享知识库 */
        <div className="rounded-2xl border border-slate-200/90 bg-white p-5 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
                {isAdmin ? '当前内网已发现且对我开放的知识库' : '当前部门已开放共享的知识库'}
              </h3>
              <p className="text-xs text-slate-500">
                {isAdmin
                  ? `融合「同网段零配置自动发现」与「院内登记中心（${cfg.registryUrl || '未配置'}）」实时状态`
                  : '库主任选择「部门共享」后默认对当前部门全体成员开放'}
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
                  <th className="px-4 py-2.5 font-semibold">{isAdmin ? '库主人' : '共享同事'}</th>
                  {!isAdmin && <th className="px-4 py-2.5 font-semibold">所属部门</th>}
                  <th className="px-4 py-2.5 font-semibold">知识库名称</th>
                  <th className="px-4 py-2.5 font-semibold">文档篇数</th>
                  {isAdmin && <th className="px-4 py-2.5 font-semibold">发现来源</th>}
                  {isAdmin && <th className="px-4 py-2.5 font-semibold">节点地址</th>}
                  <th className="py-2.5 pl-4 text-right font-semibold">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-zinc-800">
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
                    {!isAdmin && (
                      <td className="px-4 py-3 text-slate-500">{lib.department || cfg.department || '本部门'}</td>
                    )}
                    <td className="px-4 py-3 text-slate-700 dark:text-zinc-300">{lib.libName}</td>
                    <td className="px-4 py-3 font-mono">{lib.docCount} 篇</td>
                    {isAdmin && <td className="px-4 py-3 text-slate-500">{lib.source}</td>}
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

      {/* 手动添加/编辑同事弹窗 */}
      {peerModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4">
          <form
            onSubmit={savePeerManual}
            className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl dark:border-zinc-800 dark:bg-zinc-900"
          >
            <h3 className="text-base font-semibold text-slate-900 dark:text-zinc-100">添加 / 编辑授权同事</h3>
            <div className="mt-4 space-y-3 text-xs">
              <div>
                <label className="mb-1 block font-semibold text-slate-700 dark:text-zinc-300">同事姓名</label>
                <input
                  type="text"
                  required
                  value={peerModal.name}
                  onChange={(e) => setPeerModal({ ...peerModal, name: e.target.value })}
                  placeholder="如：张三"
                  className="w-full rounded-xl border border-slate-200 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-800"
                />
              </div>
              <div>
                <label className="mb-1 block font-semibold text-slate-700 dark:text-zinc-300">
                  固定内网 IP（多个固定 IP 用逗号分隔）
                </label>
                <input
                  type="text"
                  required
                  value={peerModal.ipsText}
                  onChange={(e) => setPeerModal({ ...peerModal, ipsText: e.target.value })}
                  placeholder="如：10.91.1.23, 10.91.20.15"
                  className="w-full rounded-xl border border-slate-200 px-3 py-2 font-mono text-sm dark:border-zinc-700 dark:bg-zinc-800"
                />
              </div>
              <div>
                <label className="mb-1 block font-semibold text-slate-700 dark:text-zinc-300">所属部门 / 备注</label>
                <input
                  type="text"
                  value={peerModal.department}
                  onChange={(e) => setPeerModal({ ...peerModal, department: e.target.value })}
                  placeholder="如：水文所 / 规划一所"
                  className="w-full rounded-xl border border-slate-200 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-800"
                />
              </div>
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setPeerModal(null)}
                className="rounded-xl border border-slate-200 px-4 py-2 text-xs font-semibold text-slate-600"
              >
                取消
              </button>
              <button type="submit" className="rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white">
                保存授权
              </button>
            </div>
          </form>
        </div>
      )}

      {/* 粘贴 CSV 导入通讯录弹窗 */}
      {csvModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4">
          <div className="w-full max-w-lg rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl dark:border-zinc-800 dark:bg-zinc-900">
            <h3 className="text-base font-semibold text-slate-900 dark:text-zinc-100">粘贴 CSV 导入院内通讯录</h3>
            <p className="mt-1 text-xs text-slate-500">每行格式：姓名,IP,部门（导入后仅进入左侧地址簿，不会自动授权）</p>
            <textarea
              rows={8}
              value={csvText}
              onChange={(e) => setCsvText(e.target.value)}
              placeholder={'姓名,IP,部门\n张三,10.91.1.23,水文所\n李四,10.91.1.24,规划一所'}
              className="mt-3 w-full rounded-xl border border-slate-200 p-3 font-mono text-xs dark:border-zinc-700 dark:bg-zinc-800"
            />
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setCsvModalOpen(false)}
                className="rounded-xl border border-slate-200 px-4 py-2 text-xs font-semibold"
              >
                取消
              </button>
              <button
                type="button"
                onClick={async () => {
                  try {
                    const res = await apiFetch<{ count: number }>('/api/v2/admin/address-book/import', {
                      method: 'POST',
                      body: JSON.stringify({ csvText, replace: false }),
                    });
                    setCsvModalOpen(false);
                    setCsvText('');
                    onNotify(`已导入通讯录（共 ${res.count} 人）`);
                    onRefresh();
                  } catch (err: any) {
                    onNotify(err.message);
                  }
                }}
                className="rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white"
              >
                确认导入
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
