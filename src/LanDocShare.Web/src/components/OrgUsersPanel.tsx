import React, { useEffect, useState } from 'react';
import {
  Users,
  UserPlus,
  Upload,
  KeyRound,
  Shield,
  Trash2,
  RefreshCw,
  Copy,
  Check,
  Laptop,
  Edit3
} from 'lucide-react';
import { apiFetch, HubUserAccount, PendingActivationCode, PendingActivationSummary, pickNativePath, RosterEntry } from '../api';

interface Props {
  isSuperAdmin: boolean;
  onNotify: (msg: string) => void;
  onRefreshDashboard: () => void;
}

export const OrgUsersPanel: React.FC<Props> = ({ isSuperAdmin, onNotify, onRefreshDashboard }) => {
  const [users, setUsers] = useState<HubUserAccount[]>([]);
  const [justIssuedCodes, setJustIssuedCodes] = useState<PendingActivationCode[]>([]);
  const [pendingSummaries, setPendingSummaries] = useState<PendingActivationSummary[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  const [deptFilter, setDeptFilter] = useState('');
  const [copiedCode, setCopiedCode] = useState('');

  const [editModal, setEditModal] = useState<{
    username: string;
    department: string;
    role: 'Member' | 'Admin' | 'SuperAdmin';
    ipsText: string;
    enabled: boolean;
    isNew: boolean;
  } | null>(null);

  const [csvModalOpen, setCsvModalOpen] = useState(false);
  const [csvText, setCsvText] = useState('');
  // P3-4：从本地文件预览时服务端不再回吐 csvText，这里记住源文件路径；导入时直接给路径。
  const [csvFilePath, setCsvFilePath] = useState('');
  const [csvPreview, setCsvPreview] = useState<{ count: number; entries: RosterEntry[]; warnings: string[] } | null>(null);

  const loadUsers = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await apiFetch<{
        ok: boolean;
        users: HubUserAccount[];
        activationSummaries?: PendingActivationSummary[];
      }>('/api/v2/admin/hub/users');
      setUsers(res.users || []);
      setPendingSummaries(res.activationSummaries || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : '加载部门成员账号失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadUsers();
  }, []);

  const deptCounts = new Map<string, number>();
  for (const u of users) {
    const d = (u.department || '').trim();
    if (d) deptCounts.set(d, (deptCounts.get(d) || 0) + 1);
  }
  const departments = Array.from(deptCounts.entries()).sort((a, b) => b[1] - a[1]);

  const filtered = users.filter((u) => {
    if (deptFilter && (u.department || '').trim() !== deptFilter) return false;
    const kw = search.trim().toLowerCase();
    if (!kw) return true;
    return (
      u.username.toLowerCase().includes(kw) ||
      (u.department || '').toLowerCase().includes(kw) ||
      u.staticIps.some((ip) => ip.includes(kw))
    );
  });

  const saveUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editModal) return;
    try {
      await apiFetch('/api/v2/admin/hub/users/upsert', {
        method: 'POST',
        body: JSON.stringify({
          username: editModal.username.trim(),
          department: editModal.department.trim(),
          role: editModal.role,
          ipsText: editModal.ipsText,
          enabled: editModal.enabled,
        }),
      });
      onNotify(`已保存账号「${editModal.username.trim()}」并同步至中心花名册`);
      setEditModal(null);
      await loadUsers();
      onRefreshDashboard();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '保存失败');
    }
  };

  const deleteUser = async (username: string) => {
    if (!confirm(`确定从部门花名册中删除「${username}」吗？删除后该同事将无法登录工作台。`)) return;
    try {
      await apiFetch('/api/v2/admin/hub/users/delete', {
        method: 'POST',
        body: JSON.stringify({ username }),
      });
      onNotify(`已删除账号「${username}」`);
      await loadUsers();
      // P2-17：删完成员必须刷新 dashboard —— 侧栏的「部门共享中 · N 人可查」与库卡片里的
      // 「中心名单全员可查」都读 dashboard.departmentSync.memberCount，不刷新就会一直显示旧人数。
      onRefreshDashboard();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '删除失败');
    }
  };

  const issueActivationCode = async (username: string) => {
    try {
      const res = await apiFetch<{ ok: boolean; activation: PendingActivationCode }>('/api/v2/admin/hub/users/activation-code', {
        method: 'POST',
        body: JSON.stringify({ username }),
      });
      if (res.activation) {
        setJustIssuedCodes((prev) => [res.activation, ...prev.filter((x) => x.username !== res.activation.username)]);
      }
      onNotify(`已为「${username}」签发 6 位 Wi-Fi 设备激活码（10 分钟有效）`);
      await loadUsers();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '签发失败');
    }
  };

  const revokeDevice = async (username: string, deviceId: string) => {
    try {
      await apiFetch('/api/v2/admin/hub/users/revoke-device', {
        method: 'POST',
        body: JSON.stringify({ username, deviceId }),
      });
      onNotify(`已解绑「${username}」的设备`);
      await loadUsers();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '解绑失败');
    }
  };

  const previewCsvText = async (text: string, filePath?: string) => {
    try {
      // P3-4：回执只给结构化结果（count / entries / warnings），不再回吐上传内容；
      // 弹窗里的文本框用调用方自己的 text（从文件选时的是空串，需要用户自己粘贴或直接确认导入）。
      const res = await apiFetch<{ ok: boolean; count: number; entries: RosterEntry[]; warnings: string[] }>(
        '/api/v2/admin/hub/users/preview-csv',
        {
          method: 'POST',
          body: JSON.stringify(filePath ? { filePath } : { csvText: text }),
        }
      );
      setCsvText(text);
      setCsvFilePath(filePath || '');
      setCsvPreview({ count: res.count || 0, entries: res.entries || [], warnings: res.warnings || [] });
      setCsvModalOpen(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '解析 CSV 失败');
    }
  };

  const importCsv = async () => {
    if (!csvFilePath && !csvText.trim()) return;
    try {
      const res = await apiFetch<{ imported: number; total: number; warnings?: string[] }>('/api/v2/admin/hub/users/import-csv', {
        method: 'POST',
        body: JSON.stringify(csvFilePath ? { filePath: csvFilePath } : { csvText }),
      });
      setCsvModalOpen(false);
      setCsvText('');
      setCsvFilePath('');
      setCsvPreview(null);
      const warnSuffix = res.warnings && res.warnings.length > 0 ? `（提示：${res.warnings[0]}）` : '';
      onNotify(`已导入 ${res.imported} 条记录，当前部门花名册共 ${res.total} 个账号${warnSuffix}`);
      await loadUsers();
      onRefreshDashboard();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '导入失败');
    }
  };

  const importCsvFile = async () => {
    const path = await pickNativePath('csv', '选择部门花名册 CSV（姓名,IP,专业所/部门）');
    if (!path) return; // 用户取消文件选择时直接回到列表，不再弹窗干扰
    await previewCsvText('', path);
  };

  const adminCount = users.filter((u) => u.enabled && (u.role === 'Admin' || u.role === 'SuperAdmin')).length;
  const memberCount = users.filter((u) => u.enabled && u.role === 'Member').length;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200/90 bg-white p-5 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
        <div>
          <h2 className="flex items-center gap-2 text-xl font-semibold text-slate-900 dark:text-zinc-100">
            <Users className="h-5 w-5 text-blue-600" />
            部门成员与角色管理
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-zinc-400">
            共 {users.length} 名成员（管理员 {adminCount} 人 · 普通用户 {memberCount} 人）。部门共享即向此处全部启用成员（含各下属专业所）开放。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={loadUsers}
            className="inline-flex items-center gap-1 whitespace-nowrap rounded-xl border border-slate-200 px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-200"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            刷新
          </button>
          <button
            type="button"
            onClick={importCsvFile}
            className="inline-flex items-center gap-1 whitespace-nowrap rounded-xl border border-slate-200 px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-200"
          >
            <Upload className="h-3.5 w-3.5" />
            选择 CSV 文件
          </button>
          <button
            type="button"
            onClick={() => {
              setCsvText('');
              setCsvPreview(null);
              setCsvModalOpen(true);
            }}
            className="inline-flex items-center gap-1 whitespace-nowrap rounded-xl border border-slate-200 px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-200"
          >
            粘贴 CSV
          </button>
          <button
            type="button"
            onClick={() =>
              setEditModal({
                username: '',
                department: '',
                role: 'Member',
                ipsText: '',
                enabled: true,
                isNew: true,
              })
            }
            className="inline-flex items-center gap-1 whitespace-nowrap rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-700"
          >
            <UserPlus className="h-3.5 w-3.5" />
            新增成员
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-700 dark:border-rose-900 dark:bg-rose-950/30 dark:text-rose-300">
          {error}
        </div>
      )}

      {justIssuedCodes.length > 0 && (
        <div className="rounded-2xl border border-emerald-200 bg-emerald-50/70 p-4 dark:border-emerald-900/60 dark:bg-emerald-950/30">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs font-semibold text-emerald-900 dark:text-emerald-300">
            <span>刚刚签发的 Wi-Fi 设备激活码（仅本次展示一次，10 分钟内有效，刷新页面后将隐藏明文）</span>
            <button
              type="button"
              onClick={() => setJustIssuedCodes([])}
              className="text-[11px] font-medium text-emerald-700 hover:underline dark:text-emerald-400"
            >
              收起
            </button>
          </div>
          <div className="flex flex-wrap gap-3">
            {justIssuedCodes.map((c) => (
              <div
                key={c.code}
                className="inline-flex items-center gap-2.5 rounded-xl border border-emerald-300 bg-white px-3.5 py-2 shadow-2xs dark:bg-zinc-900"
              >
                <span className="text-xs font-semibold text-slate-700 dark:text-zinc-200">{c.username}：</span>
                <span className="font-mono text-base font-bold tracking-widest text-emerald-700 dark:text-emerald-400">
                  {c.code}
                </span>
                <button
                  type="button"
                  onClick={async () => {
                    // P2-17：navigator.clipboard 在非安全上下文 / 无权限 / WebView2 某些策略下会 reject，
                    // 未 catch 的话是「点了完全没反应」，用户以为按钮坏了。
                    try {
                      await navigator.clipboard.writeText(
                        `打开 LanDocShare 登录页，输入姓名「${c.username}」，点击“办公 Wi-Fi 笔记本激活码登录”并输入 6 位激活码：${c.code}（10 分钟内有效）`
                      );
                      setCopiedCode(c.code);
                      setTimeout(() => setCopiedCode(''), 1500);
                    } catch {
                      onNotify('自动复制失败：请手动选中激活码复制');
                    }
                  }}
                  className="inline-flex items-center gap-1 rounded-md bg-emerald-600 px-2 py-1 text-[11px] font-semibold text-white hover:bg-emerald-700"
                >
                  {copiedCode === c.code ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  复制指引
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {pendingSummaries.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 rounded-xl border border-slate-200 bg-slate-50/80 px-4 py-2.5 text-xs text-slate-600 dark:border-zinc-800 dark:bg-zinc-900/60 dark:text-zinc-300">
          <span className="font-medium">当前有效待激活账号：</span>
          {pendingSummaries.map((s) => (
            <span
              key={s.username}
              className="rounded-full bg-white px-2.5 py-0.5 text-[11px] font-medium text-emerald-700 shadow-2xs dark:bg-zinc-800 dark:text-emerald-300"
              title={`有效期至 ${new Date(s.expiresAt).toLocaleTimeString()}`}
            >
              {s.username}（待激活 · {new Date(s.expiresAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })} 截止）
            </span>
          ))}
        </div>
      )}

      <div className="rounded-2xl border border-slate-200/90 bg-white p-5 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="按姓名、专业所或登记 IP 搜索…"
            className="min-w-[220px] flex-1 rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2 text-xs focus:border-blue-500 focus:bg-white focus:outline-none dark:border-zinc-700 dark:bg-zinc-800"
          />
          {departments.length >= 2 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => setDeptFilter('')}
                className={`rounded-full px-2.5 py-1 text-[11px] font-medium ${
                  !deptFilter ? 'bg-slate-900 text-white dark:bg-zinc-100 dark:text-zinc-900' : 'bg-slate-100 text-slate-600 dark:bg-zinc-800 dark:text-zinc-300'
                }`}
              >
                全部 ({users.length})
              </button>
              {departments.map(([d, cnt]) => (
                <button
                  key={d}
                  type="button"
                  onClick={() => setDeptFilter(deptFilter === d ? '' : d)}
                  className={`rounded-full px-2.5 py-1 text-[11px] font-medium ${
                    deptFilter === d ? 'bg-blue-600 text-white' : 'bg-slate-100 text-slate-600 dark:bg-zinc-800 dark:text-zinc-300'
                  }`}
                >
                  {d} ({cnt})
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="mt-4 divide-y divide-slate-100 overflow-hidden rounded-xl border border-slate-200/80 dark:divide-zinc-800 dark:border-zinc-800">
          {filtered.length === 0 && (
            <div className="py-10 text-center text-xs text-slate-400">暂无匹配的成员账号</div>
          )}
          {filtered.map((u) => {
            const isUserAdmin = u.role === 'Admin' || u.role === 'SuperAdmin';
            const targetProtected = !isSuperAdmin && isUserAdmin;
            return (
            <div key={u.username} className={`p-3.5 text-xs ${!u.enabled ? 'opacity-55' : ''}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold text-slate-900 dark:text-zinc-100">{u.username}</span>
                  <span
                    className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                      u.role === 'SuperAdmin'
                        ? 'bg-violet-50 text-violet-700 dark:bg-violet-950/60 dark:text-violet-300'
                        : isUserAdmin
                        ? 'bg-indigo-50 text-indigo-700 dark:bg-indigo-950/60 dark:text-indigo-300'
                        : 'bg-slate-100 text-slate-600 dark:bg-zinc-800 dark:text-zinc-300'
                    }`}
                  >
                    {isUserAdmin && <Shield className="h-3 w-3" />}
                    {/* P2-17：不再把超级管理员显示成「管理员」——两级角色已经定型，
                        超管是「能改围栏/中心/证书」的那一个，混在一起会让人以为谁都能改。 */}
                    {u.role === 'SuperAdmin' ? '超级管理员' : isUserAdmin ? '管理员' : '普通用户'}
                  </span>
                  {u.department && (
                    <span className="rounded bg-slate-100 px-2 py-0.5 text-[11px] text-slate-500 dark:bg-zinc-800">
                      {u.department}
                    </span>
                  )}
                  {!u.enabled && (
                    <span className="rounded bg-rose-50 px-2 py-0.5 text-[11px] font-medium text-rose-600">已停用</span>
                  )}
                  <span className="font-mono text-slate-500">
                    登记 IP：{u.staticIps.length > 0 ? u.staticIps.join(', ') : '未填（仅激活码设备）'}
                  </span>
                </div>

                {targetProtected ? (
                  <span className="text-[11px] text-slate-400">仅超级管理员可任命或调整管理员；超级管理员账号只有超级管理员本人能修改</span>
                ) : (
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => issueActivationCode(u.username)}
                    className="inline-flex items-center gap-1 whitespace-nowrap rounded-lg border border-emerald-200 bg-emerald-50 px-2.5 py-1 font-medium text-emerald-700 hover:bg-emerald-100 dark:border-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-300"
                  >
                    <KeyRound className="h-3 w-3" />
                    Wi-Fi 激活码
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      setEditModal({
                        username: u.username,
                        department: u.department,
                        role: u.role,
                        ipsText: u.staticIps.join(', '),
                        enabled: u.enabled,
                        isNew: false,
                      })
                    }
                    className="inline-flex items-center gap-1 whitespace-nowrap rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-slate-600 hover:bg-slate-50 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300"
                  >
                    <Edit3 className="h-3 w-3" />
                    编辑
                  </button>
                  <button
                    type="button"
                    onClick={() => deleteUser(u.username)}
                    className="rounded-lg p-1 text-slate-400 hover:text-rose-600"
                    title="删除账号"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
                )}
              </div>

              {u.boundDevices && u.boundDevices.length > 0 && (
                <div className="mt-2 flex flex-wrap items-center gap-2 pl-1">
                  {u.boundDevices.map((d) => (
                    <span
                      key={d.deviceId}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-slate-50 px-2.5 py-1 text-[11px] text-slate-600 dark:bg-zinc-800 dark:text-zinc-300"
                    >
                      <Laptop className="h-3 w-3 text-blue-500" />
                      {d.deviceLabel || d.deviceId}
                      {d.lastIp && <code className="font-mono text-slate-400">({d.lastIp})</code>}
                      {!targetProtected && (
                        <button
                          type="button"
                          onClick={() => revokeDevice(u.username, d.deviceId)}
                          className="ml-1 text-rose-500 hover:underline"
                        >
                          解绑
                        </button>
                      )}
                    </span>
                  ))}
                </div>
              )}
            </div>
            );
          })}
        </div>
      </div>

      {editModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4">
          <form
            onSubmit={saveUser}
            className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl dark:border-zinc-800 dark:bg-zinc-900"
          >
            <h3 className="text-base font-semibold text-slate-900 dark:text-zinc-100">
              {editModal.isNew ? '新增院内成员账号' : `编辑账号：${editModal.username}`}
            </h3>
            <div className="mt-4 space-y-3 text-xs">
              <div>
                <label className="mb-1 block font-semibold text-slate-700 dark:text-zinc-300">姓名</label>
                <input
                  type="text"
                  required
                  disabled={!editModal.isNew}
                  value={editModal.username}
                  onChange={(e) => setEditModal({ ...editModal, username: e.target.value })}
                  placeholder="如：张三"
                  className="w-full rounded-xl border border-slate-200 px-3 py-2 text-sm disabled:bg-slate-100 dark:border-zinc-700 dark:bg-zinc-800"
                />
              </div>
              <div>
                <label className="mb-1 block font-semibold text-slate-700 dark:text-zinc-300">所属专业所</label>
                <input
                  type="text"
                  value={editModal.department}
                  onChange={(e) => setEditModal({ ...editModal, department: e.target.value })}
                  placeholder="如：战略所 / 防洪减灾所"
                  className="w-full rounded-xl border border-slate-200 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-800"
                />
              </div>
              <div>
                <label className="mb-1 block font-semibold text-slate-700 dark:text-zinc-300">角色权限</label>
                <select
                  value={editModal.role === 'SuperAdmin' ? 'Admin' : editModal.role}
                  onChange={(e) => setEditModal({ ...editModal, role: e.target.value as 'Member' | 'Admin' })}
                  className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-800"
                >
                  <option value="Member">普通用户（管理个人资料库与部门共享，无成员管理与系统设置权限）</option>
                  <option value="Admin">管理员（成员与角色管理、Wi-Fi 激活码签发；内网围栏与登记中心设置仅超级管理员可改）</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block font-semibold text-slate-700 dark:text-zinc-300">
                  登记固定内网 IP（多台办公机用逗号分隔，可留空）
                </label>
                <input
                  type="text"
                  value={editModal.ipsText}
                  onChange={(e) => setEditModal({ ...editModal, ipsText: e.target.value })}
                  placeholder="如：10.0.0.10, 10.0.0.11"
                  className="w-full rounded-xl border border-slate-200 px-3 py-2 font-mono text-sm dark:border-zinc-700 dark:bg-zinc-800"
                />
              </div>
              <label className="inline-flex cursor-pointer items-center gap-2 pt-1 font-medium text-slate-700 dark:text-zinc-300">
                <input
                  type="checkbox"
                  checked={editModal.enabled}
                  onChange={(e) => setEditModal({ ...editModal, enabled: e.target.checked })}
                  className="rounded border-slate-300 text-blue-600"
                />
                启用该账号登录权限
              </label>
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setEditModal(null)}
                className="rounded-xl border border-slate-200 px-4 py-2 text-xs font-semibold text-slate-600"
              >
                取消
              </button>
              <button type="submit" className="rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white">
                保存
              </button>
            </div>
          </form>
        </div>
      )}

      {csvModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4">
          <div className="w-full max-w-xl rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl dark:border-zinc-800 dark:bg-zinc-900">
            <h3 className="text-base font-semibold text-slate-900 dark:text-zinc-100">批量导入部门花名册 CSV</h3>
            <p className="mt-1 text-xs text-slate-500">每行格式：姓名,IP,专业所（兼容表头「部门」；已有管理员角色与绑定设备会自动保留，普通管理员无法修改管理员账号）</p>
            <textarea
              rows={7}
              value={csvText}
              onChange={(e) => {
                setCsvText(e.target.value);
                setCsvFilePath('');
                setCsvPreview(null);
              }}
              placeholder={'姓名,IP,专业所\n张三,10.0.0.10,示例所\n李四,10.0.0.11,示例所'}
              className="mt-3 w-full rounded-xl border border-slate-200 p-3 font-mono text-xs dark:border-zinc-700 dark:bg-zinc-800"
            />
            {csvFilePath && (
              <p className="mt-1 text-[11px] text-slate-500">正在使用本地文件：{csvFilePath}（不在此处回显内容，点「确认导入」会直接读取该文件）</p>
            )}
            {csvPreview && (
              <div className="mt-3 space-y-2 rounded-xl border border-slate-200 bg-slate-50/80 p-3 text-xs dark:border-zinc-800 dark:bg-zinc-800/50">
                <div className="font-semibold text-slate-800 dark:text-zinc-200">
                  解析预览：有效记录 <span className="text-blue-600">{csvPreview.count}</span> 条
                  {csvPreview.warnings.length > 0 && <span className="ml-2 text-amber-600">· {csvPreview.warnings.length} 条提醒</span>}
                </div>
                {csvPreview.warnings.length > 0 && (
                  <div className="max-h-20 overflow-y-auto text-[11px] text-amber-700 dark:text-amber-300">
                    {csvPreview.warnings.map((w, idx) => <div key={idx}>• {w}</div>)}
                  </div>
                )}
                {csvPreview.entries.length > 0 && (
                  <div className="max-h-28 overflow-y-auto rounded-lg bg-white p-2 font-mono text-[11px] dark:bg-zinc-900">
                    {csvPreview.entries.slice(0, 8).map((item, idx) => (
                      <div key={idx} className="truncate">
                        {item.name} · {item.ip || '无固定IP'} · {item.department || '未填专业所'}
                      </div>
                    ))}
                    {csvPreview.entries.length > 8 && (
                      <div className="text-slate-400">…其余 {csvPreview.entries.length - 8} 条已省略预览</div>
                    )}
                  </div>
                )}
              </div>
            )}
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  setCsvModalOpen(false);
                  setCsvFilePath('');
                  setCsvPreview(null);
                }}
                className="rounded-xl border border-slate-200 px-4 py-2 text-xs font-semibold"
              >
                取消
              </button>
              {!csvPreview && (
                <button
                  type="button"
                  disabled={!csvText.trim()}
                  onClick={() => previewCsvText(csvText)}
                  className="rounded-xl border border-blue-200 bg-blue-50 px-4 py-2 text-xs font-semibold text-blue-700 disabled:opacity-50"
                >
                  预览校验
                </button>
              )}
              <button
                type="button"
                disabled={(!csvFilePath && !csvText.trim()) || (csvPreview !== null && csvPreview.count === 0)}
                onClick={importCsv}
                className="rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white disabled:opacity-50"
              >
                确认导入并同步至中心
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
