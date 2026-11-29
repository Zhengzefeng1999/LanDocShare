import React, { useEffect, useState } from 'react';
import { ShieldCheck, KeyRound, Wifi, RefreshCw, AlertCircle } from 'lucide-react';
import { ApiError, apiFetch } from '../api';
import { BrandLogo } from './BrandLogo';

interface Props {
  onLoggedIn: () => Promise<void> | void;
  onNotify?: (msg: string) => void;
}

interface AccountStatusResp {
  ok: boolean;
  currentIp: string;
  hubReachable: boolean;
  hubError: string;
  account: {
    hubUrl: string;
    username: string;
  };
  directoryNames: { username: string; department: string }[];
}

export const LoginGate: React.FC<Props> = ({ onLoggedIn, onNotify }) => {
  const [status, setStatus] = useState<AccountStatusResp | null>(null);
  const [loadingStatus, setLoadingStatus] = useState(true);
  const [username, setUsername] = useState('');
  const [activationCode, setActivationCode] = useState('');
  const [deviceLabel, setDeviceLabel] = useState('办公Wi-Fi笔记本');
  const [showActivation, setShowActivation] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  const loadStatus = async () => {
    setLoadingStatus(true);
    setErrorMsg('');
    try {
      const res = await apiFetch<AccountStatusResp>('/api/v2/account/status');
      setStatus(res);
      if (res.hubError) setErrorMsg(res.hubError);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '无法获取本机网络与中心状态');
    } finally {
      setLoadingStatus(false);
    }
  };

  useEffect(() => {
    loadStatus();
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanName = username.trim();
    if (!cleanName) return;
    setSubmitting(true);
    setErrorMsg('');
    try {
      const res = await apiFetch<{ ok: boolean; message: string }>('/api/v2/account/login', {
        method: 'POST',
        body: JSON.stringify({
          username: cleanName,
          activationCode: showActivation ? activationCode.trim() : '',
          deviceLabel: deviceLabel.trim(),
        }),
      });
      onNotify?.(res.message || `欢迎，${cleanName}`);
      await onLoggedIn();
    } catch (err: any) {
      const msg = err?.message || '登录校验失败';
      setErrorMsg(msg);
      // 复审第十轮 F-13：优先用服务端结构化字段 needsActivationCode（LibraryServerBuilder 登录接口随 401 一起返回），
      // 只有旧服务端没有该字段时才退回按错误文案关键字判断；服务端明确说 false 时不再靠文案猜。
      const needsCode = err instanceof ApiError ? err.get<boolean>('needsActivationCode') : undefined;
      if (needsCode === true) {
        setShowActivation(true);
      } else if (needsCode === undefined && (msg.includes('激活码') || msg.includes('不一致'))) {
        setShowActivation(true);
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main className="flex min-h-screen items-center justify-center bg-slate-50 px-4 py-8 dark:bg-zinc-950">
      <div className="w-full max-w-md rounded-2xl border border-slate-200/90 bg-white p-7 shadow-sm dark:border-zinc-800 dark:bg-zinc-900">
        <div className="flex items-center gap-3">
          <BrandLogo className="h-11 w-11 shrink-0 drop-shadow-xs" />
          <div>
            <h1 className="text-lg font-bold text-slate-900 dark:text-zinc-100">LanDocShare 院内登录</h1>
            <p className="text-xs text-slate-500 dark:text-zinc-400">输入本人姓名，系统自动核验当前办公电脑 IP</p>
          </div>
        </div>

        <div className="mt-5 flex flex-wrap items-center justify-between gap-2 rounded-xl bg-slate-50 px-3.5 py-2.5 text-xs text-slate-600 dark:bg-zinc-800/70 dark:text-zinc-300">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-600" />
            <span>
              当前设备 IP：
              <code className="ml-1 font-mono font-semibold text-slate-900 dark:text-zinc-100">
                {loadingStatus ? '检测中…' : status?.currentIp || '未识别'}
              </code>
            </span>
          </div>
          <button
            type="button"
            onClick={loadStatus}
            className="inline-flex items-center gap-1 text-blue-600 hover:underline"
            title="刷新网络与中心状态"
          >
            <RefreshCw className={`h-3 w-3 ${loadingStatus ? 'animate-spin' : ''}`} />
            刷新
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label htmlFor="login-username" className="mb-1.5 block text-xs font-semibold text-slate-700 dark:text-zinc-300">
              本人姓名
            </label>
            <input
              id="login-username"
              type="text"
              list="hub-directory-names"
              required
              autoFocus
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="输入或选择姓名（如：郑泽锋）"
              className="w-full rounded-xl border border-slate-200 bg-white px-3.5 py-2.5 text-sm focus:border-blue-500 focus:outline-none dark:border-zinc-700 dark:bg-zinc-800"
            />
            <datalist id="hub-directory-names">
              {(status?.directoryNames ?? []).map((item) => (
                <option key={item.username} value={item.username}>
                  {item.department ? `${item.username} · ${item.department}` : item.username}
                </option>
              ))}
            </datalist>
            {status?.directoryNames && status.directoryNames.length > 0 && (
              <p className="mt-1 text-[11px] text-slate-400">
                已连接院内花名册（共 {status.directoryNames.length} 人），固定办公电脑输入姓名即可免密进入
              </p>
            )}
          </div>

          {showActivation && (
            <div className="space-y-3 rounded-xl border border-blue-200/80 bg-blue-50/50 p-3.5 dark:border-blue-900/60 dark:bg-blue-950/20">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-blue-900 dark:text-blue-300">
                <Wifi className="h-3.5 w-3.5" />
                办公 Wi-Fi 笔记本首次激活（绑定后自动免密）
              </div>
              <div>
                <label htmlFor="login-activation-code" className="mb-1 block text-xs font-medium text-slate-700 dark:text-zinc-300">
                  管理员签发的 6 位激活码
                </label>
                <input
                  id="login-activation-code"
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  value={activationCode}
                  onChange={(e) => setActivationCode(e.target.value)}
                  placeholder="6 位数字激活码"
                  className="w-full rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-center font-mono text-base font-bold tracking-[0.3em] focus:border-blue-500 focus:outline-none dark:border-zinc-700 dark:bg-zinc-800"
                />
              </div>
              <div>
                <label htmlFor="login-device-label" className="mb-1 block text-xs font-medium text-slate-700 dark:text-zinc-300">
                  设备备注
                </label>
                <input
                  id="login-device-label"
                  type="text"
                  value={deviceLabel}
                  onChange={(e) => setDeviceLabel(e.target.value)}
                  placeholder="如：我的办公笔记本"
                  className="w-full rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs focus:border-blue-500 focus:outline-none dark:border-zinc-700 dark:bg-zinc-800"
                />
              </div>
            </div>
          )}

          {errorMsg && (
            <div role="alert" className="flex items-start gap-2 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs leading-relaxed text-rose-700 dark:border-rose-900/60 dark:bg-rose-950/30 dark:text-rose-300">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{errorMsg}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={submitting || !username.trim()}
            className="w-full rounded-xl bg-blue-600 py-2.5 text-sm font-semibold text-white shadow-xs transition hover:bg-blue-700 disabled:opacity-50"
          >
            {submitting ? '正在向院内中心核验…' : showActivation && activationCode.trim() ? '验证激活码并登录' : '验证本机 IP 并登录'}
          </button>

          {!showActivation && (
            <div className="text-center">
              <button
                type="button"
                onClick={() => setShowActivation(true)}
                className="inline-flex items-center gap-1 text-xs text-slate-500 hover:text-blue-600 dark:text-zinc-400"
              >
                <KeyRound className="h-3.5 w-3.5" />
                正在使用办公 Wi-Fi 笔记本（动态 IP）？使用 6 位激活码登录
              </button>
            </div>
          )}
        </form>

        {status?.account?.hubUrl && (
          <div className="mt-5 border-t border-slate-100 pt-3 text-center font-mono text-[11px] text-slate-400 dark:border-zinc-800">
            院内中心：{status.account.hubUrl}
          </div>
        )}
      </div>
    </main>
  );
};
