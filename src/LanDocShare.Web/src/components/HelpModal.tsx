import React, { useEffect, useRef, useState } from 'react';
import {
  BookOpen,
  Search,
  Database,
  Users,
  Bot,
  Shield,
  X,
  CheckCircle2,
  HelpCircle
} from 'lucide-react';

interface Props {
  open: boolean;
  isAdmin: boolean;
  isSuperAdmin: boolean;
  onClose: () => void;
}

type HelpCategory = 'quickstart' | 'search' | 'libraries' | 'sharing' | 'ai' | 'admin';

export const HelpModal: React.FC<Props> = ({ open, isAdmin, isSuperAdmin, onClose }) => {
  const [tab, setTab] = useState<HelpCategory>('quickstart');
  const dialogRef = React.useRef<HTMLDivElement | null>(null);
  const restoreFocusRef = React.useRef<HTMLElement | null>(null);
  // 复审第十轮 F-10：父组件每 3 秒轮询重渲染时传入的 onClose 是新函数，若把它放进 effect 依赖，
  // 焦点陷阱会被反复卸载重挂（焦点每 3 秒被拽回第一个控件）。这里用 ref 持有最新回调，effect 只依赖 open。
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  // 打开时把焦点移进弹窗、关闭时还原到原来的元素；
  // 只处理 Escape 不够——键盘用户会 Tab 到背景页面里去（复审报告体验项 3）
  useEffect(() => {
    if (!open) return;
    restoreFocusRef.current = document.activeElement as HTMLElement | null;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onCloseRef.current();
        return;
      }
      if (e.key !== 'Tab') return;
      const root = dialogRef.current;
      if (!root) return;
      const focusables = root.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
      );
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement as HTMLElement | null;
      if (!e.shiftKey && active === last) {
        e.preventDefault();
        first.focus();
      } else if (e.shiftKey && (active === first || active === root)) {
        e.preventDefault();
        last.focus();
      }
    };
    window.addEventListener('keydown', onKey);
    const timer = window.setTimeout(() => {
      const root = dialogRef.current;
      const target = root?.querySelector<HTMLElement>(
        'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])'
      );
      (target ?? root)?.focus();
    }, 0);
    return () => {
      window.removeEventListener('keydown', onKey);
      window.clearTimeout(timer);
      restoreFocusRef.current?.focus?.();
    };
  }, [open]);

  if (!open) return null;

  const categories: { key: HelpCategory; label: string; icon: React.ReactNode }[] = [
    { key: 'quickstart', label: '快速上手', icon: <BookOpen className="h-4 w-4" /> },
    { key: 'search', label: '精准检索技巧', icon: <Search className="h-4 w-4" /> },
    { key: 'libraries', label: '我的资料库', icon: <Database className="h-4 w-4" /> },
    { key: 'sharing', label: '共享与安全边界', icon: <Users className="h-4 w-4" /> },
    { key: 'ai', label: 'AI 助手免安装接入', icon: <Bot className="h-4 w-4" /> },
    ...(isAdmin ? [{ key: 'admin' as const, label: '管理员指南', icon: <Shield className="h-4 w-4" /> }] : []),
  ];

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4 backdrop-blur-xs"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="help-modal-title"
        tabIndex={-1}
        className="flex max-h-[88vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl outline-none dark:border-zinc-700 dark:bg-zinc-900"
      >
        <header className="flex items-center justify-between border-b border-slate-200 px-6 py-4 dark:border-zinc-800">
          <div className="flex items-center gap-2.5">
            <div className="rounded-xl bg-blue-50 p-2 text-blue-600 dark:bg-blue-950/60 dark:text-blue-300">
              <HelpCircle className="h-5 w-5" />
            </div>
            <div>
              <h2 id="help-modal-title" className="text-base font-bold text-slate-900 dark:text-zinc-100">
                LanDocShare 产品使用说明
              </h2>
              <p className="text-xs text-slate-500 dark:text-zinc-400">
                按功能分类查看操作指南与检索技巧（当前身份：{isAdmin ? '管理员' : '普通用户'}）
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="关闭使用说明"
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-zinc-800"
          >
            <X className="h-5 w-5" />
          </button>
        </header>

        <div className="flex min-h-0 flex-1 flex-col md:flex-row">
          <nav className="flex shrink-0 gap-1 overflow-x-auto border-b border-slate-200 bg-slate-50/70 p-3 md:w-52 md:flex-col md:border-r md:border-b-0 dark:border-zinc-800 dark:bg-zinc-950/40">
            {categories.map((item) => {
              const active = tab === item.key;
              return (
                <button
                  key={item.key}
                  type="button"
                  onClick={() => setTab(item.key)}
                  className={`flex shrink-0 items-center gap-2 rounded-xl px-3 py-2 text-left text-xs font-semibold transition ${
                    active
                      ? 'bg-blue-600 text-white shadow-xs'
                      : 'text-slate-600 hover:bg-white hover:text-slate-900 dark:text-zinc-300 dark:hover:bg-zinc-800'
                  }`}
                >
                  {item.icon}
                  {item.label}
                </button>
              );
            })}
          </nav>

          <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-6 text-xs leading-relaxed text-slate-700 dark:text-zinc-300">
            {tab === 'quickstart' && (
              <>
                <h3 className="text-base font-bold text-slate-900 dark:text-zinc-100">三步完成院内资料库配置与使用</h3>
                <div className="space-y-3">
                  <div className="rounded-xl border border-slate-200/90 bg-slate-50/60 p-4 dark:border-zinc-800 dark:bg-zinc-800/40">
                    <div className="font-semibold text-slate-900 dark:text-zinc-100">1. 登录验证（自动核验本机 IP）</div>
                    <p className="mt-1">
                      在固定办公电脑上直接输入本人姓名点击登录，系统会自动核对登记的内网 IP，核验通过即免密进入。如使用办公 Wi-Fi 笔记本（IP 会动态变化），首次向管理员索取 6 位激活码绑定设备后即可自动免密登录。
                    </p>
                  </div>
                  <div className="rounded-xl border border-slate-200/90 bg-slate-50/60 p-4 dark:border-zinc-800 dark:bg-zinc-800/40">
                    <div className="font-semibold text-slate-900 dark:text-zinc-100">2. 选择资料文件夹建库</div>
                    <p className="mt-1">
                      打开左侧「我的资料库 / 我的知识库」→ 点击「选择文件夹建库」，选中存放报告、规范或纪要的文件夹。系统只读取内容建立本地索引，<strong>不会移动或改动任何原始文档</strong>。
                    </p>
                  </div>
                  <div className="rounded-xl border border-slate-200/90 bg-slate-50/60 p-4 dark:border-zinc-800 dark:bg-zinc-800/40">
                    <div className="font-semibold text-slate-900 dark:text-zinc-100">3. 开启部门共享或更新版本</div>
                    <p className="mt-1">
                      在「共享与同事」选择「<strong>部门共享</strong>」即可对本部门全部同事开放（新入部同事自动实时同步，无需手动维护名单）；若需仅自己使用，可切换为「仅本机自用」。当左下角出现绿色升级箭头或顶部弹出新版横幅时，点「立即更新」即可一键升级。
                    </p>
                  </div>
                </div>
              </>
            )}

            {tab === 'search' && (
              <>
                <h3 className="text-base font-bold text-slate-900 dark:text-zinc-100">精准多词检索与表格查阅</h3>
                <div className="space-y-3">
                  <div className="rounded-xl border border-blue-200/70 bg-blue-50/50 p-4 dark:border-blue-900/50 dark:bg-blue-950/20">
                    <div className="font-semibold text-blue-900 dark:text-blue-300">多关键词精确组合（支持半角/全角空格）</div>
                    <ul className="mt-2 space-y-1.5">
                      <li>• <strong>空格分隔多词</strong>：输入 <code className="rounded bg-white px-1.5 py-0.5 dark:bg-zinc-800">丰城 水面线 糙率</code>，要求文档同时包含全部 3 个词；多个词出现在同一段落的文档会自动排在最前。</li>
                      <li>• <strong>双引号精确短语</strong>：输入 <code className="rounded bg-white px-1.5 py-0.5 dark:bg-zinc-800">"设计洪水位"</code>，强制连续完整匹配该短语，避免字词被拆开。</li>
                      <li>• <strong>减号排除干扰词</strong>：输入 <code className="rounded bg-white px-1.5 py-0.5 dark:bg-zinc-800">水面线 -草稿 -旧版</code>，自动排除标题、路径或正文中含“草稿”“旧版”的文档。</li>
                      <li>• <strong>项目文件夹名 + 术语联搜</strong>：例如 <code className="rounded bg-white px-1.5 py-0.5 dark:bg-zinc-800">2025 丰城 第4章</code>，文件夹路径、文件名与正文统一参与匹配。</li>
                    </ul>
                  </div>

                  <div className="rounded-xl border border-slate-200/90 p-4 dark:border-zinc-800">
                    <div className="font-semibold text-slate-900 dark:text-zinc-100">精确匹配与放宽重搜</div>
                    <p className="mt-1">
                      默认开启「<strong>精确匹配（全部词命中）</strong>」，保证结果不掺水。若多词同时命中为 0 篇，界面会提供「放宽为命中任一词重搜」按钮；也可以取消勾选精确匹配直接做模糊召回。
                    </p>
                  </div>

                  <div className="rounded-xl border border-slate-200/90 p-4 dark:border-zinc-800">
                    <div className="font-semibold text-slate-900 dark:text-zinc-100">文档内嵌表格提取与多词筛表</div>
                    <p className="mt-1">
                      命中文档右上角会标出包含的内嵌表格数量（如「查看 3 张表格」），点开后可直接在抽屉里按空格分隔多词（如 <code className="rounded bg-slate-100 px-1 py-0.5 dark:bg-zinc-800">20年 水位</code>）筛选目标行并一键复制。
                    </p>
                  </div>
                </div>
              </>
            )}

            {tab === 'libraries' && (
              <>
                <h3 className="text-base font-bold text-slate-900 dark:text-zinc-100">支持的文件范围与索引机制</h3>
                <ul className="space-y-2.5">
                  <li className="flex items-start gap-2 rounded-xl border border-slate-200/90 p-3.5 dark:border-zinc-800">
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
                    <div>
                      <strong>收录的文档类型</strong>：Word（<code>.docx / .doc / .wps</code>）、PPT（<code>.pptx / .ppt / .dps</code>）、PDF（含纯扫描件自动 OCR）、Markdown 与 TXT。
                    </div>
                  </li>
                  <li className="flex items-start gap-2 rounded-xl border border-slate-200/90 p-3.5 dark:border-zinc-800">
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
                    <div>
                      <strong>自动跳过独立表格文件</strong>：全院统一策略下，独立的 <code>.xlsx / .xls / .csv / .et</code> 文件不会被扫描收录；而嵌入在 Word / PDF 报告里的成果汇总表会自动提取可供检索查阅。
                    </div>
                  </li>
                  <li className="flex items-start gap-2 rounded-xl border border-slate-200/90 p-3.5 dark:border-zinc-800">
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
                    <div>
                      <strong>增量更新与实时监听</strong>：建库后新增、改名或删除目录内文档会自动静默增量同步；仅在本机检索结果上提供「定位原文件」，外部同事永远无法打开或下载你的原文件。
                    </div>
                  </li>
                </ul>
              </>
            )}

            {tab === 'sharing' && (
              <>
                <h3 className="text-base font-bold text-slate-900 dark:text-zinc-100">共享规则与隐私安全边界</h3>
                <div className="space-y-3">
                  <div className="rounded-xl border border-emerald-200/80 bg-emerald-50/50 p-4 dark:border-emerald-900/50 dark:bg-emerald-950/20">
                    <div className="font-semibold text-emerald-900 dark:text-emerald-300">铁律：只给命中片段与内嵌表，绝不传原文</div>
                    <p className="mt-1">
                      被授权同事检索你的库时，只能看到关键词前后几十字的上下文摘要和报告内嵌表格，<strong>没有查看全文、下载原文档或读取本机硬盘路径的接口</strong>；系统默认强制仅在单位内网环境并结合中心签名锚点校验才开放共享，离开单位内网自动 0 秒熔断锁死。
                    </p>
                  </div>
                  <div className="rounded-xl border border-slate-200/90 p-4 dark:border-zinc-800">
                    <div className="font-semibold text-slate-900 dark:text-zinc-100">部门共享 vs 仅本机自用</div>
                    <ul className="mt-1.5 space-y-1">
                      <li>• <strong>部门共享</strong>：对登记中心花名册中的全部启用同事（包含各专业所）自动开放，无需手动挑人授权；新成员加入后系统自动实时同步，未登记 IP 一律拦截。</li>
                      <li>• <strong>仅本机自用</strong>：彻底关闭外部访问，只供本人与本机 AI 助手检索。</li>
                      <li>• <strong>访问与缺口审计</strong>：在「访问与缺口审计」可随时按今天 / 近 3 天 / 近 7 天 / 访问人 / 关键词回溯近 30 天内谁查阅过你的知识库。</li>
                    </ul>
                  </div>
                </div>
              </>
            )}

            {tab === 'ai' && (
              <>
                <h3 className="text-base font-bold text-slate-900 dark:text-zinc-100">让 AI 助手查全院授权资料</h3>
                <p>
                  LanDocShare 本身不带 AI，但可以把「查全院资料」这件事交给你的 AI 助手。
                  两种接法，任选其一：
                </p>
                <div className="space-y-3">
                  <div className="rounded-xl border border-blue-200 bg-blue-50/60 p-4 dark:border-blue-900 dark:bg-blue-950/30">
                    <div className="font-semibold text-slate-900 dark:text-zinc-100">方式一：下载 AI Skill（推荐，功能最全）</div>
                    <p className="mt-1">
                      在「联合检索」页右上角点「<strong>下载 AI Skill</strong>」，得到
                      <code>lan-lib-search.zip</code>。解压后把 <code>lan-lib-search</code> 文件夹放进你的
                      Agent 的 skills 目录：
                    </p>
                    <ul className="mt-1.5 space-y-0.5 font-mono text-[11px] text-slate-600 dark:text-zinc-300">
                      <li>· pi / pi-web：<code>~/.pi/agent/skills/</code></li>
                      <li>· Claude Code：<code>~/.claude/skills/</code></li>
                      <li>· Codex：<code>~/.codex/skills/</code></li>
                    </ul>
                    <p className="mt-1.5">
                      包里已经写好了院内中心地址与证书指纹，放进去重启 Agent 即可问
                      「查一下四方井的特征水位」。
                    </p>
                    <p className="mt-1 text-[11px] text-slate-500">
                      需要本机有 Python 3.9+（Windows 上一般已自带或装了 Anaconda）。
                    </p>
                  </div>
                  <div className="rounded-xl border border-slate-200/90 p-4 dark:border-zinc-800">
                    <div className="font-semibold text-slate-900 dark:text-zinc-100">方式二：MCP 直连（不需要 Python）</div>
                    <p className="mt-1">
                      任何支持 MCP 的客户端都能直接连本机或已授权节点的
                      <code>http://库主IP:8766/mcp</code>，无需安装 skill、无需 Python 环境。
                      适合只用对话式 AI、不想折腾文件的情况。
                    </p>
                  </div>
                  <div className="rounded-xl border border-amber-200 bg-amber-50/60 p-4 dark:border-amber-900 dark:bg-amber-950/25">
                    <div className="font-semibold text-amber-900 dark:text-amber-300">两种方式都只给片段，不给原文</div>
                    <p className="mt-1">
                      命中的是「上下文片段 + 文档内嵌表格」，没有全文、没有下载。
                      要原文请向资料所属同事索取。
                    </p>
                  </div>
                </div>
              </>
            )}

            {tab === 'admin' && isAdmin && (
              <>
                <h3 className="text-base font-bold text-slate-900 dark:text-zinc-100">管理员操作指南</h3>
                <div className="space-y-3">
                  <div className="rounded-xl border border-amber-200/80 bg-amber-50/50 p-4 dark:border-amber-900/50 dark:bg-amber-950/20">
                    <div className="font-semibold text-amber-900 dark:text-amber-300">两级权限划分</div>
                    <ul className="mt-1.5 space-y-1">
                      <li>• <strong>管理员</strong>：拥有完整管理权限，可在「共享与成员管理」统一维护部门全员花名册、角色与 Wi-Fi 激活码、查看被拒拦截记录，并管理「内网围栏与设置」与版本发布。</li>
                      <li>• <strong>普通用户</strong>：使用「联合检索 / 我的资料库 / 共享与同事 / 访问与缺口审计（无被拒栏）」四页，强制开启单位内网与中心锚点校验。</li>
                    </ul>
                  </div>
                  <div className="rounded-xl border border-slate-200/90 p-4 dark:border-zinc-800">
                    <div className="font-semibold text-slate-900 dark:text-zinc-100">协助同事用 Wi-Fi 笔记本首次登录</div>
                    <p className="mt-1">
                      在「共享与成员管理 → 部门成员与角色」找到对应同事 → 点「Wi-Fi 激活码」→ 将 6 位数字码发给对方；对方在登录页输入姓名并填写激活码，即可完成设备公钥绑定。
                    </p>
                  </div>
                  <div className="rounded-xl border border-slate-200/90 p-4 dark:border-zinc-800">
                    <div className="font-semibold text-slate-900 dark:text-zinc-100">多中心协同与旧版兼容</div>
                    <p className="mt-1">
                      在「内网围栏与设置」中开启本机登记中心后，如需与另一个管理员中心互联，可在「协同 / 备用登记中心地址」填入对方中心地址（如 <code>http://10.91.1.206:8769</code>），系统会自动双向同步全院账号并桥接对方的在线库。
                    </p>
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
