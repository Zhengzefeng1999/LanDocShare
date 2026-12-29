import React, { useState } from 'react';
import {
  Plus,
  Database,
  RefreshCw,
  Square,
  Trash2,
  AlertTriangle,
  CheckCircle2,
  Clock,
  EyeOff,
  FolderOpen,
  X
} from 'lucide-react';
import {
  AdminDashboard,
  apiFetch,
  DashboardLibraryItem,
  FailureRow,
  FirewallDiagnosisInfo,
  getEffectiveShareScope,
  LibraryProfile,
  pickNativePath,
  ScanOneResult,
  SharingPreflightResult
} from '../api';

interface Props {
  dashboard: AdminDashboard;
  onRefresh: () => void;
  onNotify: (msg: string) => void;
  onOpenFirewallPreflight?: (note: string, diag?: FirewallDiagnosisInfo) => void;
}

const REASON_LABELS: Record<string, string> = {
  password_protected: '文档带打开口令（加密锁）',
  no_office: '透明加密的 Office 文档需要 WPS 或 Word，本机未检测到',
  macro_guard_unavailable: '本机的 WPS / Office 设不上「强制禁用宏」，为安全起见这类文档暂不入库',
  no_reader: '透明加密的 PDF 读不了',
  no_ocr: '扫描件 PDF（本机缺少中文 OCR 语言包）',
  no_text_layer: '空白或纯图形 PDF（无有效文字）',
  pdf_parse_failed: 'PDF 文字层读不出来',
  ocr_render_failed: '扫描件 OCR 失败',
  ocr_failed: '扫描件 OCR 失败',
  timeout: 'Office 转换超时或卡住',
  office_stuck: 'Office（WPS/Word）卡住了',
  unreadable: '源文件无法读取或为 0 字节',
  unsupported_header: '文件头格式不识别（可能是损坏或特殊旧格式，不是 0 字节）',
  empty_text: '文档未提取出有效正文',
};

/**
 * 失败原因多半是「原因码: 细节」：认得的原因码显示成一句人话，细节跟在后面；认不出的原样显示。
 * 以前只做整串精确匹配，原因后面带一点说明就匹配不上，「超过 120 秒」这类标签也对不上实际情况。
 */
function describeFailureReason(reason: string | null | undefined): string {
  const raw = String(reason ?? '');
  const colon = raw.indexOf(': ');
  const code = colon > 0 ? raw.slice(0, colon) : raw;
  const detail = colon > 0 ? raw.slice(colon + 2).trim() : '';
  const label = lookupOwn(REASON_LABELS, code, '');
  if (!label) return raw;
  return detail ? `${label}：${detail}` : label;
}

/**
 * v1.3.2 #4：中文分类徽章 —— 按结构化诊断（stage/reasonCode，老库可能为空则从 reason 前缀推断）把失败归类，
 * 一眼看懂卡在哪一步：文件打不开 / 无法导出正文 / 格式部件缺失 / 超过体积上限 / 口令保护等。
 */
const FAILURE_BADGES: { code: string; label: string; tone: 'rose' | 'amber' | 'slate' }[] = [
  { code: 'password_protected', label: '口令保护', tone: 'rose' },
  { code: 'unreadable', label: '文件打不开', tone: 'rose' },
  { code: 'unsupported_header', label: '格式不识别', tone: 'amber' },
  { code: 'pdf_parse_failed', label: '文件打不开', tone: 'rose' },
  { code: 'too_large', label: '超过体积上限', tone: 'amber' },
  { code: 'ocr_too_large', label: '超过体积上限', tone: 'amber' },
  { code: 'flat_opc_too_large', label: '超过体积上限', tone: 'amber' },
  { code: 'too_many_pages', label: '超过页数上限', tone: 'amber' },
  { code: 'zip_limits_exceeded', label: '格式部件缺失', tone: 'rose' },
  { code: 'macro_suspicious', label: '格式部件缺失', tone: 'rose' },
  { code: 'ocr_render_failed', label: '无法导出正文', tone: 'amber' },
  { code: 'ocr_failed', label: '无法导出正文', tone: 'amber' },
  { code: 'empty_text', label: '无有效正文', tone: 'slate' },
  { code: 'no_text_layer', label: '无文字层', tone: 'slate' },
  { code: 'no_ocr', label: '缺 OCR 引擎', tone: 'slate' },
  { code: 'no_office', label: '缺转换组件', tone: 'slate' },
  { code: 'macro_guard_unavailable', label: '宏禁用不可用', tone: 'slate' },
  { code: 'no_reader', label: '无法解密', tone: 'rose' },
  { code: 'com_error', label: '组件不兼容', tone: 'amber' },
  { code: 'timeout', label: '转换超时', tone: 'amber' },
  { code: 'office_stuck', label: 'Office 卡住', tone: 'amber' },
  { code: 'office_crashed', label: '组件崩溃', tone: 'rose' },
];

const FAILURE_LIMIT_CODES = new Set(['too_large', 'ocr_too_large', 'flat_opc_too_large']);

function failureReasonCode(row: { reason?: string; reasonCode?: string }): string {
  const explicit = String(row.reasonCode ?? '').trim();
  if (explicit) return explicit;
  const raw = String(row.reason ?? '');
  const colon = raw.indexOf(': ');
  return colon > 0 ? raw.slice(0, colon) : raw;
}

function failureBadge(row: FailureRow): { label: string; cls: string } | null {
  const code = failureReasonCode(row);
  const found = FAILURE_BADGES.find((b) => b.code === code);
  if (!found) return null;
  const toneCls = found.tone === 'rose'
    ? 'bg-rose-50 text-rose-700 dark:bg-rose-950/50 dark:text-rose-300'
    : found.tone === 'amber'
      ? 'bg-amber-50 text-amber-800 dark:bg-amber-950/50 dark:text-amber-300'
      : 'bg-slate-100 text-slate-600 dark:bg-zinc-800 dark:text-zinc-400';
  return { label: found.label, cls: toneCls };
}

const STAGE_LABELS: Record<string, string> = {
  open: '打开阶段',
  export: '导出阶段',
  rebuild: '重建阶段',
  ocr: 'OCR 阶段',
};

function failureStageHint(row: FailureRow): string {
  const stage = String(row.stage ?? '').trim();
  if (!stage) return '';
  const stageLabel = lookupOwn(STAGE_LABELS, stage, '');
  const engine = String(row.engineInfo ?? '').trim();
  const parts = [stageLabel, engine].filter(Boolean);
  return parts.length > 0 ? `（${parts.join(' · ')}）` : '';
}

/**
 * v1.3.3：与服务端 SourceMarkdownDirPolicy.SanitizeDirName / BuildLibrarySubDirName /
 * ResolveExclusiveLibraryDir 保持一致的前端预览实现（只用于提示「实际保存至：…」，判定仍以服务端为准）。
 */
const WIN_INVALID = ['<', '>', ':', '"', '/', '|', '?', '*'];

/** v1.3.3：与服务端 SourceMarkdownDirPolicy.SanitizeDirName 一致的预览清洗（判定仍以服务端为准）。 */
function sanitizeDirName(raw: string): string {
  let cleaned = Array.from(String(raw ?? ''))
    .filter((ch) => WIN_INVALID.indexOf(ch) < 0 && ch.charCodeAt(0) >= 32)
    .join('')
    .trim()
    .replace(/[. ]+$/g, '');
  if (cleaned.length > 48) cleaned = cleaned.slice(0, 48).trim().replace(/[. ]+$/g, '');
  return cleaned;
}

/** 去掉尾部路径分隔符（正反斜杠都算）。 */
function trimSep(p: string): string {
  return String(p ?? '').trim().replace(/[\\/]+$/, '');
}

/** 「实际保存至」预览：<所选目录>\<库名>_<库ID>\（内含 library.db 与 md\）。 */
function previewExclusiveDir(selected: string, libName: string, libId: string): string {
  const dir = trimSep(selected);
  if (!dir) return '';
  if (libId) {
    const leaf = dir.split(/[\\/]/).pop() || '';
    if (leaf.toLowerCase().endsWith('_' + libId.toLowerCase())) return dir;
  }
  const safeName = sanitizeDirName(libName) || 'Library';
  return dir + '\\' + safeName + '_' + (libId || '<库ID>');
}

/** 是否落在系统盘（C:）——只用于「建议选非系统盘」的温和提示，绝不阻止保存。 */
function isOnSystemDrive(raw: string): boolean {
  const m = /^([A-Za-z]):/.exec(String(raw ?? '').trim());
  return !!m && m[1].toUpperCase() === 'C';
}

/** v1.3.3：老库布局提示——.db 仍在 C 盘「文档\LanDocShare」，或 .db 与 md 目录分离。 */
function storageLayoutWarning(item: DashboardLibraryItem): string {
  if (item.profile.mode !== 'SourceFolders') return '';
  const dataDir = String(item.profile.dataDir ?? '');
  const mdDir = String(item.profile.sourceMarkdownOutputDir ?? '');
  const normData = dataDir.replace(/\//g, '\\').toLowerCase();
  if (normData.includes('\\documents\\landocshare')) {
    return '索引库还在系统盘「文档\\LanDocShare」下，建议迁移到非系统盘（整目录可直接拷走）';
  }
  if (mdDir) {
    const expected = (trimSep(dataDir) + '\\md').replace(/\//g, '\\').toLowerCase();
    if (trimSep(mdDir).replace(/\//g, '\\').toLowerCase() !== expected) {
      return '索引 .db 与 Markdown 副本分处两个目录，迁移后可同目录自包含';
    }
  }
  return '';
}

const SCOPE_LABELS: Record<'Department' | 'LocalOnly', string> = {
  LocalOnly: '仅本机自用',
  Department: '部门共享（中心名单全员可查）',
};

/** 复审第十轮 F-17：普通对象查找只认自有属性，`constructor` / `__proto__` 之类的键名不会命中原型成员。 */
function lookupOwn<T>(map: Record<string, T>, key: string | null | undefined, fallback: T): T {
  const k = String(key ?? '');
  return Object.prototype.hasOwnProperty.call(map, k) ? map[k] : fallback;
}

export const LibrariesPanel: React.FC<Props> = ({ dashboard, onRefresh, onNotify, onOpenFirewallPreflight }) => {
  const [editing, setEditing] = useState<LibraryProfile | null>(null);
  const [folderInput, setFolderInput] = useState('');
  const [dbInspect, setDbInspect] = useState<{ count: number; hint: string; error: string } | null>(null);
  const [saving, setSaving] = useState(false);
  // 正在「只更新这一个库」的库 id（按钮显示转圈）
  const [scanningOne, setScanningOne] = useState<string | null>(null);
  // 单库更新的跟踪状态（用于在结束时给出「已完成」提示）
  // 「停止扫描」后要等当前批次真正退出，期间按钮显示「正在停止…」并禁用（复审第五轮 #5）
  const [stoppingScan, setStoppingScan] = useState(false);
  const [expandedFailures, setExpandedFailures] = useState<Record<string, boolean>>({});
  // v1.3.2：已忽略（持久跳过直到显式恢复）清单的展开状态
  const [expandedIgnored, setExpandedIgnored] = useState<Record<string, boolean>>({});
  // v1.3.2：编辑挂载库时点「重新探测」→ 保存请求带 reprobe=true，服务端切回自动探测
  const [reprobeOnSave, setReprobeOnSave] = useState(false);
  // v1.3.3（模块 A）：编辑弹窗里登记的「旧文件夹 → 新文件夹」重定位映射（随保存一次提交）
  const [folderRelocations, setFolderRelocations] = useState<{ oldFolder: string; newFolder: string }[]>([]);
  // v1.3.3（模块 A）：「删旧加新」防呆确认框（未显式配对时弹）——待用户拍板的配对
  const [relocatePrompt, setRelocatePrompt] = useState<{
    removed: string[];
    added: string[];
    pairs: { oldFolder: string; newFolder: string }[];
    /** removed 槽位 → added 槽位（-1 = 不迁移，作为全新目录）；v1.3.4 #2 多对多逐对选择用 */
    mapping: number[];
    multi: boolean;
    next: LibraryProfile;
  } | null>(null);
  // v1.3.3（模块 B）：新建库的存储位置（必填，无默认值）
  const [storageRoot, setStorageRoot] = useState('');
  // v1.3.3（模块 B）：整库迁移存储位置弹窗
  const [migratingStorageLib, setMigratingStorageLib] = useState<DashboardLibraryItem | null>(null);
  const [storageTarget, setStorageTarget] = useState('');
  const [storageCleanup, setStorageCleanup] = useState(false);
  const [storageBusy, setStorageBusy] = useState(false);

  const isAdmin = dashboard.account?.isAdmin ?? true;
  const anyBuilding = dashboard.libraries.some((l) => l.progress.phase === 'converting');
  React.useEffect(() => {
    if (!anyBuilding) setStoppingScan(false);
  }, [anyBuilding]);
  const hasLibraries = dashboard.libraries.length > 0;

  const openNewModal = (mode: 'SourceFolders' | 'MountedIndex') => {
    setDbInspect(null);
    setFolderInput('');
    setReprobeOnSave(false);
    setFolderRelocations([]);
    setRelocatePrompt(null);
    setStorageRoot('');   // v1.3.3：存储位置无默认值，必须由用户显式指定
    autoFilledMdDirRef.current = '';
    // 默认先「仅本机自用」：让库主显式决定要不要向部门开放，
    // 避免新建库一落地就全员可查（复审第四轮 #4）。
    const defaultScope: 'Department' | 'LocalOnly' = 'LocalOnly';
    setEditing({
      id: '',
      name:
        mode === 'MountedIndex'
          ? `${dashboard.config.ownerName}的既有知识库`
          : `${dashboard.config.ownerName}的资料库`,
      mode,
      dataDir: '',
      sourceFolders: [],
      mountedIndexDbPath: '',
      mountedMarkdownDir: '',
      mountedMarkdownDirAutoFilled: false,
      mountedMarkdownDirSource: '',
      enabled: true,
      scope: defaultScope,
      useCustomAccess: false,
      customAllowedPeers: [],
      sourceMarkdownOutputDir: '',
      storageRootDir: '',
    });
    setStorageRoot('');
  };

  // 记录「上一次自动探测填进来的 Markdown 路径」。
  // 换库时只有它还能被自动清掉；用户手工选的路径不动，避免误删。
  const autoFilledMdDirRef = React.useRef<string>('');
  // 从已保存配置恢复目录来源（Auto / Manual / 历史未知）
  const syncAutoFilledFromProfile = (profile: {
    mountedMarkdownDir?: string;
    mountedMarkdownDirSource?: string;
    mountedMarkdownDirAutoFilled?: boolean;
  }) => {
    const src = profile.mountedMarkdownDirSource || (profile.mountedMarkdownDirAutoFilled ? 'Auto' : '');
    autoFilledMdDirRef.current = src === 'Auto' ? (profile.mountedMarkdownDir || '') : '';
    return src;
  };

  // 探测 index.db 的请求序号 / AbortController：只认最后一次请求的响应，过期响应直接丢弃（P1-17）
  const inspectSeqRef = React.useRef(0);
  const inspectAbortRef = React.useRef<AbortController | null>(null);
  React.useEffect(() => () => {
    // 卸载后不再 setState：序号自增让在途响应全部作废，同时掐断请求
    inspectSeqRef.current++;
    try { inspectAbortRef.current?.abort(); } catch { /* 忽略 */ }
    inspectAbortRef.current = null;
  }, []);

  const inspectDbPath = async (dbPath: string, requestedFor?: string) => {
    const seq = ++inspectSeqRef.current;
    // 新的探测开始，旧的就没意义了
    try { inspectAbortRef.current?.abort(); } catch { /* 忽略 */ }
    inspectAbortRef.current = null;
    if (!dbPath.trim()) {
      setDbInspect(null);
      return;
    }
    const ac = new AbortController();
    inspectAbortRef.current = ac;
    try {
      const res = await apiFetch<{
        ok: boolean;
        detectedMarkdownDir: string;
        docCount: number;
        hint: string;
        error: string;
      }>('/api/v2/admin/inspect-index-db', {
        method: 'POST',
        body: JSON.stringify({ dbPath }),
        signal: ac.signal,
      });
      if (seq !== inspectSeqRef.current) return;
      // 探测是异步的，期间用户可能又换了库：丢弃过期响应，避免把旧库的 markdown 目录写进新库
      if (requestedFor !== undefined) {
        let stale = false;
        setEditing((prev) => {
          stale = !prev || prev.mountedIndexDbPath !== requestedFor;
          return prev;
        });
        if (stale) return;
      }
      setDbInspect({ count: res.docCount, hint: res.hint, error: res.error });
      if (res.ok && res.detectedMarkdownDir) {
        setEditing((prev) => {
          if (!prev) return null;
          // 响应回来时库可能已经换了：不在同一个库上就不改（P1-17）
          if (requestedFor !== undefined && prev.mountedIndexDbPath !== requestedFor) return prev;
          // 用户手工填过就尊重用户的选择，只有空值或上一次自动填的才覆盖
          const cur = prev.mountedMarkdownDir;
          if (cur && cur !== autoFilledMdDirRef.current) return prev;
          autoFilledMdDirRef.current = res.detectedMarkdownDir;
          return { ...prev, mountedMarkdownDir: res.detectedMarkdownDir, mountedMarkdownDirSource: 'Auto', mountedMarkdownDirAutoFilled: true };
        });
      }
    } catch (err: any) {
      if (seq !== inspectSeqRef.current) return;
      setDbInspect({ count: 0, hint: '', error: err.message });
    }
  };

  /**
   * P2-15：把手改 `mountedIndexDbPath` 与「浏览选择…」按钮的清理逻辑收进同一个函数。
   * 两个入口以前各写一份（手改那份只清了 mountedMarkdownDir，没清 mountedMarkdownDirSource），
   * 结果手改路径后 mountedMarkdownDirSource 仍留着 'Auto'，保存到服务端后被当成「服务端探测的目录」，
   * 下一次换库不会重新探测，读到的是上一个库的文本。清理只做一次、两处共用。
   */
  const clearAutoDetectedMarkdownDir = (next: typeof editing, nextDb: string): typeof editing => {
    if (!next) return next;
    const prevAuto = autoFilledMdDirRef.current;
    autoFilledMdDirRef.current = '';
    const keepManual =
      !!next.mountedMarkdownDir &&
      next.mountedMarkdownDir !== prevAuto &&
      (next.mountedMarkdownDirSource || '') === 'Manual';
    return {
      ...next,
      mountedIndexDbPath: nextDb,
      mountedMarkdownDir: keepManual ? next.mountedMarkdownDir : '',
      mountedMarkdownDirSource: keepManual ? 'Manual' : '',
      mountedMarkdownDirAutoFilled: keepManual ? !!next.mountedMarkdownDirAutoFilled : false,
    };
  };

  const handleBrowseSourceFolder = async () => {
    const picked = await pickNativePath('folder', '选择要纳入知识库的文档文件夹（自动排除 Excel/CSV）');
    if (picked && editing) {
      if (!editing.sourceFolders.includes(picked)) {
        setEditing({ ...editing, sourceFolders: [...editing.sourceFolders, picked] });
      }
    }
  };

  const handleBrowseIndexDb = async () => {
    const picked = await pickNativePath('db', '选择已有的个人知识库 index.db / library.db 文件');
    if (picked && editing) {
      // 换库时清掉上一次自动探测填入的 Markdown 路径（手工选的保留），
      // 否则两个库有同名相对路径时会读到旧目录的正文/表格（复审报告第 7 项）——与手改共用同一套清理
      setEditing((prev) => clearAutoDetectedMarkdownDir(prev, picked));
      inspectDbPath(picked, picked);
    }
  };

  const handleBrowseMarkdownDir = async () => {
    const picked = await pickNativePath('folder', '选择对应的 markdown 文件夹');
    if (picked && editing) {
      autoFilledMdDirRef.current = ''; // 用户手工指定，后续换库不再自动覆盖
      setReprobeOnSave(false);         // 手选目录优先于「重新探测」
      setEditing({ ...editing, mountedMarkdownDir: picked, mountedMarkdownDirSource: 'Manual', mountedMarkdownDirAutoFilled: false });
    }
  };

  const saveLibrary = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing) return;
                  {/* v1.3.3（模块 B）：新建自建库必须指定存储位置，.db 与 md 子目录严格同级；编辑已有库只读展示 + 去迁移 */}
    if (!editing.id && editing.mode === 'SourceFolders' && !storageRoot.trim()) {
      onNotify('请先选择知识库存储位置（存放本库的 .db 与 md 子目录），建议选非系统盘目录');
      return;
    }
    // v1.3.3（模块 A）：「删旧加新」防呆——移除了旧目录又加了新目录，且没显式「重新定位…」已拉起的配对
    if (editing.id && editing.mode === 'SourceFolders') {
      const prev = dashboard.libraries.find((x) => x.profile.id === editing.id)?.profile;
      const detected = detectRelocationPairs(prev, editing, folderRelocations);
      if (detected.pairs.length > 0 || detected.multi) {
        setRelocatePrompt({ ...detected, next: editing });
        return;
      }
    }
    await submitSave(editing, folderRelocations);
  };

  /**
   * 找出「旧目录被移除 + 新目录被添加」且尚未配对的候选，供防呆弹窗确认。
   * v1.3.4 #2：1 对 1 直接配成一对（最常见、也最不会配错）；多对多**不再按数组下标盲配**，
   * 而是回传 removed / added 两列，让用户在下拉框里逐对选择（默认「不迁移」）。
   */
  const detectRelocationPairs = (
    prev: LibraryProfile | undefined,
    next: LibraryProfile,
    explicit: { oldFolder: string; newFolder: string }[]
  ): { removed: string[]; added: string[]; pairs: { oldFolder: string; newFolder: string }[]; mapping: number[]; multi: boolean } => {
    const nowt = { removed: [] as string[], added: [] as string[], pairs: [] as { oldFolder: string; newFolder: string }[], mapping: [] as number[], multi: false };
    if (!prev) return nowt;
    const lc = (v: string) => String(v ?? '').trim().toLowerCase();
    const removed = (prev.sourceFolders ?? []).filter(
      (f) => !(next.sourceFolders ?? []).some((n) => lc(n) === lc(f)) && !explicit.some((r) => lc(r.oldFolder) === lc(f))
    );
    const added = (next.sourceFolders ?? []).filter(
      (f) => !(prev.sourceFolders ?? []).some((o) => lc(o) === lc(f)) && !explicit.some((r) => lc(r.newFolder) === lc(f))
    );
    if (removed.length === 0 || added.length === 0) return nowt;
    // 1 对 1：直接配成一对
    if (removed.length === 1 && added.length === 1) {
      return { removed, added, pairs: [{ oldFolder: removed[0], newFolder: added[0] }], mapping: [0], multi: false };
    }
    // 多对多：逐对下拉，默认全部「不迁移（作为全新目录）」
    return { removed, added, pairs: [], mapping: removed.map(() => -1), multi: true };
  };

  /**
   * v1.3.6：这个目录是否属于该库**已保存**的源文件夹列表。
   * 「重新定位…」只对已保存目录有意义——弹窗里刚新加、尚未保存的目录后端不认（不在 existingLib.SourceFolders 里），
   * 所以按钮在那种情况下不显示，避免误点后被报「不在该知识库的源文件夹列表里」。
   */
  const isSavedSourceFolder = (libId: string, folder: string): boolean => {
    const saved = dashboard.libraries.find((x) => x.profile.id === libId)?.profile.sourceFolders ?? [];
    const key = String(folder ?? '').trim().toLowerCase();
    return !!libId && saved.some((f) => String(f ?? '').trim().toLowerCase() === key);
  };

  /** 真正提交保存。extraRelocations 非空时随请求带 folderRelocations（服务端先做零重转迁移再改配置）。 */
  const submitSave = async (
    target: LibraryProfile,
    extraRelocations: { oldFolder: string; newFolder: string }[],
    opts?: { reprobe?: boolean }
  ) => {
    setSaving(true);
    try {
      const payload: Record<string, unknown> = { ...target };
      if (opts?.reprobe ?? reprobeOnSave) payload.reprobe = true;
      // v1.3.6（缺陷修复）：编辑弹窗里点了「重新定位…」后，editing.sourceFolders 里**故意保留旧路径**
      // （这样保存失败时 UI 还能显示「旧路径 → 新路径」和「取消迁移」按钮）。
      // 但提交给服务端的 sourceFolders 必须是**已迁移到新路径**的列表，否则后端会先校验旧路径存在性。
      // 只改 payload，不动 React 状态。
      if (target.mode === 'SourceFolders' && extraRelocations.length > 0) {
        const norm = (v: string) => String(v ?? '').trim().toLowerCase();
        const mapped = (target.sourceFolders ?? []).map((f) => {
          const hit = extraRelocations.find((r) => norm(r.oldFolder) === norm(f));
          return hit ? hit.newFolder : f;
        });
        const seen = new Set<string>();
        payload.sourceFolders = mapped.filter((f) => {
          const k = norm(f);
          if (!k || seen.has(k)) return false;
          seen.add(k);
          return true;
        });
      }
      if (extraRelocations.length > 0) payload.folderRelocations = extraRelocations;
      if (target.mode === 'SourceFolders' && storageRoot.trim()) payload.storageRootDir = storageRoot.trim();
      const saveRes = await apiFetch<{ ok: boolean; sharingPreflight?: SharingPreflightResult }>('/api/v2/admin/libraries/save', { method: 'POST', body: JSON.stringify(payload) });
      onNotify(
        target.mode === 'MountedIndex'
          ? '已保存挂载配置，索引进度可在知识库列表查看（只在新建或换库时做一次增量同步，不重扫其它库）'
          : extraRelocations.length > 0
            ? '已按新位置就地迁移索引（免重转），并只更新了这一个知识库'
            : '知识库保存成功，只在新建或源目录变化时扫描这一个库'
      );
      setEditing(null);
      setReprobeOnSave(false);
      setFolderRelocations([]);
      setRelocatePrompt(null);
      onRefresh();
      if (saveRes.sharingPreflight?.checked && !saveRes.sharingPreflight.ok) {
        onOpenFirewallPreflight?.(saveRes.sharingPreflight.reason, saveRes.sharingPreflight.diagnosis ?? undefined);
      }
    } catch (err: any) {
      onNotify(err.message || '保存失败');
    } finally {
      setSaving(false);
    }
  };

  // 只更新这一个知识库（不碰其它库）
  // 单库更新的完成跟踪（2026-12-01 审查 N3）。
  // 此前：点完立刻拿「点击前」的旧 dashboard 判完成（非空库 0 秒就报「已完成」），之后又只靠 dashboard 的变化来触发，
  // 而外层对 dashboard 做了去重，内容没变就不触发 → 永远卡在「更新中」。
  // 现在：后端每个库的进度都带一个「最近一轮处理结束」的时刻（scanDoneTick），这里用独立的定时器看它——
  // 时间戳比点击时新、且这一库不在转换中，才是真的做完了。
  // P2-15：watch 必须是「按 libId 独立的 Map」。以前只有一个 scanWatch.current ——
  // 连续点两张卡片的「立即更新」时，后一次把前一次覆盖掉，第一张卡片的完成提示永远不来，
  // 界面就一直停在「更新中…」。现在每个库各有自己的 watcher，互不影响。
  const scanWatches = React.useRef(new Map<string, { libId: string; name: string; startedAt: number; beforeDone: number; beforeVisible: number }>());
  const [watchTick, setWatchTick] = useState(0);
  const finishWatch = (libId: string, msg: string) => {
    scanWatches.current.delete(libId);
    setScanningOne((cur) => (cur === libId ? null : cur));
    setWatchTick((n) => n + 1);
    onNotify(msg);
  };
  React.useEffect(() => {
    if (scanWatches.current.size === 0) return;
    const check = () => {
      // 遍历所有在跟踪的库：达成条件各自收尾，互不阻塞
      for (const [libId, w] of Array.from(scanWatches.current.entries())) {
        checkOne(libId, w);
      }
    };
    const checkOne = (libId: string, w: { libId: string; name: string; startedAt: number; beforeDone: number; beforeVisible: number }) => {
      if (!scanWatches.current.has(libId)) return;
      const p = dashboard.libraries.find((x) => x.profile.id === w.libId)?.progress;
      if (!p) {
        finishWatch(libId, '「' + w.name + '」已从列表消失，更新中止');
        return;
      }
      const running = p.phase === 'converting';
      const finished = (p.scanDoneTick ?? 0) > w.beforeDone && !running;
      const elapsed = Date.now() - w.startedAt;
      if (finished || elapsed > 10 * 60 * 1000) {
        const gained = Math.max(0, (p.visibleDocs ?? 0) - w.beforeVisible);
        // P2-2：后端现在把「这一轮成没成」一起透传过来。以前只看时间戳变新，
        // 挂载源读不出来（共享盘掉线、目录权限被改）时时间戳照样变新，卡片就误报「已完成更新」。
        const outcome = p.lastScanOutcome ?? '';
        if (finished && outcome === 'failed') {
          finishWatch(libId, '「' + w.name + '」更新失败：' + (p.lastScanMessage || '源目录或索引不可访问，请检查后重试'));
          return;
        }
        if (finished && outcome === 'cancelled') {
          finishWatch(libId, '「' + w.name + '」更新已取消' + (p.lastScanMessage ? '：' + p.lastScanMessage : ''));
          return;
        }
        // P2-10：部分源目录没访问到（共享盘掉线等）——如实告知，不谎报「已完成更新」
        if (finished && outcome === 'partial') {
          finishWatch(libId, '「' + w.name + '」已更新，但有源目录没访问到：' + (p.lastScanMessage || '请检查共享盘 / 移动硬盘后重试'));
          return;
        }
        finishWatch(libId, finished
          ? '「' + w.name + '」已完成更新' + (gained > 0 ? '：新增/更新 ' + gained + ' 篇' : '，没有待处理的新文档')
          : '「' + w.name + '」更新还没结束（文档多时会久一些），可以稍后看这张卡片的状态');
      }
    };
    check();
    const timer = setInterval(check, 1000);
    return () => clearInterval(timer);
    // dashboard 变了就重新看一眼；定时器负责「内容一直没变」时的超时
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [watchTick, dashboard]);

  /**
   * 只更新这一个知识库。点完必须能看到「完成」，而且得是真做完了才报（见上面的 scanWatch）。
   * v1.3.2：后端返回 state = running / queued。已有其它库在转换时，本次请求会排队，
   * 提示语与卡片状态都相应区分。
   */
  const scanOne = async (item: { profile: LibraryProfile }, setId: (v: string | null) => void) => {
    const lib = dashboard.libraries.find((x) => x.profile.id === item.profile.id);
    const beforeDone = lib?.progress?.scanDoneTick ?? 0;
    const beforeVisible = lib?.progress?.visibleDocs ?? 0;
    setId(item.profile.id);
    try {
      const res = await apiFetch<ScanOneResult>('/api/v2/admin/libraries/scan-one', {
        method: 'POST',
        body: JSON.stringify({ libId: item.profile.id }),
      });
      onNotify(
        res.state === 'queued'
          ? '「' + item.profile.name + '」已加入更新队列，将在当前转换完成后开始'
          : '已开始更新「' + item.profile.name + '」（只更新这个知识库）'
      );
      onRefresh();
      scanWatches.current.set(item.profile.id, {
        libId: item.profile.id, name: item.profile.name, startedAt: Date.now(), beforeDone, beforeVisible,
      });
      setWatchTick((n) => n + 1);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '更新失败');
      setId(null);
    }
  };

  const toggleScan = async (action: 'start' | 'stop') => {
    if (action === 'stop') setStoppingScan(true);
    try {
      await apiFetch('/api/v2/admin/libraries/scan', {
        method: 'POST',
        body: JSON.stringify({ action }),
      });
      onNotify(action === 'stop' ? '正在停止：当前批次结束后生效，已建好的索引不受影响' : '已触发立即增量扫描');
      onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '更改扫描状态失败');
      setStoppingScan(false);
    }
  };

  // 复审第十轮 F-11：以下四处 apiFetch 之前没有 try/catch —— 服务端 4xx/5xx 时既无提示，又产生 unhandled rejection。
  const pruneGone = async (item: DashboardLibraryItem) => {
    if (!confirm(`确定要从库「${item.profile.name}」中清理 ${item.progress.goneDocs} 篇源文件已移除的索引副本吗？`)) {
      return;
    }
    try {
      const res = await apiFetch<{ removed: number }>('/api/v2/admin/libraries/prune', {
        method: 'POST',
        body: JSON.stringify({ libId: item.profile.id }),
      });
      onNotify(`已清理 ${res.removed ?? 0} 篇缺失源文件的记录`);
      onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '清理缺失源文件记录失败');
    }
  };

  const removeLibrary = async (item: DashboardLibraryItem) => {
    if (
      !confirm(
        `确定从工作台中移除知识库「${item.profile.name}」吗？（不会删除你的任何原始办公文档或原有 index.db）`
      )
    ) {
      return;
    }
    try {
      await apiFetch('/api/v2/admin/libraries/delete', {
        method: 'POST',
        body: JSON.stringify({ id: item.profile.id }),
      });
      onNotify('已移除知识库配置');
      onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '移除知识库失败');
    }
  };

  const handleFailureAction = async (
    libId: string,
    action: 'retry' | 'retry-all' | 'ignore' | 'unignore' | 'restore-retry' | 'retry-relaxed',
    relPath?: string
  ) => {
    try {
      await apiFetch('/api/v2/admin/libraries/failures', {
        method: 'POST',
        body: JSON.stringify({ libId, action, relPath }),
      });
      if (action === 'ignore') {
        // v1.3.2：忽略是持久跳过直到显式恢复；撤销入口在「已忽略」列表里
        onNotify('已忽略该文件：后续扫描将持续跳过，可在「已忽略」列表里恢复并重试');
      } else if (action === 'restore-retry') {
        onNotify('已恢复并重试该文件（只重试「' + (dashboard.libraries.find((x) => x.profile.id === libId)?.profile.name ?? '这个知识库') + '」这一个库）');
      } else if (action === 'retry-relaxed') {
        onNotify('已按放宽后的限额（约 ×3，不低于 500 MB / 2 亿字符）重新加入转换队列（只重试这一个库）');
      } else if (action === 'unignore') {
        onNotify('已取消忽略（同一版本仍会按失败记录跳过，需要真正重试请点「恢复并重试」）');
      } else {
        onNotify('已重新加入转换队列（只重试「' + (dashboard.libraries.find((x) => x.profile.id === libId)?.profile.name ?? '这个知识库') + '」，其它知识库不受影响）');
      }
      onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '操作失败');
    }
  };

  // 「转换异常明细」里的「定位」：与 SearchWorkspace.revealLocalDoc 相同的错误提示
  const revealFailureSource = async (fullPath: string) => {
    try {
      const res = await apiFetch<{ ok: boolean }>('/api/v2/admin/open-local', {
        method: 'POST',
        body: JSON.stringify({ fullPath, reveal: true }),
      });
      if (!res.ok) onNotify('原文件不在本机或无法定位');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '定位原文件失败');
    }
  };

  // ---------------- v1.3.3（模块 A）：源文件夹「重新定位…」----------------
  const handleRelocateFolder = async (oldFolder: string) => {
    const picked = await pickNativePath('folder', '选择这个文件夹改名/移动后的新位置（索引会就地迁移，免重建库）');
    if (!picked || !picked.trim()) return;
    const lc = (v: string) => String(v ?? '').trim().toLowerCase();
    const norm = (v: string) => String(v ?? '').trim().replace(/[\\/]+$/, '').toLowerCase();
    const selected = picked.trim();
    // v1.3.6：选到同一个目录（去尾斜杠、忽略大小写）时不清无意义的「自己迁自己」记录，
    // 否则后端会把它当成一次真实迁移（Old==New 时没有可搬的东西，也容易让人误以为已经换地方了）。
    if (norm(selected) === norm(oldFolder)) {
      setFolderRelocations((prev) => prev.filter((r) => norm(r.oldFolder) !== norm(oldFolder)));
      onNotify('所选目录与当前目录相同，无需重新定位');
      return;
    }
    setFolderRelocations((prev) => [
      ...prev.filter((r) => lc(r.oldFolder) !== lc(oldFolder)),
      { oldFolder, newFolder: selected },
    ]);
  };

  // ---------------- v1.3.3（模块 B）：整库迁移存储位置 ----------------
  const openStorageMigrateModal = (item: DashboardLibraryItem) => {
    setStorageTarget(item.profile.storageRootDir || '');
    setStorageCleanup(false);
    setMigratingStorageLib(item);
  };

  const submitStorageMigrate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!migratingStorageLib) return;
    setStorageBusy(true);
    try {
      const res = await apiFetch<{
        newDir?: string; newMarkdownDir?: string; migratedFiles?: number; docs?: number; note?: string;
        preservedItems?: string[];
      }>(
        '/api/v2/admin/libraries/migrate-storage',
        {
          method: 'POST',
          body: JSON.stringify({
            libId: migratingStorageLib.profile.id,
            targetDir: storageTarget.trim(),
            cleanupOld: storageCleanup,
          }),
        }
      );
      const kept = res.preservedItems ?? [];
      onNotify(
        `整库迁移完成：${res.migratedFiles ?? 0} 个文件已搬到 ${res.newDir}（${res.docs ?? 0} 篇文档零重转）${
          res.note ? '；' + res.note : ''
        }${kept.length > 0 ? `；旧目录中保留了 ${kept.length} 项未迁移内容：${kept.slice(0, 5).join('、')}${kept.length > 5 ? ' 等' : ''}` : ''}`
      );
      setMigratingStorageLib(null);
      onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '迁移失败（旧路径未变）');
    } finally {
      setStorageBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200/90 bg-white p-5 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-zinc-100">
            {hasLibraries ? '我的知识库' : '创建第一个知识库'}
          </h2>
          <p className="mt-1 max-w-xl text-sm leading-relaxed text-slate-600 dark:text-zinc-400">
            {hasLibraries
              ? '在这里管理文档目录、更新索引和设置各库的共享范围。'
              : '选择存放 Word、PPT、PDF 或 Markdown 的目录建库；已有 index.db 或整理好的 Markdown 目录时，可以直接挂载（原库只读、不改一个字节）。'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => openNewModal('SourceFolders')}
            className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-xs hover:bg-blue-700"
          >
            <Plus className="h-4 w-4" />
            选择文件夹建库
          </button>
          <button
            type="button"
            onClick={() => openNewModal('MountedIndex')}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 px-3.5 py-2.5 text-sm font-semibold text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-200 dark:hover:bg-zinc-800"
            >
            <Database className="h-4 w-4" />
            挂载已有知识库
          </button>
          {hasLibraries && (
          <button
            type="button"
            onClick={() => toggleScan(anyBuilding ? 'stop' : 'start')}
            disabled={stoppingScan}
            className={`inline-flex items-center gap-1.5 rounded-xl border px-3.5 py-2 text-xs font-semibold transition ${
              anyBuilding
                ? 'border-amber-300 bg-amber-50 text-amber-800 hover:bg-amber-100'
                : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-200'
            }`}
          >
            {anyBuilding ? <Square className="h-3.5 w-3.5" /> : <RefreshCw className="h-3.5 w-3.5" />}
            {stoppingScan ? '正在停止…' : anyBuilding ? '停止扫描' : '立即扫描更新'}
          </button>
          )}
        </div>
      </div>

      {/* 库卡片列表 */}
      <div className="space-y-4">
        {dashboard.libraries.map((item) => {
          const { profile, progress, failures } = item;
          const isBuilding = progress.phase === 'converting';
          // v1.3.2：已受理「立即更新」但还在等其它库扫完 → 卡片标「排队中」
          const isQueued = progress.phase === 'queued';
          // v1.3.4 #3：整库迁移中 → 显示「正在迁移…」并禁用该库的编辑 / 迁移 / 删除
          const isMigrating = progress.phase === 'migrating';
          const totalWork = progress.convertedThisRun + progress.pendingDocs;
          const pct = isBuilding && totalWork > 0 ? Math.min(98, Math.round((progress.convertedThisRun / totalWork) * 100)) : 100;
          const showFails = !!expandedFailures[profile.id];
          // v1.3.2：已忽略（持久跳过直到显式恢复）的失败清单
          const ignoredRows: FailureRow[] = item.ignoredFailures ?? [];
          const showIgnored = !!expandedIgnored[profile.id];
          const mdSourceLabel = (profile.mountedMarkdownDirSource || '').toLowerCase() === 'manual'
            ? '手选'
            : (profile.mountedMarkdownDirSource || '').toLowerCase() === 'auto' ? '自动探测' : '';

          return (
            <div
              key={profile.id}
              className="rounded-2xl border border-slate-200/90 bg-white p-5 shadow-xs dark:border-zinc-800 dark:bg-zinc-900"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="break-words text-base font-semibold text-slate-900 dark:text-zinc-100">{profile.name}</h3>
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                        profile.mode === 'MountedIndex'
                          ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300'
                          : 'bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300'
                      }`}
                    >
                      {profile.mode === 'MountedIndex' ? '挂载既有 index.db' : '源目录自动转换'}
                    </span>
                    <span className="text-xs font-medium text-slate-500">
                      共 <strong className="text-slate-900 dark:text-zinc-100">{progress.visibleDocs}</strong> 篇可检索
                    </span>
                    {isQueued && (
                      <span className="inline-flex items-center gap-1 rounded-full bg-violet-50 px-2.5 py-0.5 text-[11px] font-semibold text-violet-700 dark:bg-violet-950/60 dark:text-violet-300">
                        <Clock className="h-3 w-3" />
                        排队中（等当前转换完成）
                      </span>
                    )}
                    {isMigrating && (
                      <span className="inline-flex items-center gap-1 rounded-full bg-amber-50 px-2.5 py-0.5 text-[11px] font-semibold text-amber-700 dark:bg-amber-950/60 dark:text-amber-300">
                        <Clock className="h-3 w-3" />
                        正在迁移…
                      </span>
                    )}
                  </div>
                  <p className="mt-1 text-xs font-medium text-slate-700 dark:text-zinc-300">{lookupOwn(SCOPE_LABELS, getEffectiveShareScope(profile, dashboard), '仅本机自用')}</p>
                  <p className="mt-1 text-xs text-slate-500">{item.mountNote}</p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {progress.goneDocs > 0 && (
                    <button
                      type="button"
                      onClick={() => pruneGone(item)}
                      className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-1.5 text-xs font-medium text-amber-800 hover:bg-amber-100"
                    >
                      清理缺失源 ({progress.goneDocs} 篇)
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={scanningOne === profile.id || isQueued || isMigrating}
                    onClick={() => scanOne(item, setScanningOne)}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-zinc-700 dark:text-zinc-200 dark:hover:bg-zinc-800"
                    title="只更新这个知识库，其它知识库不受影响；当前有别的库在转换时会自动排队"
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${scanningOne === profile.id ? 'animate-spin' : ''}`} />
                    {isQueued ? '排队中…' : scanningOne === profile.id ? '更新中…' : '立即更新'}
                  </button>
                  <button
                    type="button"
                    disabled={isMigrating}
                    onClick={() => {
                      setDbInspect(null);
                      setReprobeOnSave(false);
                      syncAutoFilledFromProfile(profile);
                      setEditing({ ...profile });
                    }}
                    className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-zinc-700 dark:text-zinc-200"
                  >
                    修改配置
                  </button>
                  {profile.mode === 'SourceFolders' && (
                    <button
                      type="button"
                      disabled={isMigrating}
                      onClick={() => openStorageMigrateModal(item)}
                      className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-200 dark:hover:bg-zinc-800"
                      title={isMigrating ? '该知识库正在迁移中，请等待完成' : '把整个知识库（索引 .db 与 md 子目录）搬到新的独立目录，已入库内容零重转'}
                    >
                      迁移存储位置
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={isMigrating}
                    onClick={() => removeLibrary(item)}
                    className="rounded-lg border border-slate-200 p-1.5 text-slate-400 hover:border-rose-200 hover:text-rose-600 disabled:opacity-50 dark:border-zinc-700"
                    title="移除该库配置"
                    aria-label="移除该库配置"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>

              {/* 实时建库进度条 */}
              {isBuilding && (
                <div className="mt-4 rounded-xl bg-blue-50/70 p-3.5 dark:bg-blue-950/30">
                  <div className="mb-1.5 flex items-center justify-between text-xs">
                    <span className="font-medium text-blue-800 dark:text-blue-300">
                      正在解析：{progress.currentFile || '扫描中…'}
                    </span>
                    <span className="text-blue-700 dark:text-blue-300">
                      本轮已转 {progress.convertedThisRun} 篇 · 剩余 {progress.pendingDocs} 篇（预计{' '}
                      {Math.max(1, Math.round(progress.etaSeconds / 60))} 分钟）
                    </span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-blue-200/70 dark:bg-blue-900/50">
                    <div className="h-full rounded-full bg-blue-600 transition-all" style={{ width: `${pct}%` }} />
                  </div>
                </div>
              )}

              {/* 路径信息 */}
              <div className="mt-3.5 break-all rounded-xl bg-slate-50/80 p-3 text-xs text-slate-600 dark:bg-zinc-800/50 dark:text-zinc-300">
                {profile.mode === 'MountedIndex' ? (
                  <div className="space-y-1 font-mono">
                    <div>索引文件：{profile.mountedIndexDbPath || '（直接由 Markdown 目录生成）'}</div>
                    <div>
                      Markdown 目录：{item.markdownRootDir || profile.mountedMarkdownDir || '—'}
                      {mdSourceLabel && (
                        <span
                          className={`ml-2 rounded px-1.5 py-0.5 font-sans text-[10px] font-semibold ${
                            mdSourceLabel === '手选'
                              ? 'bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300'
                              : 'bg-slate-200/80 text-slate-600 dark:bg-zinc-800 dark:text-zinc-400'
                          }`}
                          title={mdSourceLabel === '手选' ? '用户自己选择的目录，换库/重扫都不会被自动探测覆盖' : '由系统探测 index.db 自动填入'}
                        >
                          {mdSourceLabel}
                        </span>
                      )}
                    </div>
                  </div>
                ) : (
                  <div className="space-y-1">
                    <div className="font-medium text-slate-500">已监控的源文档目录（实时监听明文改动）：</div>
                    {profile.sourceFolders.map((f, fi) => {
                      const missing = (item.missingSourceFolders ?? []).some((m) => m.toLowerCase() === f.toLowerCase());
                      return (
                        <div key={fi} className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-slate-700 dark:text-zinc-200">• {f}</span>
                          {missing && (
                            <span className="inline-flex items-center gap-1 rounded bg-amber-50 px-1.5 py-0.5 font-sans text-[10px] font-semibold text-amber-800 dark:bg-amber-950/50 dark:text-amber-300">
                              <AlertTriangle className="h-3 w-3" />
                              目录不存在（可能已更名或移动），可在「修改配置」里重新定位
                            </span>
                          )}
                        </div>
                      );
                    })}
                    <div className="mt-1.5 border-t border-slate-200/70 pt-1.5 dark:border-zinc-700/60">
                      <div className="text-slate-500">库目录（.db 与 md 子目录同级）：</div>
                      <div className="font-mono text-slate-700 dark:text-zinc-200">
                        • {item.primaryDbPath || profile.dataDir}
                      </div>
                      <div className="font-mono text-slate-700 dark:text-zinc-200">• {item.markdownRootDir || profile.sourceMarkdownOutputDir || '—'}</div>
                      {storageLayoutWarning(item) && (
                        <div className="mt-1 flex flex-wrap items-center gap-2">
                          <span className="inline-flex items-center gap-1 rounded bg-amber-50 px-1.5 py-0.5 font-sans text-[10px] font-semibold text-amber-800 dark:bg-amber-950/50 dark:text-amber-300">
                            <AlertTriangle className="h-3 w-3" />
                            {storageLayoutWarning(item)}
                          </span>
                          <button
                            type="button"
                            onClick={() => openStorageMigrateModal(item)}
                            className="font-sans text-[10px] font-semibold text-blue-600 hover:underline"
                          >
                            迁移存储位置
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </div>

              {/* 状态脚注与转换异常抽屉 */}
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
                <div className="flex items-center gap-3">
                  <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    上次同步：{progress.lastScanAt || '刚刚'}
                  </span>
                  {progress.withdrawnDocs > 0 && <span>已撤回目录保留：{progress.withdrawnDocs} 篇</span>}
                </div>

                {failures.length > 0 && (
                  <button
                    type="button"
                    onClick={() =>
                      setExpandedFailures((p) => ({ ...p, [profile.id]: !p[profile.id] }))
                    }
                    className="inline-flex items-center gap-1 font-medium text-amber-600 hover:underline"
                  >
                    <AlertTriangle className="h-3.5 w-3.5" />
                    {failures.length} 篇文档未成功转换（点击{showFails ? '收起' : '查看原因与重试'}）
                  </button>
                )}
              </div>

              {showFails && failures.length > 0 && (
                <div className="mt-3 overflow-hidden rounded-xl border border-amber-200/80 bg-amber-50/30 dark:border-amber-900/50 dark:bg-amber-950/10">
                  <div className="flex items-center justify-between border-b border-amber-200/60 px-4 py-2 text-xs">
                    <span className="font-semibold text-amber-900 dark:text-amber-200">转换异常明细</span>
                    <button
                      type="button"
                      onClick={() => handleFailureAction(profile.id, 'retry-all')}
                      className="font-medium text-blue-600 hover:underline"
                    >
                      全部重新尝试
                    </button>
                  </div>
                  <div className="max-h-60 divide-y divide-amber-100 overflow-y-auto px-4 text-xs dark:divide-zinc-800">
                    {failures.map((f, fi) => {
                      const badge = failureBadge(f);
                      const overLimit = FAILURE_LIMIT_CODES.has(failureReasonCode(f));
                      const stageHint = failureStageHint(f);
                      return (
                      <div key={fi} className="flex flex-wrap items-center justify-between gap-2 py-2">
                        <div className="min-w-0 flex-1">
                          <div className="truncate font-mono text-slate-800 dark:text-zinc-200">{f.relPath}</div>
                          <div className="mt-0.5 flex flex-wrap items-center gap-1.5">
                            {badge && (
                              <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${badge.cls}`}>{badge.label}</span>
                            )}
                            <span className="text-amber-700 dark:text-amber-400">
                              原因：{describeFailureReason(f.reason)}{stageHint}（已试 {f.attempts} 次 · {f.lastTry}）
                            </span>
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          {f.sourcePath && (
                            <button
                              type="button"
                              onClick={() => revealFailureSource(f.sourcePath)}
                              className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-1 text-slate-600 hover:bg-slate-50"
                            >
                              <FolderOpen className="h-3 w-3" />
                              定位
                            </button>
                          )}
                          {overLimit && (
                            <button
                              type="button"
                              onClick={() => handleFailureAction(profile.id, 'retry-relaxed', f.relPath)}
                              className="rounded border border-emerald-200 bg-white px-2 py-1 text-emerald-700 hover:bg-emerald-50"
                              title="只放宽这一篇：按当前上限约 ×3（不低于 500 MB / 2 亿字符）重新尝试，不影响全局设置与其它文档"
                            >
                              提高本篇限额并重试
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => handleFailureAction(profile.id, 'retry', f.relPath)}
                            className="rounded border border-blue-200 bg-white px-2 py-1 text-blue-600 hover:bg-blue-50"
                          >
                            重试
                          </button>
                          <button
                            type="button"
                            onClick={() => handleFailureAction(profile.id, 'ignore', f.relPath)}
                            className="rounded border border-slate-200 bg-white px-2 py-1 text-slate-500 hover:bg-slate-50"
                          >
                            忽略
                          </button>
                        </div>
                      </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* v1.3.2：已忽略（持久跳过直到显式恢复）清单——点「忽略」后从这里找回、撤销 */}
              {ignoredRows.length > 0 && (
                <div className="mt-2">
                  <button
                    type="button"
                    onClick={() => setExpandedIgnored((p) => ({ ...p, [profile.id]: !p[profile.id] }))}
                    className="inline-flex items-center gap-1 text-xs font-medium text-slate-500 hover:underline"
                  >
                    <EyeOff className="h-3.5 w-3.5" />
                    已忽略（{ignoredRows.length}）（点击{showIgnored ? '收起' : '展开'}，可恢复并重试）
                  </button>
                  {showIgnored && (
                    <div className="mt-2 overflow-hidden rounded-xl border border-slate-200/80 bg-slate-50/50 dark:border-zinc-800 dark:bg-zinc-900/40">
                      <div className="border-b border-slate-200/60 px-4 py-2 text-xs text-slate-500 dark:border-zinc-800">
                        这些文件已被持久跳过（普通增量、快速通道与「立即扫描更新」都不会再转换它们），直到你在这里显式恢复。
                      </div>
                      <div className="max-h-60 divide-y divide-slate-100 overflow-y-auto px-4 text-xs dark:divide-zinc-800">
                        {ignoredRows.map((f, fi) => (
                          <div key={fi} className="flex flex-wrap items-center justify-between gap-2 py-2">
                            <div className="min-w-0 flex-1">
                              <div className="truncate font-mono text-slate-700 dark:text-zinc-300">{f.relPath}</div>
                              <div className="text-slate-500 dark:text-zinc-500">
                                忽略原因：{describeFailureReason(f.reason)}（{f.lastTry}）
                              </div>
                            </div>
                            <div className="flex items-center gap-2">
                              {f.sourcePath && (
                                <button
                                  type="button"
                                  onClick={() => revealFailureSource(f.sourcePath)}
                                  className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-1 text-slate-600 hover:bg-slate-50"
                                >
                                  <FolderOpen className="h-3 w-3" />
                                  定位
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => handleFailureAction(profile.id, 'restore-retry', f.relPath)}
                                className="rounded border border-emerald-200 bg-white px-2 py-1 text-emerald-700 hover:bg-emerald-50"
                              >
                                恢复并重试
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* 新建 / 编辑 / 挂载已有 index.db 模态框 */}
      {editing && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4 backdrop-blur-[1px]">
          <form
            onSubmit={saveLibrary}
            role="dialog"
            aria-modal="true"
            aria-labelledby="edit-library-title"
            className="max-h-full w-full max-w-xl overflow-y-auto rounded-2xl border border-slate-200 bg-white p-4 shadow-2xl sm:p-6 dark:border-zinc-800 dark:bg-zinc-900"
          >
            <div className="mb-4 flex items-center justify-between">
              <h3 id="edit-library-title" className="text-base font-semibold text-slate-900 dark:text-zinc-100">
                {editing.id ? '编辑知识库配置' : editing.mode === 'MountedIndex' ? '挂载已有知识库' : '选择文件夹建库'}
              </h3>
              <button
                type="button"
                aria-label="关闭知识库配置"
                onClick={() => setEditing(null)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="space-y-4 text-sm">
              <div>
                <label htmlFor="library-name" className="mb-1 block text-xs font-semibold text-slate-700 dark:text-zinc-300">
                  知识库名称（同事在列表里看到的名称）
                </label>
                <input
                  type="text"
                  id="library-name"
                  required
                  value={editing.name}
                  onChange={(e) => setEditing({ ...editing, name: e.target.value })}
                  className="w-full rounded-xl border border-slate-200 px-3.5 py-2 text-sm focus:border-blue-500 focus:outline-none dark:border-zinc-700 dark:bg-zinc-800"
                />
                {/* v1.3.2：本机同名库温和提示（琥珀色，不阻止保存；服务端默认 DataDir 已带 _{id} 防撞） */}
                {editing.name.trim().length > 0 && dashboard.libraries.some(
                  (l) => l.profile.id !== editing.id &&
                    l.profile.name.trim().toLowerCase() === editing.name.trim().toLowerCase()
                ) && (
                  <p className="mt-1.5 flex items-center gap-1 rounded-lg bg-amber-50 px-2.5 py-1.5 text-xs text-amber-700 dark:bg-amber-950/40 dark:text-amber-300">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                    已有同名知识库，建议起一个区分名称便于筛选
                  </p>
                )}
              </div>

              {editing.mode === 'MountedIndex' ? (
                <>
                  <div>
                    <label htmlFor="library-index-path" className="mb-1 block text-xs font-semibold text-slate-700 dark:text-zinc-300">
                      已有知识库索引文件路径（index.db / library.db）
                    </label>
                    <div className="flex gap-2">
                      <input
                        type="text"
                        id="library-index-path"
                        value={editing.mountedIndexDbPath}
                        onChange={(e) => {
                          // 手输新 DB 路径时，同样要清掉上一次自动探测填进来的 Markdown 目录，
                          // 否则会读到旧库的同名文件（复审第四轮「挂载界面」项）。
                          // P2-15：与「浏览选择…」共用 clearAutoDetectedMarkdownDir（含 mountedMarkdownDirSource）。
                          const nextDb = e.target.value;
                          if (nextDb === editing.mountedIndexDbPath) return;
                          setEditing((prev) => clearAutoDetectedMarkdownDir(prev, nextDb));
                        }}
                        onBlur={(e) => inspectDbPath(e.target.value, e.target.value)}
                        placeholder="例如：D:\MyKB\index.db"
                        className="min-w-0 flex-1 rounded-xl border border-slate-200 px-3.5 py-2 font-mono text-xs focus:border-blue-500 focus:outline-none dark:border-zinc-700 dark:bg-zinc-800"
                      />
                      <button
                        type="button"
                        onClick={handleBrowseIndexDb}
                        className="rounded-xl border border-slate-200 px-3.5 py-2 text-xs font-medium hover:bg-slate-50 dark:border-zinc-700"
                      >
                        浏览选择…
                      </button>
                    </div>
                    {dbInspect && (
                      <div
                        className={`mt-2 rounded-lg p-2.5 text-xs ${
                          dbInspect.error
                            ? 'bg-rose-50 text-rose-700'
                            : 'bg-emerald-50 text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-300'
                        }`}
                      >
                        {dbInspect.error || dbInspect.hint}
                      </div>
                    )}
                  </div>

                  <div>
                    <label htmlFor="library-markdown-path" className="mb-1 block text-xs font-semibold text-slate-700 dark:text-zinc-300">
                      对应的 Markdown 文件夹路径（用于提取文档内表格及监听新增 .md）
                    </label>
                    <div className="flex gap-2">
                      <input
                        type="text"
                        id="library-markdown-path"
                        value={editing.mountedMarkdownDir}
                        onChange={(e) => {
                          // 手工改写目录 → 立刻把来源标成 Manual，避免残留 Auto 标记导致换库被清空
                          autoFilledMdDirRef.current = '';
                          setReprobeOnSave(false);   // v1.3.2：手改目录即取消「重新探测」意图
                          setEditing((prev) =>
                            prev
                              ? { ...prev, mountedMarkdownDir: e.target.value, mountedMarkdownDirSource: 'Manual', mountedMarkdownDirAutoFilled: false }
                              : prev
                          );
                        }}
                        placeholder="选完 index.db 会自动探测同级 markdown/ 目录，也可手动指定"
                        className="min-w-0 flex-1 rounded-xl border border-slate-200 px-3.5 py-2 font-mono text-xs focus:border-blue-500 focus:outline-none dark:border-zinc-700 dark:bg-zinc-800"
                      />
                      <button
                        type="button"
                        onClick={handleBrowseMarkdownDir}
                        className="rounded-xl border border-slate-200 px-3.5 py-2 text-xs font-medium hover:bg-slate-50 dark:border-zinc-700"
                      >
                        选择目录…
                      </button>
                      {/* v1.3.2：显式切回自动探测——保存时带 reprobe=true，服务端重新探测并覆盖手选目录 */}
                      <button
                        type="button"
                        onClick={() => {
                          setReprobeOnSave(true);
                          autoFilledMdDirRef.current = '';
                          setEditing((prev) =>
                            prev
                              ? { ...prev, mountedMarkdownDir: '', mountedMarkdownDirSource: 'Auto', mountedMarkdownDirAutoFilled: true }
                              : prev
                          );
                          const db = editing.mountedIndexDbPath.trim();
                          if (db) inspectDbPath(db, db);
                        }}
                        className={`rounded-xl border px-3.5 py-2 text-xs font-medium hover:bg-slate-50 dark:border-zinc-700 ${
                          reprobeOnSave
                            ? 'border-blue-300 bg-blue-50 text-blue-700 dark:border-blue-800 dark:bg-blue-950/40 dark:text-blue-300'
                            : 'border-slate-200'
                        }`}
                        title="放弃手选目录，保存时重新探测 index.db 同级的 markdown 目录（自动探测）"
                      >
                        重新探测
                      </button>
                    </div>
                    {reprobeOnSave && (
                      <p className="mt-1.5 text-xs text-blue-600 dark:text-blue-400">
                        保存时将重新探测 Markdown 目录并切回「自动探测」；若不想改，请重新手选目录或取消。
                      </p>
                    )}
                  </div>
                </>
              ) : (
                <div>
                  <div className="mb-1 flex items-center justify-between">
                    <label htmlFor="library-source-path" className="text-xs font-semibold text-slate-700 dark:text-zinc-300">
                      要纳入共享检索的文档文件夹（可多选，不移动/不修改任何源文件）
                    </label>
                    <button
                      type="button"
                      onClick={handleBrowseSourceFolder}
                      className="text-xs font-semibold text-blue-600 hover:underline"
                    >
                      + 浏览添加文件夹
                    </button>
                  </div>

                  <div className="flex gap-2">
                    <input
                      type="text"
                      id="library-source-path"
                      value={folderInput}
                      onChange={(e) => setFolderInput(e.target.value)}
                      placeholder="也可直接粘贴本机文件夹路径后点右侧添加，如 D:\示例资料\成果报告"
                      className="min-w-0 flex-1 rounded-xl border border-slate-200 px-3 py-1.5 font-mono text-xs focus:border-blue-500 focus:outline-none dark:border-zinc-700 dark:bg-zinc-800"
                    />
                    <button
                      type="button"
                      onClick={() => {
                        const v = folderInput.trim();
                        if (v && !editing.sourceFolders.includes(v)) {
                          setEditing({ ...editing, sourceFolders: [...editing.sourceFolders, v] });
                          setFolderInput('');
                        }
                      }}
                      className="rounded-xl border border-slate-200 px-3 py-1.5 text-xs font-medium hover:bg-slate-50 dark:border-zinc-700"
                    >
                      添加路径
                    </button>
                  </div>

                  <div className="mt-2 max-h-40 space-y-1.5 overflow-y-auto rounded-xl border border-slate-200/80 bg-slate-50 p-2.5 dark:border-zinc-800 dark:bg-zinc-800/50">
                    {editing.sourceFolders.length === 0 && (
                      <div className="py-4 text-center text-xs text-slate-400">尚未添加任何文件夹</div>
                    )}
                    {editing.sourceFolders.map((f, idx) => {
                      const status = (dashboard.libraries.find((x) => x.profile.id === editing.id)?.sourceFolderStatuses ?? [])
                        .find((s) => s.path.toLowerCase() === f.toLowerCase());
                      const missing = status ? !status.exists : false;
                      const relocation = folderRelocations.find((r) => r.oldFolder.toLowerCase() === f.toLowerCase());
                      return (
                        <div
                          key={idx}
                          className={`rounded-lg bg-white px-3 py-1.5 text-xs shadow-2xs dark:bg-zinc-900 ${
                            missing && !relocation ? 'ring-1 ring-inset ring-amber-300 dark:ring-amber-800' : ''
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="truncate font-mono">{f}</span>
                            <div className="flex shrink-0 items-center gap-2">
                              {editing.id && isSavedSourceFolder(editing.id, f) && (
                                <button
                                  type="button"
                                  onClick={() => handleRelocateFolder(f)}
                                  className="text-blue-600 hover:underline"
                                  title="这个文件夹改了名或换了位置？指到新位置即可就地改索引，免重建（秒级生效）"
                                >
                                  重新定位…
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => {
                                  setFolderRelocations(folderRelocations.filter((r) => r.oldFolder.toLowerCase() !== f.toLowerCase()));
                                  setEditing({
                                    ...editing,
                                    sourceFolders: editing.sourceFolders.filter((_, i) => i !== idx),
                                  });
                                }}
                                className="text-slate-400 hover:text-rose-600"
                              >
                                移除
                              </button>
                            </div>
                          </div>
                          {missing && !relocation && (
                            <span className="mt-1 inline-flex items-center gap-1 rounded bg-amber-50 px-1.5 py-0.5 text-[10px] font-semibold text-amber-800 dark:bg-amber-950/50 dark:text-amber-300">
                              <AlertTriangle className="h-3 w-3" />
                              目录不存在（可能已更名或移动）
                            </span>
                          )}
                          {relocation && (
                            <div className="mt-1">
                              <span className="inline-flex items-center gap-1 rounded bg-emerald-50 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-700 dark:bg-emerald-950/50 dark:text-emerald-300">
                                <CheckCircle2 className="h-3 w-3" />
                                将迁移原索引（免重转）→ {relocation.newFolder}
                              </span>
                              <button
                                type="button"
                                onClick={() => setFolderRelocations(folderRelocations.filter((r) => r.oldFolder.toLowerCase() !== f.toLowerCase()))}
                                className="ml-2 text-[10px] text-slate-400 hover:text-rose-600"
                              >
                                取消迁移
                              </button>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>

                  {/* v1.3.3（模块 B）：新建自建库必须指定存储位置，.db 与 md 子目录严格同级；编辑已有库只读展示 + 去迁移 */}
                  <div className="mt-3">
                    <label htmlFor="library-storage-root" className="mb-1 block text-xs font-semibold text-slate-700 dark:text-zinc-300">
                      知识库存储位置 {editing.id ? '' : '*'}
                      <span className="ml-1 font-normal text-slate-500 dark:text-zinc-400">
                        （存放本库索引 .db 与 .md 副本，本库自包含在一个目录里）
                      </span>
                    </label>
                    {editing.id ? (
                      <>
                        <div className="break-all rounded-xl bg-slate-50 px-3 py-2 font-mono text-xs text-slate-600 dark:bg-zinc-800/60 dark:text-zinc-300">
                          {editing.dataDir || '（未配置）'}
                        </div>
                        <button
                          type="button"
                          onClick={() => {
                            const item = dashboard.libraries.find((x) => x.profile.id === editing.id);
                            if (item) {
                              setEditing(null);
                              openStorageMigrateModal(item);
                            }
                          }}
                          className="mt-1.5 text-xs font-semibold text-blue-600 hover:underline"
                        >
                          去迁移存储位置…
                        </button>
                        <p className="mt-1 text-xs text-slate-500 dark:text-zinc-400">
                          改显示名不会挪动磁盘目录；要换位置请点上面按钮，整库（.db 与 md 子目录）一起搬，已入库内容零重转。
                        </p>
                      </>
                    ) : (
                      <>
                        <div className="flex gap-2">
                          <input
                            type="text"
                            id="library-storage-root"
                            required
                            value={storageRoot}
                            onChange={(e) => setStorageRoot(e.target.value)}
                            placeholder="例如：D:\我的知识库（选一个总目录即可，不需要为每个库单独建目录）"
                            className="min-w-0 flex-1 rounded-xl border border-slate-200 px-3 py-1.5 font-mono text-xs focus:border-blue-500 focus:outline-none dark:border-zinc-700 dark:bg-zinc-800"
                          />
                          <button
                            type="button"
                            onClick={async () => {
                              const picked = await pickNativePath('folder', '选择知识库存储位置（存放索引 .db 与 Markdown 副本）');
                              if (picked) setStorageRoot(picked);
                            }}
                            className="rounded-xl border border-slate-200 px-3 py-1.5 text-xs font-medium hover:bg-slate-50 dark:border-zinc-700"
                          >
                            选择目录…
                          </button>
                        </div>
                        {storageRoot.trim() && (
                          <p className="mt-1.5 break-all rounded-lg bg-slate-50 px-2.5 py-1.5 font-mono text-[11px] text-slate-600 dark:bg-zinc-800/60 dark:text-zinc-300">
                            实际保存至：{previewExclusiveDir(storageRoot, editing.name, editing.id)}
                            {'（'}内含 library.db 与 md 子目录{'）'}
                          </p>
                        )}
                        <p className="mt-1 text-xs text-slate-500 dark:text-zinc-400">
                          多个库可以选同一个总目录，系统会自动按「库名_库ID」分目录隔离存放。
                        </p>
                        {storageRoot.trim() && isOnSystemDrive(storageRoot) && (
                          <p className="mt-1.5 flex items-center gap-1 rounded-lg bg-amber-50 px-2.5 py-1.5 text-xs text-amber-700 dark:bg-amber-950/40 dark:text-amber-300">
                            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                            建议选择非系统盘（如 D:\），更换电脑时可直接整目录拷走
                          </p>
                        )}
                      </>
                    )}
                  </div>
                </div>
              )}

              <div>
                <label htmlFor="library-scope" className="mb-1 block text-xs font-semibold text-slate-700 dark:text-zinc-300">本库共享范围</label>
                <select
                  id="library-scope"
                  value={editing.scope === 'LocalOnly' ? 'LocalOnly' : 'Department'}
                  onChange={(e) => setEditing({ ...editing, scope: e.target.value as 'Department' | 'LocalOnly' })}
                  className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-800"
                >
                  <option value="Department">部门共享（中心名单全员可查）</option>
                  <option value="LocalOnly">仅本机自用</option>
                </select>
                <p className="mt-2 text-xs text-slate-600 dark:text-zinc-400">
                  按本库设置直接生效（受左上角暂停开关与单位内网围栏约束）。当前实际状态：{lookupOwn(SCOPE_LABELS, getEffectiveShareScope(editing, dashboard), '仅本机自用')}。
                </p>
              </div>
            </div>

            <div className="mt-6 flex justify-end gap-2.5">
              <button
                type="button"
                onClick={() => setEditing(null)}
                className="rounded-xl border border-slate-200 px-4 py-2 text-xs font-semibold text-slate-600 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300"
              >
                取消
              </button>
              <button
                type="submit"
                disabled={saving}
                className="rounded-xl bg-blue-600 px-5 py-2 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-60"
              >
                {saving ? '保存中…' : '保存配置'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* v1.3.3（模块 A）：「删旧加新」防呆确认——把新目录当成旧目录的迁移目标，还是全新建库 */}
      {relocatePrompt && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4 backdrop-blur-[1px]">
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="relocate-prompt-title"
            className="w-full max-w-lg rounded-2xl border border-slate-200 bg-white p-4 shadow-2xl sm:p-6 dark:border-zinc-800 dark:bg-zinc-900"
          >
            <h3 id="relocate-prompt-title" className="text-base font-semibold text-slate-900 dark:text-zinc-100">
              这个文件夹像是换了位置
            </h3>
            <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-zinc-400">
              你移除了原来的文件夹，又添加了一个新的。如果它其实是同一个文件夹改了名或换了位置，直接「迁移原索引」最省事：
              已入库的内容一篇都不用重新转换，秒级生效。
            </p>
            {relocatePrompt.multi ? (
              // v1.3.4 #2：多对多不再按数组下标盲配——逐对下拉选择，默认「不迁移」
              <div className="mt-3 space-y-2.5 rounded-xl bg-slate-50 p-3 text-xs dark:bg-zinc-800/50">
                <p className="text-[11px] leading-relaxed text-slate-600 dark:text-zinc-400">
                  这次涉及多个文件夹。请逐个指定「旧目录 → 新目录」的对应关系；选「不迁移」的旧目录会按全新目录重新转换。
                </p>
                {relocatePrompt.removed.map((oldFolder, i) => {
                  const picked = relocatePrompt.mapping[i] ?? -1;
                  return (
                    <div key={oldFolder} className="space-y-1">
                      <div className="break-all font-mono text-slate-700 dark:text-zinc-200">旧：{oldFolder}</div>
                      <select
                        aria-label={`为 ${oldFolder} 选择新的位置`}
                        value={picked}
                        onChange={(e) => {
                          const target = Number(e.target.value);
                          setRelocatePrompt((cur) => {
                            if (!cur) return cur;
                            // 防止重复选择同一个目标
                            const mapping = cur.mapping.map((m, j) => (m === target && target >= 0 && j !== i ? -1 : m));
                            mapping[i] = target;
                            return { ...cur, mapping };
                          });
                        }}
                        className="w-full rounded-lg border border-slate-200 bg-white px-2 py-1.5 font-mono text-[11px] dark:border-zinc-700 dark:bg-zinc-800"
                      >
                        <option value={-1}>不迁移（作为全新目录）</option>
                        {relocatePrompt.added.map((a, j) => {
                          const taken = relocatePrompt.mapping.some((m, k) => m === j && k !== i);
                          return (
                            <option key={a} value={j} disabled={taken}>
                              新：{a}{taken ? '（已被选择）' : ''}
                            </option>
                          );
                        })}
                      </select>
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="mt-3 space-y-2 rounded-xl bg-slate-50 p-3 text-xs dark:bg-zinc-800/50">
                {relocatePrompt.pairs.map((p, i) => (
                  <div key={i} className="break-all font-mono text-slate-700 dark:text-zinc-200">
                    <div>旧：{p.oldFolder}</div>
                    <div className="mt-0.5 text-emerald-700 dark:text-emerald-300">新：{p.newFolder}</div>
                  </div>
                ))}
              </div>
            )}
            <div className="mt-5 flex flex-wrap justify-end gap-2.5">
              <button
                type="button"
                onClick={() => setRelocatePrompt(null)}
                className="rounded-xl border border-slate-200 px-4 py-2 text-xs font-semibold text-slate-600 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300"
              >
                返回修改
              </button>
              <button
                type="button"
                onClick={() => {
                  const next = relocatePrompt.next;
                  setRelocatePrompt(null);
                  void submitSave(next, []);
                }}
                className="rounded-xl border border-slate-200 px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-200"
              >
                作为全新目录（重新建库）
              </button>
              <button
                type="button"
                onClick={() => {
                  const { next, pairs, multi, removed, added, mapping } = relocatePrompt;
                  setRelocatePrompt(null);
                  const effective = multi
                    ? removed
                        .map((o, i) => ({ oldFolder: o, newFolder: added[mapping[i] ?? -1] }))
                        .filter((p) => !!p.newFolder)
                    : pairs;
                  void submitSave(next, effective);
                }}
                className="rounded-xl bg-blue-600 px-5 py-2 text-xs font-semibold text-white hover:bg-blue-700"
              >
                迁移原索引（推荐，免重转）
              </button>
            </div>
          </div>
        </div>
      )}

      {/* v1.3.3（模块 B）：整库迁移存储位置弹窗（.db + md 子目录一起搬，零重转） */}
      {migratingStorageLib && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4 backdrop-blur-[1px]">
          <form
            onSubmit={submitStorageMigrate}
            role="dialog"
            aria-modal="true"
            aria-labelledby="migrate-storage-title"
            className="max-h-full w-full max-w-lg overflow-y-auto rounded-2xl border border-slate-200 bg-white p-4 shadow-2xl sm:p-6 dark:border-zinc-800 dark:bg-zinc-900"
          >
            <div className="mb-4 flex items-center justify-between">
              <h3 id="migrate-storage-title" className="text-base font-semibold text-slate-900 dark:text-zinc-100">
                迁移存储位置 — {migratingStorageLib.profile.name}
              </h3>
              <button
                type="button"
                aria-label="关闭迁移弹窗"
                onClick={() => setMigratingStorageLib(null)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <div className="space-y-4 text-sm">
              <div className="break-all rounded-xl bg-slate-50/80 p-3 text-xs text-slate-600 dark:bg-zinc-800/50 dark:text-zinc-300">
                <div>当前库目录：<span className="font-mono">{migratingStorageLib.profile.dataDir || '—'}</span></div>
                <div className="mt-1 font-mono">当前 md 目录：{migratingStorageLib.markdownRootDir || '—'}</div>
                <div className="mt-1">
                  迁移过程：先复制 library.db / landoc_meta.db / logs 与全部 .md 并校验文件数与字节数，
                  再原子切换配置重新挂载；任何一步失败都自动回滚，已入库内容零重转。
                </div>
              </div>
              <div>
                <label htmlFor="migrate-storage-target" className="mb-1 block text-xs font-semibold text-slate-700 dark:text-zinc-300">
                  新的存储总目录（本机硬盘，不能是网络盘 / 系统目录 / 挂载库目录内）
                </label>
                <div className="flex gap-2">
                  <input
                    type="text"
                    id="migrate-storage-target"
                    required
                    value={storageTarget}
                    onChange={(e) => setStorageTarget(e.target.value)}
                    placeholder="例如：D:\我的知识库"
                    className="min-w-0 flex-1 rounded-xl border border-slate-200 px-3.5 py-2 font-mono text-xs focus:border-blue-500 focus:outline-none dark:border-zinc-700 dark:bg-zinc-800"
                  />
                  <button
                    type="button"
                    onClick={async () => {
                      const picked = await pickNativePath('folder', '选择新的知识库存储位置');
                      if (picked) setStorageTarget(picked);
                    }}
                    className="rounded-xl border border-slate-200 px-3.5 py-2 text-xs font-medium hover:bg-slate-50 dark:border-zinc-700"
                  >
                    浏览选择…
                  </button>
                </div>
                {storageTarget.trim() && (
                  <p className="mt-1.5 break-all rounded-lg bg-slate-50 px-2.5 py-1.5 font-mono text-[11px] text-slate-600 dark:bg-zinc-800/60 dark:text-zinc-300">
                    实际保存至：{previewExclusiveDir(storageTarget, migratingStorageLib.profile.name, migratingStorageLib.profile.id)}
                  </p>
                )}
              </div>
              <label className="flex items-start gap-2 text-xs text-slate-600 dark:text-zinc-300">
                <input
                  type="checkbox"
                  checked={storageCleanup}
                  onChange={(e) => setStorageCleanup(e.target.checked)}
                  className="mt-0.5 h-3.5 w-3.5"
                />
                <span>
                  迁移校验通过后清理旧目录（默认不勾选）。勾选后<strong className="font-semibold">仅清理本次已迁移的数据库、日志与 Markdown 副本</strong>，旧目录中其他文件将原样保留。
                </span>
              </label>
              {migratingStorageLib.progress.phase === 'converting' && (
                <p className="rounded-lg bg-amber-50 px-2.5 py-1.5 text-xs text-amber-700 dark:bg-amber-950/40 dark:text-amber-300">
                  该库正在扫描：提交后会等待当前扫描结束（最多 90 秒），建议先点「停止扫描」再迁移。
                </p>
              )}
            </div>
            <div className="mt-6 flex justify-end gap-2.5">
              <button
                type="button"
                onClick={() => setMigratingStorageLib(null)}
                className="rounded-xl border border-slate-200 px-4 py-2 text-xs font-semibold text-slate-600 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300"
              >
                取消
              </button>
              <button
                type="submit"
                disabled={storageBusy || !storageTarget.trim()}
                className="rounded-xl bg-blue-600 px-5 py-2 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-60"
              >
                {storageBusy ? '迁移中…' : '开始迁移'}
              </button>
            </div>
          </form>
        </div>
      )}

    </div>
  );
};
