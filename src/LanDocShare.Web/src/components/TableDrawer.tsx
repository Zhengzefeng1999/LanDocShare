import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Check, Copy, Search, X } from 'lucide-react';
import { apiFetch } from '../api';

interface TableItem {
  index: number;
  kind: string;
  context: string;
  markdown: string;
  truncated?: boolean;
}

interface TableCell {
  text: string;
  heading?: boolean;
  colSpan?: number;
  rowSpan?: number;
  scope?: string;
}

interface TableContent {
  header: TableCell[][];
  body: TableCell[][];
  footer: TableCell[][];
}

interface Props {
  open: boolean;
  title: string;
  docPath: string;
  rawPath?: string;
  libId?: string;
  libKey?: string;
  /** 不透明文档句柄（第二批 P1-9）：普通成员看同事库时只有它能精确定位（纯文件名可能重名）。 */
  docRef?: string;
  onClose: () => void;
}

function parseGfmCells(line: string, heading: boolean): TableCell[] {
  const inner = line.trim().replace(/^\|/, '').replace(/(?<!\\)\|$/, '');
  return inner.split(/(?<!\\)\|/).map((part) => ({
    text: part.trim().replace(/\\\|/g, '|').replace(/<br\s*\/?>/gi, '\n'),
    heading,
    scope: heading ? 'col' : undefined,
  }));
}

/**
 * P2-17：markdown / context 兜底成空串。
 * 后端在「只回片段」的成员视图里可能不带这两个字段（老服务端、脱敏响应），
 * 直接 item.markdown.split 会抛 TypeError，整个抽屉白屏——用户以为表格坏了。
 */
function parseTable(item: TableItem): TableContent {
  const markdown = item.markdown ?? '';
  if (item.kind === 'gfm') {
    const lines = markdown.split('\n').filter((line) => line.trim());
    return lines.length >= 2
      ? { header: [parseGfmCells(lines[0], true)], body: lines.slice(2).map((line) => parseGfmCells(line, false)), footer: [] }
      : { header: [], body: [], footer: [] };
  }

  // Template content stays inert. Only plain cell text and standard table spans
  // are read from it, and React constructs the visible elements.
  const template = document.createElement('template');
  template.innerHTML = markdown;
  const table = template.content.querySelector('table');
  const parsed: TableContent = { header: [], body: [], footer: [] };
  if (!table) return parsed;

  for (const row of Array.from(table.rows)) {
    const section = row.parentElement?.tagName;
    const cells = Array.from(row.cells, (cell) => {
      cell.querySelectorAll('script, style, template, table').forEach((el) => el.remove());
      cell.querySelectorAll('br').forEach((el) => el.replaceWith('\n'));
      const heading = cell.tagName === 'TH';
      const rawScope = (cell.scope || (section === 'THEAD' ? 'col' : 'row')).toLowerCase();
      // P2-17：scope 只接受 HTML 规范里的四个值。其它值（含注入进来的任意字符串）
      // 会被 React 原样写进 DOM 属性，既不合规范也可能被下游样式/脚本当成选择器。
      const scope = rawScope === 'col' || rawScope === 'row' || rawScope === 'colgroup' || rawScope === 'rowgroup'
        ? rawScope
        : (section === 'THEAD' ? 'col' : 'row');
      // P2-17：span 钳制。文档里一个 rowSpan="9999" 的单元格能把整张表撑到几百屏高，
      // 抽屉就再也滚不到底；负数 / 零 / NaN 一律按 1 处理。
      const clampSpan = (v: number) => (Number.isFinite(v) && v >= 1 ? Math.min(Math.floor(v), 50) : 1);
      return {
        heading,
        scope: heading ? scope : undefined,
        text: (cell.textContent || '').trim(),
        colSpan: clampSpan(cell.colSpan),
        rowSpan: clampSpan(cell.rowSpan),
      };
    });
    if (cells.length === 0) continue;
    if (section === 'THEAD') parsed.header.push(cells);
    else if (section === 'TFOOT') parsed.footer.push(cells);
    else parsed.body.push(cells);
  }
  return parsed;
}

function renderRows(rows: TableCell[][]) {
  return rows.map((row, i) => (
    <tr key={i} className="border-b border-slate-100 last:border-0 hover:bg-slate-50 dark:border-zinc-800 dark:hover:bg-zinc-800/50">
      {row.map((cell, j) => {
        const Tag = cell.heading ? 'th' : 'td';
        return (
          <Tag
            key={j}
            scope={cell.scope}
            rowSpan={cell.rowSpan}
            colSpan={cell.colSpan}
            className="min-w-20 px-3 py-2 align-top whitespace-pre-wrap"
          >
            {cell.text}
          </Tag>
        );
      })}
    </tr>
  ));
}

/**
 * P2-13：从【已净化解析后的表格结构】重建安全 HTML，供「复制 HTML」使用。
 * 绝不直接复制原始 item.markdown —— 那是同事文档里的不可信输入，里面可能带着 <script>、
 * 事件属性或外链图片；粘贴进邮件 / 文档时就等于替攻击者二次投递。
 * 这里只输出 <table><thead><tbody><tr><th><td> 与白名单属性（scope / rowspan / colspan），
 * 单元格文本严格 HTML 转义（换行保留为真实换行符，不还原任何标签）。
 */
function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function buildSafeTableHtml(content: TableContent): string {
  const renderRow = (cells: TableCell[]): string =>
    '<tr>' +
    cells.map((cell) => {
      const tag = cell.heading ? 'th' : 'td';
      const scope = cell.scope === 'col' || cell.scope === 'row' || cell.scope === 'colgroup' || cell.scope === 'rowgroup'
        ? ` scope="${cell.scope}"`
        : '';
      // 跨行/跨列只在大于 1 时输出；解析层已钳制到 [1,50]，这里只信结构不认原始文本
      const rowSpan = Number.isFinite(cell.rowSpan) && (cell.rowSpan as number) > 1 ? ` rowspan="${Math.floor(cell.rowSpan as number)}"` : '';
      const colSpan = Number.isFinite(cell.colSpan) && (cell.colSpan as number) > 1 ? ` colspan="${Math.floor(cell.colSpan as number)}"` : '';
      return `<${tag}${scope}${rowSpan}${colSpan}>${escapeHtml(cell.text ?? '')}</${tag}>`;
    }).join('') +
    '</tr>';
  const thead = content.header.length > 0 ? `<thead>${content.header.map(renderRow).join('')}</thead>` : '';
  const tbody = `<tbody>${content.body.map(renderRow).join('')}</tbody>`;
  const tfoot = content.footer.length > 0 ? `<tfoot>${content.footer.map(renderRow).join('')}</tfoot>` : '';
  return `<table>${thead}${tbody}${tfoot}</table>`;
}

export const TableDrawer: React.FC<Props> = ({ open, title, docPath, rawPath, libId, libKey, docRef, onClose }) => {
  const dialog = useRef<HTMLDialogElement>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [tables, setTables] = useState<TableItem[]>([]);
  const [filter, setFilter] = useState('');
  const [copiedIdx, setCopiedIdx] = useState<number>();
  const [manualCopy, setManualCopy] = useState<number>();

  useEffect(() => {
    const element = dialog.current;
    if (open && element && !element.open) element.showModal();
  }, [open]);

  useEffect(() => {
    if (!open || (!docPath && !docRef)) return;
    const request = new AbortController();
    setLoading(true);
    setError('');
    setTables([]);
    setFilter('');
    setCopiedIdx(undefined);
    setManualCopy(undefined);

    // 第二批 P1-9：有 doc_ref 就优先用它（同事库只回纯文件名 + 句柄，靠路径会撞同名文件）
    const params = new URLSearchParams();
    if (docRef) params.set('doc_ref', docRef);
    if (rawPath || docPath) params.set('path', rawPath || docPath);
    if (libId) params.set('lib', libId);
    if (libKey) params.set('libKey', libKey);
    const endpoint = libKey ? '/api/v2/federated/tables' : '/api/tables';
    apiFetch<{ tables: TableItem[] }>(endpoint + '?' + params, { signal: request.signal })
      .then((res) => setTables(res.tables || []))
      .catch((err) => {
        if (!request.signal.aborted) setError(err.message || '加载表格失败');
      })
      .finally(() => {
        if (!request.signal.aborted) setLoading(false);
      });
    return () => request.abort();
  }, [open, docPath, rawPath, libId, libKey, docRef]);

  const parsedTables = useMemo(() => tables.map((item, index) => {
    const content = parseTable(item);
    const searchable = [(item.context ?? ''), ...[...content.header, ...content.body, ...content.footer].flat().map((cell) => cell.text)]
      .join('\n')
      .toLowerCase();
    return { item, index, content, searchable };
  }), [tables]);

  const filterTerms = filter.trim().toLowerCase().split(/[\s\u3000]+/).filter(Boolean);
  const visibleTables = useMemo(() => {
    return parsedTables
      .map((table) => {
        if (filterTerms.length === 0) {
          return { ...table, displayContent: table.content, totalRows: table.content.body.length };
        }
        const captionText = (table.item.context ?? '').toLowerCase();
        const headerText = table.content.header.flat().map((c) => c.text).join(' ').toLowerCase();
        const filteredBody = table.content.body.filter((row) => {
          const rowText = `${captionText} ${headerText} ${row.map((c) => c.text).join(' ')}`.toLowerCase();
          return filterTerms.every((kw) => rowText.includes(kw));
        });
        const captionMatchesAll = filterTerms.every((kw) => captionText.includes(kw));
        if (filteredBody.length === 0 && !captionMatchesAll) return null;
        return {
          ...table,
          totalRows: table.content.body.length,
          displayContent: {
            ...table.content,
            body: filteredBody.length > 0 ? filteredBody : table.content.body,
          },
        };
      })
      .filter((t): t is NonNullable<typeof t> => t !== null);
  }, [parsedTables, filter]);

  if (!open) return null;

  const closeDrawer = () => {
    dialog.current?.close();
    onClose();
  };

  const copySource = async (index: number, source: string) => {
    try {
      await navigator.clipboard.writeText(source);
      setCopiedIdx(index);
      setManualCopy(undefined);
    } catch {
      setManualCopy(index);
    }
  };

  return (
    <dialog
      ref={dialog}
      aria-labelledby="table-drawer-title"
      onCancel={(event) => {
        event.preventDefault();
        closeDrawer();
      }}
      className="fixed inset-y-0 right-0 left-auto m-0 h-full max-h-none w-full max-w-4xl bg-white text-slate-900 shadow-2xl backdrop:bg-slate-900/40 dark:bg-zinc-900 dark:text-zinc-100"
    >
      <div className="flex h-full min-h-0 flex-col">
        <header className="flex items-center justify-between gap-4 border-b border-slate-200 px-4 py-4 sm:px-6 dark:border-zinc-800">
          <div className="min-w-0">
            <p className="text-xs font-medium text-blue-700 dark:text-blue-400">文档内嵌成果表</p>
            <h2 id="table-drawer-title" className="mt-0.5 truncate text-base font-semibold">{title || docPath}</h2>
            {title && <p className="truncate font-mono text-xs text-slate-500 dark:text-zinc-400" title={docPath}>{docPath}</p>}
          </div>
          <button
            type="button"
            aria-label="关闭表格"
            onClick={closeDrawer}
            className="shrink-0 rounded-lg p-2 text-slate-600 hover:bg-slate-100 dark:text-zinc-300 dark:hover:bg-zinc-800"
          >
            <X className="h-5 w-5" />
          </button>
        </header>

        {tables.length > 0 && (
          <div className="border-b border-slate-200 bg-slate-50 px-4 py-3 sm:px-6 dark:border-zinc-800 dark:bg-zinc-900">
            <div className="relative max-w-sm">
              <Search className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-slate-500" />
              <input
                type="search"
                aria-label="在表格中筛选文字或数值"
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                placeholder="在表格内筛选，空格分隔多词（如：20年 水位）"
                className="w-full rounded-lg border border-slate-200 bg-white py-1.5 pr-3 pl-9 text-sm dark:border-zinc-700 dark:bg-zinc-800"
              />
            </div>
          </div>
        )}

        <div className="flex-1 space-y-5 overflow-y-auto p-4 sm:p-6" aria-busy={loading}>
          {loading && <p role="status" className="py-12 text-center text-sm text-slate-600">正在读取文档表格…</p>}
          {!loading && error && <p role="alert" className="rounded-xl bg-rose-50 p-4 text-sm text-rose-700 dark:bg-rose-950/50 dark:text-rose-300">{error}</p>}
          {!loading && !error && tables.length === 0 && <p className="py-12 text-center text-sm text-slate-600 dark:text-zinc-400">该文档暂无可显示的表格。</p>}
          {tables.length > 0 && visibleTables.length === 0 && <p role="status" className="py-12 text-center text-sm text-slate-600 dark:text-zinc-400">没有表格包含这个筛选词。</p>}

          {visibleTables.map(({ item, index, displayContent, totalRows }) => {
            const label = '表 ' + (item.index || index + 1) + (item.context ? ' · ' + item.context.replace(/^#+\s*/, '') : '');
            const hasRows = displayContent.header.length + displayContent.body.length + displayContent.footer.length > 0;
            return (
              <section key={index} className="overflow-hidden rounded-xl border border-slate-200 dark:border-zinc-800">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-3 py-2.5 dark:border-zinc-800 dark:bg-zinc-800/60">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="break-words text-sm font-semibold">{label}{item.truncated ? '（已截断）' : ''}</h3>
                    {filterTerms.length > 0 && totalRows > 0 && (
                      <span className="rounded-full bg-blue-100 px-2 py-0.5 text-[11px] font-semibold text-blue-700 dark:bg-blue-950/60 dark:text-blue-300">
                        显示 {displayContent.body.length} / {totalRows} 行
                      </span>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      // P2-13：复制 HTML 一律从净化后的解析结构重建（白名单标签 + 转义文本），
                      // 不再直接复制原始 item.markdown；只有解析不出表格结构时才回退为原始文本。
                      const table = parsedTables.find((t) => t.index === index);
                      const safe = table ? buildSafeTableHtml(table.content) : '';
                      const hasStructure = safe.includes('<tr>');
                      void copySource(index, hasStructure ? safe : (item.markdown ?? ''));
                    }}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-zinc-700 dark:bg-zinc-900"
                  >
                    {copiedIdx === index ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedIdx === index ? '已复制' : item.kind === 'html' ? '复制 HTML' : '复制 Markdown'}
                  </button>
                </div>

                {hasRows ? (
                  <div className="overflow-x-auto focus-visible:outline-2 focus-visible:outline-blue-600" role="region" aria-label={label} tabIndex={0}>
                    <table className="w-full border-collapse text-left text-sm">
                      <caption className="sr-only">{label}</caption>
                      {displayContent.header.length > 0 && <thead className="bg-slate-50 dark:bg-zinc-800/50">{renderRows(displayContent.header)}</thead>}
                      <tbody>{renderRows(displayContent.body)}</tbody>
                      {displayContent.footer.length > 0 && <tfoot>{renderRows(displayContent.footer)}</tfoot>}
                    </table>
                  </div>
                ) : (
                  <p className="p-4 text-sm text-slate-600 dark:text-zinc-400">无法识别表格结构，可复制原始表格文本。</p>
                )}

                {manualCopy === index && (
                  <label className="block p-3 text-sm">
                    请手动复制以下文本
                    <textarea
                      readOnly
                      rows={4}
                      className="mt-2 w-full rounded-lg border border-slate-200 p-2 font-mono text-xs dark:border-zinc-700"
                      value={(item.markdown ?? '')}
                      onFocus={(event) => event.currentTarget.select()}
                    />
                  </label>
                )}
              </section>
            );
          })}
        </div>
      </div>
    </dialog>
  );
};
