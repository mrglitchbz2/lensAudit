import type { AssetKind } from './types';

export interface LineIndex {
  starts: number[];
  length: number;
}

/**
 * Precompute newline start offsets once per file (O(n)) so every match
 * resolves line & column via binary search in O(log L) — prevents hangs on 10 MB+ files.
 */
export function buildLineIndex(content: string): LineIndex {
  const starts: number[] = [0];
  for (let i = 0; i < content.length; i++) {
    if (content.charCodeAt(i) === 10) {
      starts.push(i + 1);
    }
  }
  return { starts, length: content.length };
}

export function offsetToLineCol(
  index: LineIndex,
  content: string,
  offset: number
): { line: number; column: number; lineText: string } {
  const safeOffset = Math.max(0, Math.min(offset, content.length));
  const starts = index.starts;
  let lo = 0;
  let hi = starts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (starts[mid] <= safeOffset) lo = mid + 1;
    else hi = mid - 1;
  }
  const lineIdx = Math.max(0, hi);
  const lineStart = starts[lineIdx];
  const lineEnd =
    lineIdx + 1 < starts.length ? starts[lineIdx + 1] - 1 : content.length;

  // If the line is huge (minified single-line JS bundle), center the snippet around the match
  const rawLen = lineEnd - lineStart;
  let lineText: string;
  if (rawLen <= 220) {
    lineText = content.slice(lineStart, lineEnd).trim().slice(0, 180);
  } else {
    const ctxStart = Math.max(lineStart, safeOffset - 60);
    const ctxEnd = Math.min(lineEnd, safeOffset + 120);
    const prefix = ctxStart > lineStart ? '…' : '';
    const suffix = ctxEnd < lineEnd ? '…' : '';
    lineText = `${prefix}${content.slice(ctxStart, ctxEnd).trim()}${suffix}`.slice(0, 190);
  }

  return {
    line: lineIdx + 1,
    column: safeOffset - lineStart + 1,
    lineText,
  };
}

export interface TextChunk {
  text: string;
  offset: number;
  isFirst: boolean;
  isLast: boolean;
}

/**
 * Split multi-megabyte files into overlapping chunks so regex passes run in
 * bounded slices without skipping code past 450 KB or splitting tokens across boundaries.
 */
export function splitIntoOverlappingChunks(
  content: string,
  chunkSize = 250_000,
  overlap = 2_000
): TextChunk[] {
  if (content.length <= chunkSize) {
    return [{ text: content, offset: 0, isFirst: true, isLast: true }];
  }
  const chunks: TextChunk[] = [];
  let start = 0;
  while (start < content.length) {
    const end = Math.min(content.length, start + chunkSize);
    chunks.push({
      text: content.slice(start, end),
      offset: start,
      isFirst: start === 0,
      isLast: end >= content.length,
    });
    if (end >= content.length) break;
    start = end - overlap;
  }
  return chunks;
}

export interface CodeContextLine {
  lineNumber: number;
  text: string;
  isTarget: boolean;
  isMinifiedSlice: boolean;
}

export function extractCodeContext(
  content: string,
  targetLine: number,
  options?: { radius?: number; column?: number; snippetHint?: string; maxLineChars?: number }
): { lines: CodeContextLine[]; totalLines: number; targetLineClamped: number } {
  const radius = options?.radius ?? 5;
  const maxLineChars = options?.maxLineChars ?? 360;
  const allLines = content.split('\n');
  const totalLines = allLines.length;
  const target = Math.max(1, Math.min(targetLine || 1, totalLines));
  const startLine = Math.max(1, target - radius);
  const endLine = Math.min(totalLines, target + radius);

  const lines: CodeContextLine[] = [];
  for (let ln = startLine; ln <= endLine; ln++) {
    const raw = allLines[ln - 1] ?? '';
    let isMinifiedSlice = false;
    let text = raw;

    if (raw.length > maxLineChars) {
      isMinifiedSlice = true;
      let focusCol = options?.column ? Math.max(0, options.column - 1) : 0;
      if (!focusCol && ln === target && options?.snippetHint) {
        const cleanHint = options.snippetHint.replace(/^…|…$/g, '').slice(0, 40).trim();
        if (cleanHint) {
          const found = raw.indexOf(cleanHint);
          if (found !== -1) focusCol = found;
        }
      }
      const winStart = Math.max(0, focusCol - Math.floor(maxLineChars * 0.35));
      const winEnd = Math.min(raw.length, winStart + maxLineChars);
      text = `${winStart > 0 ? '…' : ''}${raw.slice(winStart, winEnd)}${winEnd < raw.length ? '…' : ''}`;
    }

    lines.push({
      lineNumber: ln,
      text,
      isTarget: ln === target,
      isMinifiedSlice,
    });
  }

  return { lines, totalLines, targetLineClamped: target };
}

export type SyntaxTokenType = 'plain' | 'comment' | 'string' | 'keyword' | 'number' | 'url' | 'tag';

export interface SyntaxToken {
  type: SyntaxTokenType;
  value: string;
}

const JS_KEYWORDS = new Set([
  'const', 'let', 'var', 'function', 'return', 'if', 'else', 'for', 'while', 'switch',
  'case', 'break', 'continue', 'import', 'export', 'from', 'default', 'async', 'await',
  'try', 'catch', 'finally', 'throw', 'new', 'class', 'extends', 'typeof', 'instanceof',
  'true', 'false', 'null', 'undefined', 'contract', 'pragma', 'solidity', 'public', 'private',
  'external', 'internal', 'view', 'pure', 'payable', 'require', 'mapping',
]);

/**
 * Lightweight, safe single-line tokenizer returning React-renderable token spans
 * (never emits HTML strings or uses dangerouslySetInnerHTML).
 */
export function tokenizeCodeLine(line: string, kind: AssetKind): SyntaxToken[] {
  if (!line) return [{ type: 'plain', value: ' ' }];
  // Keep huge minified lines super fast
  if (line.length > 600) {
    return [{ type: 'plain', value: line }];
  }

  const tokens: SyntaxToken[] = [];
  const pattern =
    kind === 'html' || kind === 'xml'
      ? /(<!--[\s\S]*?-->|<\/?[A-Za-z][A-Za-z0-9:-]*|https?:\/\/[^\s"'<>]+|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/g
      : /(\/\/.*$|\/\*[\s\S]*?\*\/|`(?:\\.|[^`\\])*`|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|https?:\/\/[^\s"'`<>),;]+|\b\d+(?:\.\d+)?\b|\b[A-Za-z_$][A-Za-z0-9_$]*\b)/g;

  let lastIdx = 0;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(line)) !== null) {
    if (match.index > lastIdx) {
      tokens.push({ type: 'plain', value: line.slice(lastIdx, match.index) });
    }
    const val = match[0];
    let type: SyntaxTokenType = 'plain';
    if (val.startsWith('//') || val.startsWith('/*') || val.startsWith('<!--')) {
      type = 'comment';
    } else if (val.startsWith('http://') || val.startsWith('https://')) {
      type = 'url';
    } else if (val.startsWith('"') || val.startsWith("'") || val.startsWith('`')) {
      type = 'string';
    } else if ((kind === 'html' || kind === 'xml') && val.startsWith('<')) {
      type = 'tag';
    } else if (/^\d/.test(val)) {
      type = 'number';
    } else if (JS_KEYWORDS.has(val)) {
      type = 'keyword';
    }
    tokens.push({ type, value: val });
    lastIdx = match.index + val.length;
  }

  if (lastIdx < line.length) {
    tokens.push({ type: 'plain', value: line.slice(lastIdx) });
  }
  return tokens;
}

export function formatByteSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
