// Lightweight, deterministic, string- and comment-aware formatter for JS, JSON, CSS, and HTML.
// Zero external dependencies; safe for large client-side bundles (caps work cleanly).

import type { AssetKind } from './types';

const MAX_FORMAT_BYTES = 250_000;

function formatJson(input: string): string {
  try {
    return JSON.stringify(JSON.parse(input), null, 2);
  } catch {
    return formatBraceLanguage(input);
  }
}

function formatBraceLanguage(input: string): string {
  let out = '';
  let indent = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let inLineComment = false;
  let inBlockComment = false;
  let escaped = false;
  const pad = () => '  '.repeat(Math.max(0, Math.min(indent, 16)));

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const next = input[i + 1];

    if (inLineComment) {
      out += ch;
      if (ch === '\n') {
        inLineComment = false;
        out += pad();
      }
      continue;
    }

    if (inBlockComment) {
      out += ch;
      if (ch === '*' && next === '/') {
        out += '/';
        i++;
        inBlockComment = false;
      }
      continue;
    }

    if (inSingle || inDouble || inTemplate) {
      out += ch;
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === '\\') {
        escaped = true;
        continue;
      }
      if (inSingle && ch === "'") inSingle = false;
      else if (inDouble && ch === '"') inDouble = false;
      else if (inTemplate && ch === '`') inTemplate = false;
      continue;
    }

    // Comments
    if (ch === '/' && next === '/') {
      out += '//';
      i++;
      inLineComment = true;
      continue;
    }
    if (ch === '/' && next === '*') {
      out += '/*';
      i++;
      inBlockComment = true;
      continue;
    }

    // String starts
    if (ch === "'") {
      inSingle = true;
      out += ch;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      out += ch;
      continue;
    }
    if (ch === '`') {
      inTemplate = true;
      out += ch;
      continue;
    }

    if (ch === '{' || ch === '[') {
      out += ch;
      indent++;
      if (next !== '}' && next !== ']') {
        out += '\n' + pad();
      }
      continue;
    }

    if (ch === '}' || ch === ']') {
      indent = Math.max(0, indent - 1);
      const trimmedEnd = out.replace(/[ \t]+$/, '');
      out = trimmedEnd.endsWith('{') || trimmedEnd.endsWith('[') || trimmedEnd.endsWith('\n')
        ? trimmedEnd
        : trimmedEnd + '\n' + pad();
      out += ch;
      continue;
    }

    if (ch === ';') {
      out += ';\n' + pad();
      // Skip following horizontal whitespace
      while (i + 1 < input.length && (input[i + 1] === ' ' || input[i + 1] === '\t')) i++;
      continue;
    }

    if (ch === ',' && next !== '\n') {
      out += ',';
      // Only break lines for long object/list chunks when reasonably nested
      if (indent >= 1 && next !== ' ') {
        out += ' ';
      }
      continue;
    }

    if (ch === '\r') continue;

    if (ch === '\n') {
      const trimmed = out.replace(/[ \t]+$/, '');
      if (!trimmed.endsWith('\n')) {
        out = trimmed + '\n' + pad();
      } else {
        out = trimmed;
      }
      continue;
    }

    out += ch;
  }

  return out
    .split('\n')
    .map((line) => line.replace(/[ \t]+$/, ''))
    .join('\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function formatHtml(input: string): string {
  const tokens = input.replace(/>\s+</g, '><').replace(/></g, '>\n<').split('\n');
  const voidTags = /^(?:area|base|br|col|embed|hr|img|input|link|meta|param|source|track|wbr)$/i;
  let indent = 0;
  const lines: string[] = [];

  for (const raw of tokens) {
    const line = raw.trim();
    if (!line) continue;
    const isClosing = /^<\//.test(line);
    if (isClosing) indent = Math.max(0, indent - 1);
    lines.push(`${'  '.repeat(Math.min(indent, 14))}${line}`);
    const openMatch = /^<([a-zA-Z0-9-]+)(?:\s|>)/.exec(line);
    if (
      openMatch &&
      !isClosing &&
      !line.endsWith('/>') &&
      !voidTags.test(openMatch[1]) &&
      !line.includes(`</${openMatch[1]}>`)
    ) {
      indent++;
    }
  }
  return lines.join('\n');
}

export function beautifyAssetContent(content: string, kind: AssetKind): string {
  if (!content) return '';
  if (content.length > MAX_FORMAT_BYTES) {
    return `${content.slice(0, MAX_FORMAT_BYTES)}\n\n/* [LensAudit: truncated for beautifier preview — original file preserved] */`;
  }
  if (kind === 'json' || kind === 'sourcemap' || kind === 'har') {
    return formatJson(content);
  }
  if (kind === 'html' || kind === 'xml') {
    return formatHtml(content);
  }
  if (kind === 'javascript' || kind === 'css' || kind === 'solidity') {
    return formatBraceLanguage(content);
  }
  return content;
}
