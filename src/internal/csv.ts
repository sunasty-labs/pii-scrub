/**
 * csv.ts — RFC 4180 CSV parser, delimiter detector, and tabular exporters
 * (CSV, TSV, Markdown Table, JSON Lines).
 *
 * Pure, zero browser or third-party dependency -> 100% unit-tested.
 */

export interface ParseCsvOptions {
  /** Field delimiter character (defaults to `','`). */
  readonly delimiter?: string;
  /** Strip a leading UTF-8 BOM (`\uFEFF`) if present (defaults to `true`). */
  readonly stripBom?: boolean;
  /** Drop trailing blank row(s) after a final newline (defaults to `true`). */
  readonly trimEmptyTrailingRow?: boolean;
}

export interface RowsToTsvOptions {
  /** Trim leading/trailing whitespace from each cell after stripping tabs/newlines. */
  readonly trim?: boolean;
}

/**
 * Escapes a single CSV field per RFC 4180 for the given `delimiter` (default `','`).
 * Returns the field unchanged when it needs no quoting.
 *
 * The 1-argument overload lets callers pass `row.map(escapeCsvField)` safely:
 * non-string `index` arguments supplied by `Array.prototype.map` fall back to `','`.
 */
export function escapeCsvField(field: string | number | boolean): string;
export function escapeCsvField(field: string | number | boolean, delimiter: string): string;
export function escapeCsvField(
  field: string | number | boolean,
  delimiter?: string,
): string {
  const sep = typeof delimiter === 'string' && delimiter.length > 0 ? delimiter : ',';
  const str = String(field);
  if (
    str.includes('"') ||
    str.includes(sep) ||
    str.includes('\n') ||
    str.includes('\r')
  ) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

/**
 * Serializes a 2-D matrix into an RFC 4180 CSV document using `delimiter`
 * (default `','`) and CRLF line terminators. Does NOT emit a trailing newline.
 */
export function toCsv(
  rows: readonly (readonly (string | number | boolean)[])[],
  delimiter = ',',
): string {
  return rows
    .map((row) => row.map((cell) => escapeCsvField(cell, delimiter)).join(delimiter))
    .join('\r\n');
}

/**
 * Advances an RFC 4180 quote-aware scanner when encountering a `"` character.
 * Escaped `""` pairs keep `inQuotes` true and advance past the second quote.
 */
export function stepCsvQuoteState(
  content: string,
  index: number,
  inQuotes: boolean,
): { nextIndex: number; nextInQuotes: boolean } {
  if (inQuotes && content[index + 1] === '"') {
    return { nextIndex: index + 1, nextInQuotes: true };
  }
  return { nextIndex: index, nextInQuotes: !inQuotes };
}

function isNewlineChar(ch: string): boolean {
  return ch === '\r' || ch === '\n';
}

function countDelimitersInFirstRecord(
  sample: string,
  candidateSet: ReadonlySet<string>,
): Map<string, number> {
  const counts = new Map<string, number>();
  let inQuotes = false;
  let hasRecord = false;

  for (let i = 0; i < sample.length; i += 1) {
    const ch = sample[i]!;
    if (ch === '"') {
      const step = stepCsvQuoteState(sample, i, inQuotes);
      i = step.nextIndex;
      inQuotes = step.nextInQuotes;
      hasRecord = true;
      continue;
    }
    if (inQuotes) continue;
    if (isNewlineChar(ch)) {
      if (hasRecord) break;
      continue;
    }
    hasRecord = true;
    if (candidateSet.has(ch)) {
      counts.set(ch, (counts.get(ch) ?? 0) + 1);
    }
  }
  return counts;
}

/**
 * Picks the most plausible delimiter for a CSV sample by counting unquoted
 * occurrences in its first non-empty logical record. Defaults to `candidates[0]` (`','`).
 */
export function detectCsvDelimiter(
  sample: string,
  candidates: readonly string[] = [',', ';', '\t'],
): string {
  const fallback = candidates[0] ?? ',';
  if (candidates.length === 0) return fallback;
  const counts = countDelimitersInFirstRecord(sample, new Set(candidates));
  let best = fallback;
  let bestCount = counts.get(fallback) ?? 0;
  for (let i = 1; i < candidates.length; i += 1) {
    const candidate = candidates[i]!;
    const count = counts.get(candidate) ?? 0;
    if (count > bestCount) {
      best = candidate;
      bestCount = count;
    }
  }
  return best;
}

interface CsvAccumulator {
  readonly rows: string[][];
  row: string[];
  field: string;
  inQuotes: boolean;
  sawToken: boolean;
}

function commitField(acc: CsvAccumulator): void {
  acc.row.push(acc.field);
  acc.field = '';
}

function commitRow(acc: CsvAccumulator): void {
  commitField(acc);
  acc.rows.push(acc.row);
  acc.row = [];
  acc.sawToken = false;
}

function stepQuotedCsvChar(text: string, index: number, acc: CsvAccumulator): number {
  const ch = text[index]!;
  if (ch === '"') {
    if (text[index + 1] === '"') {
      acc.field += '"';
      return index + 2;
    }
    acc.inQuotes = false;
    return index + 1;
  }
  acc.field += ch;
  return index + 1;
}

function stepUnquotedCsvChar(
  text: string,
  index: number,
  delimiter: string,
  acc: CsvAccumulator,
): number {
  const ch = text[index]!;
  if (ch === '"') {
    acc.inQuotes = true;
    acc.sawToken = true;
    return index + 1;
  }
  if (ch === delimiter) {
    commitField(acc);
    acc.sawToken = true;
    return index + 1;
  }
  if (isNewlineChar(ch)) {
    commitRow(acc);
    return ch === '\r' && text[index + 1] === '\n' ? index + 2 : index + 1;
  }
  acc.field += ch;
  acc.sawToken = true;
  return index + 1;
}

function isBlankCsvRow(row: readonly string[]): boolean {
  return row.length === 1 && row[0] === '';
}

function stripLeadingBom(text: string, stripBom: boolean): string {
  return stripBom && text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

function scanCsvRows(source: string, delimiter: string): string[][] {
  const acc: CsvAccumulator = { rows: [], row: [], field: '', inQuotes: false, sawToken: false };
  let i = 0;
  while (i < source.length) {
    i = acc.inQuotes
      ? stepQuotedCsvChar(source, i, acc)
      : stepUnquotedCsvChar(source, i, delimiter, acc);
  }
  if (acc.field.length > 0 || acc.sawToken || acc.row.length > 0) {
    commitRow(acc);
  }
  return acc.rows;
}

function trimTrailingBlankRows(rows: string[][]): string[][] {
  while (rows.length > 0 && isBlankCsvRow(rows[rows.length - 1]!)) {
    rows.pop();
  }
  return rows;
}

/**
 * Parses an RFC 4180 CSV/TSV string into a 2-D matrix of cell strings.
 * Handles quoted delimiters, escaped `""` quotes, multiline quoted cells, and CRLF/LF/CR endings.
 */
export function parseCsv(text: string, options: ParseCsvOptions = {}): string[][] {
  const source = stripLeadingBom(text, options.stripBom ?? true);
  const rows = scanCsvRows(source, options.delimiter ?? ',');
  return options.trimEmptyTrailingRow === false ? rows : trimTrailingBlankRows(rows);
}

function sanitizeTsvCell(value: unknown, trim: boolean): string {
  const clean = String(value ?? '').replace(/[\t\r\n]+/g, ' ');
  return trim ? clean.trim() : clean;
}

/**
 * Serializes optional headers + data rows into Tab-Separated Values (TSV).
 * Pass `headers = []` to omit a header line.
 */
export function rowsToTsv(
  headers: readonly string[],
  rows: readonly (readonly unknown[])[],
  options: RowsToTsvOptions = {},
): string {
  const trim = options.trim ?? false;
  const dataLines = rows.map((row) =>
    row.map((cell) => sanitizeTsvCell(cell, trim)).join('\t'),
  );
  if (headers.length === 0) return dataLines.join('\n');
  const headerLine = headers.map((h) => sanitizeTsvCell(h, trim)).join('\t');
  return [headerLine, ...dataLines].join('\n');
}

function escapeMarkdownTableCell(value: unknown): string {
  return String(value).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

/**
 * Serializes headers + rows into a GitHub-Flavored Markdown table.
 */
export function rowsToMarkdownTable(
  headers: readonly string[],
  rows: readonly (readonly unknown[])[],
): string {
  if (headers.length === 0) return '';
  const header = `| ${headers.map(escapeMarkdownTableCell).join(' | ')} |`;
  const divider = `| ${headers.map(() => '---').join(' | ')} |`;
  const body = rows.map(
    (row) => `| ${headers.map((_, idx) => escapeMarkdownTableCell(row[idx] ?? '')).join(' | ')} |`,
  );
  return [header, divider, ...body].join('\n');
}

/**
 * Serializes headers + rows into newline-delimited JSON objects (JSONL / NDJSON).
 */
export function rowsToJsonLines(
  headers: readonly string[],
  rows: readonly (readonly unknown[])[],
): string {
  return rows
    .map((row) => {
      const obj: Record<string, unknown> = {};
      for (let i = 0; i < headers.length; i += 1) {
        const val = row[i];
        obj[headers[i]!] = val === undefined ? null : val;
      }
      return JSON.stringify(obj);
    })
    .join('\n');
}
