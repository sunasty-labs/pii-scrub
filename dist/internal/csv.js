/**
 * csv.ts — RFC 4180 CSV parser, delimiter detector, and tabular exporters
 * (CSV, TSV, Markdown Table, JSON Lines).
 *
 * Pure, zero browser or third-party dependency -> 100% unit-tested.
 */
export function escapeCsvField(field, delimiter) {
    const sep = typeof delimiter === 'string' && delimiter.length > 0 ? delimiter : ',';
    const str = String(field);
    if (str.includes('"') ||
        str.includes(sep) ||
        str.includes('\n') ||
        str.includes('\r')) {
        return `"${str.replace(/"/g, '""')}"`;
    }
    return str;
}
/**
 * Serializes a 2-D matrix into an RFC 4180 CSV document using `delimiter`
 * (default `','`) and CRLF line terminators. Does NOT emit a trailing newline.
 */
export function toCsv(rows, delimiter = ',') {
    return rows
        .map((row) => row.map((cell) => escapeCsvField(cell, delimiter)).join(delimiter))
        .join('\r\n');
}
/**
 * Advances an RFC 4180 quote-aware scanner when encountering a `"` character.
 * Escaped `""` pairs keep `inQuotes` true and advance past the second quote.
 */
export function stepCsvQuoteState(content, index, inQuotes) {
    if (inQuotes && content[index + 1] === '"') {
        return { nextIndex: index + 1, nextInQuotes: true };
    }
    return { nextIndex: index, nextInQuotes: !inQuotes };
}
function isNewlineChar(ch) {
    return ch === '\r' || ch === '\n';
}
function countDelimitersInFirstRecord(sample, candidateSet) {
    const counts = new Map();
    let inQuotes = false;
    let hasRecord = false;
    for (let i = 0; i < sample.length; i += 1) {
        const ch = sample[i];
        if (ch === '"') {
            const step = stepCsvQuoteState(sample, i, inQuotes);
            i = step.nextIndex;
            inQuotes = step.nextInQuotes;
            hasRecord = true;
            continue;
        }
        if (inQuotes)
            continue;
        if (isNewlineChar(ch)) {
            if (hasRecord)
                break;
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
export function detectCsvDelimiter(sample, candidates = [',', ';', '\t']) {
    const fallback = candidates[0] ?? ',';
    if (candidates.length === 0)
        return fallback;
    const counts = countDelimitersInFirstRecord(sample, new Set(candidates));
    let best = fallback;
    let bestCount = counts.get(fallback) ?? 0;
    for (let i = 1; i < candidates.length; i += 1) {
        const candidate = candidates[i];
        const count = counts.get(candidate) ?? 0;
        if (count > bestCount) {
            best = candidate;
            bestCount = count;
        }
    }
    return best;
}
function commitField(acc) {
    acc.row.push(acc.field);
    acc.field = '';
}
function commitRow(acc) {
    commitField(acc);
    acc.rows.push(acc.row);
    acc.row = [];
    acc.sawToken = false;
}
function stepQuotedCsvChar(text, index, acc) {
    const ch = text[index];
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
function stepUnquotedCsvChar(text, index, delimiter, acc) {
    const ch = text[index];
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
function isBlankCsvRow(row) {
    return row.length === 1 && row[0] === '';
}
function stripLeadingBom(text, stripBom) {
    return stripBom && text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}
function scanCsvRows(source, delimiter) {
    const acc = { rows: [], row: [], field: '', inQuotes: false, sawToken: false };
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
function trimTrailingBlankRows(rows) {
    while (rows.length > 0 && isBlankCsvRow(rows[rows.length - 1])) {
        rows.pop();
    }
    return rows;
}
/**
 * Parses an RFC 4180 CSV/TSV string into a 2-D matrix of cell strings.
 * Handles quoted delimiters, escaped `""` quotes, multiline quoted cells, and CRLF/LF/CR endings.
 */
export function parseCsv(text, options = {}) {
    const source = stripLeadingBom(text, options.stripBom ?? true);
    const rows = scanCsvRows(source, options.delimiter ?? ',');
    return options.trimEmptyTrailingRow === false ? rows : trimTrailingBlankRows(rows);
}
function sanitizeTsvCell(value, trim) {
    const clean = String(value ?? '').replace(/[\t\r\n]+/g, ' ');
    return trim ? clean.trim() : clean;
}
/**
 * Serializes optional headers + data rows into Tab-Separated Values (TSV).
 * Pass `headers = []` to omit a header line.
 */
export function rowsToTsv(headers, rows, options = {}) {
    const trim = options.trim ?? false;
    const dataLines = rows.map((row) => row.map((cell) => sanitizeTsvCell(cell, trim)).join('\t'));
    if (headers.length === 0)
        return dataLines.join('\n');
    const headerLine = headers.map((h) => sanitizeTsvCell(h, trim)).join('\t');
    return [headerLine, ...dataLines].join('\n');
}
function escapeMarkdownTableCell(value) {
    return String(value).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}
/**
 * Serializes headers + rows into a GitHub-Flavored Markdown table.
 */
export function rowsToMarkdownTable(headers, rows) {
    if (headers.length === 0)
        return '';
    const header = `| ${headers.map(escapeMarkdownTableCell).join(' | ')} |`;
    const divider = `| ${headers.map(() => '---').join(' | ')} |`;
    const body = rows.map((row) => `| ${headers.map((_, idx) => escapeMarkdownTableCell(row[idx] ?? '')).join(' | ')} |`);
    return [header, divider, ...body].join('\n');
}
/**
 * Serializes headers + rows into newline-delimited JSON objects (JSONL / NDJSON).
 */
export function rowsToJsonLines(headers, rows) {
    return rows
        .map((row) => {
        const obj = {};
        for (let i = 0; i < headers.length; i += 1) {
            const val = row[i];
            obj[headers[i]] = val === undefined ? null : val;
        }
        return JSON.stringify(obj);
    })
        .join('\n');
}
