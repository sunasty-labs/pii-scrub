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
export declare function escapeCsvField(field: string | number | boolean): string;
export declare function escapeCsvField(field: string | number | boolean, delimiter: string): string;
/**
 * Serializes a 2-D matrix into an RFC 4180 CSV document using `delimiter`
 * (default `','`) and CRLF line terminators. Does NOT emit a trailing newline.
 */
export declare function toCsv(rows: readonly (readonly (string | number | boolean)[])[], delimiter?: string): string;
/**
 * Advances an RFC 4180 quote-aware scanner when encountering a `"` character.
 * Escaped `""` pairs keep `inQuotes` true and advance past the second quote.
 */
export declare function stepCsvQuoteState(content: string, index: number, inQuotes: boolean): {
    nextIndex: number;
    nextInQuotes: boolean;
};
/**
 * Picks the most plausible delimiter for a CSV sample by counting unquoted
 * occurrences in its first non-empty logical record. Defaults to `candidates[0]` (`','`).
 */
export declare function detectCsvDelimiter(sample: string, candidates?: readonly string[]): string;
/**
 * Parses an RFC 4180 CSV/TSV string into a 2-D matrix of cell strings.
 * Handles quoted delimiters, escaped `""` quotes, multiline quoted cells, and CRLF/LF/CR endings.
 */
export declare function parseCsv(text: string, options?: ParseCsvOptions): string[][];
/**
 * Serializes optional headers + data rows into Tab-Separated Values (TSV).
 * Pass `headers = []` to omit a header line.
 */
export declare function rowsToTsv(headers: readonly string[], rows: readonly (readonly unknown[])[], options?: RowsToTsvOptions): string;
/**
 * Serializes headers + rows into a GitHub-Flavored Markdown table.
 */
export declare function rowsToMarkdownTable(headers: readonly string[], rows: readonly (readonly unknown[])[]): string;
/**
 * Serializes headers + rows into newline-delimited JSON objects (JSONL / NDJSON).
 */
export declare function rowsToJsonLines(headers: readonly string[], rows: readonly (readonly unknown[])[]): string;
