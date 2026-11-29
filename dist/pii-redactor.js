/**
 * pii-redactor.ts — Local PII (Personally Identifiable Information) Sanitizer &
 * Reversible Tokenization Engine for AI Prompts, Logs, CSV, and JSON.
 *
 * Detects and replaces sensitive entities with deterministic numbered tokens:
 *   - `[EMAIL_1]`, `[IBAN_1]`, `[CARD_1]`, `[IPV4_1]`, `[PHONE_1]`, `[SSN_1]`
 *
 * NO side effects, NO browser dependencies -> 100% unit-testable.
 */
import { escapeCsvField, stepCsvQuoteState } from './internal/csv.js';
import { PII_PATTERN_SOURCES, isValidIbanMod97, isValidIpv4Address, isValidLuhn, maskSensitiveString, validateCaSin, validateDeSteuerId, validateEsDniNie, } from './internal/pii-patterns.js';
export { isValidIbanMod97, isValidIpv4Address, isValidLuhn, validateCaSin, validateDeSteuerId, validateEsDniNie, };
/** Ordered list of all built-in PII detection categories. */
export const PII_CATEGORIES = [
    'EMAIL',
    'IBAN',
    'CARD',
    'IPV4',
    'PHONE',
    'SSN',
];
/** Maximum text payload size accepted in-browser (10 MB). */
export const PII_MAX_TEXT_BYTES = 10 * 1024 * 1024;
function assertTextWithinMaxBytes(text) {
    if (new TextEncoder().encode(text).byteLength > PII_MAX_TEXT_BYTES) {
        throw new RangeError(`Input exceeds PII_MAX_TEXT_BYTES (${PII_MAX_TEXT_BYTES} bytes).`);
    }
}
/** Ordered list of all supported regional government identifier kinds. */
export const REGIONAL_ID_KINDS = [
    'FR_NIR',
    'UK_NINO',
    'ES_DNI',
    'DE_STEUER_ID',
    'CA_SIN',
];
/** Masks an identifier string leaving only the trailing 3 characters visible. */
export function maskIdValue(val) {
    return maskSensitiveString(val, 3);
}
function normalizePiiMatch(category, rawMatch) {
    if (category === 'EMAIL')
        return rawMatch.trim().toLowerCase();
    if (category === 'IPV4')
        return rawMatch.trim();
    return rawMatch.replace(/[\s.-]/g, '').toUpperCase();
}
const PII_RULES = [
    {
        category: 'IBAN',
        regex: new RegExp(PII_PATTERN_SOURCES.iban, 'gi'),
        validator: isValidIbanMod97,
    },
    {
        category: 'EMAIL',
        regex: new RegExp(PII_PATTERN_SOURCES.email, 'g'),
    },
    {
        category: 'SSN',
        regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
    },
    {
        category: 'SSN',
        regex: new RegExp(PII_PATTERN_SOURCES.frNir, 'gi'),
    },
    {
        category: 'SSN',
        regex: new RegExp(PII_PATTERN_SOURCES.ukNino, 'gi'),
    },
    {
        category: 'SSN',
        regex: new RegExp(PII_PATTERN_SOURCES.esDniNie, 'gi'),
        validator: validateEsDniNie,
    },
    {
        category: 'CARD',
        regex: new RegExp(PII_PATTERN_SOURCES.card, 'g'),
        validator: isValidLuhn,
    },
    {
        category: 'IPV4',
        regex: new RegExp(PII_PATTERN_SOURCES.ipv4, 'g'),
        validator: isValidIpv4Address,
    },
    {
        category: 'PHONE',
        regex: /(?:\+\d{1,3}[ -.]?\(?\d{1,4}\)?[ -.]?(?:\d{2,4}[ -.]?){2,4}\d{2,4}|\b0[1-9](?:[ -.]\d{2}){4}|\(\d{3}\)[ -.]?\d{3}[ -.]\d{4}|\b\d{3}[ -.]\d{3}[ -.]\d{4})\b/g,
    },
    {
        category: 'SSN',
        regex: new RegExp(PII_PATTERN_SOURCES.caSin, 'g'),
        validator: validateCaSin,
    },
    {
        category: 'SSN',
        regex: new RegExp(PII_PATTERN_SOURCES.deSteuerId, 'g'),
        validator: validateDeSteuerId,
    },
];
function emptyCategoryCounter() {
    return { EMAIL: 0, IBAN: 0, CARD: 0, IPV4: 0, PHONE: 0, SSN: 0 };
}
function compareCandidateSpans(a, b) {
    if (a.start !== b.start)
        return a.start - b.start;
    const lenDiff = b.end - b.start - (a.end - a.start);
    return lenDiff !== 0 ? lenDiff : a.ruleIndex - b.ruleIndex;
}
function escapeRegexLiteral(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
function collectCustomTermSpans(text, customTerms, baseRuleIndex) {
    const spans = [];
    for (let idx = 0; idx < customTerms.length; idx++) {
        const term = customTerms[idx].trim();
        if (!term)
            continue;
        const rx = new RegExp(escapeRegexLiteral(term), 'gi');
        for (let m = rx.exec(text); m !== null; m = rx.exec(text)) {
            spans.push({
                start: m.index,
                end: m.index + m[0].length,
                ruleIndex: baseRuleIndex + idx,
                category: 'SSN',
                match: m[0],
                isCustomTerm: true,
            });
        }
    }
    return spans;
}
function collectEnabledPiiSpans(text, enabled, customTerms) {
    const candidates = [];
    for (let ruleIndex = 0; ruleIndex < PII_RULES.length; ruleIndex++) {
        const rule = PII_RULES[ruleIndex];
        if (!enabled.has(rule.category))
            continue;
        const rx = new RegExp(rule.regex.source, rule.regex.flags);
        for (let m = rx.exec(text); m !== null; m = rx.exec(text)) {
            const value = m[0];
            if (!rule.validator || rule.validator(value)) {
                candidates.push({
                    start: m.index,
                    end: m.index + value.length,
                    ruleIndex,
                    category: rule.category,
                    match: value,
                });
            }
        }
    }
    if (customTerms.length > 0) {
        candidates.push(...collectCustomTermSpans(text, customTerms, PII_RULES.length));
    }
    candidates.sort(compareCandidateSpans);
    return candidates;
}
function replaceEnabledPiiRules(text, enabled, customTerms, onMatch) {
    const spans = collectEnabledPiiSpans(text, enabled, customTerms);
    if (spans.length === 0)
        return text;
    let out = '';
    let cursor = 0;
    for (const span of spans) {
        if (span.start < cursor)
            continue;
        out += text.slice(cursor, span.start) + onMatch(span);
        cursor = span.end;
    }
    return out + text.slice(cursor);
}
function registerSessionEntry(entryByNormalized, entries, tokenMap, key, tokenPrefix, seq, category, rawMatch) {
    const existing = entryByNormalized.get(key);
    if (existing) {
        existing.count += 1;
        return { entry: existing, created: false };
    }
    const token = `[${tokenPrefix}_${seq}]`;
    const entry = { token, category, original: rawMatch, count: 1 };
    entryByNormalized.set(key, entry);
    entries.push(entry);
    tokenMap[token] = rawMatch;
    return { entry, created: true };
}
function createPiiSession(options = {}) {
    const enabled = new Set(options.categories ?? PII_CATEGORIES);
    const customTerms = options.customTerms ?? [];
    const maskStyle = options.maskStyle ?? 'token';
    const countsByCategory = emptyCategoryCounter();
    const categorySeq = emptyCategoryCounter();
    const entryByNormalized = new Map();
    const entries = [];
    const tokenMap = {};
    let total = 0;
    let customTermSeq = 0;
    const formatToken = (token) => (maskStyle === 'redacted' ? '[REDACTED]' : token);
    const registerMatch = (span) => {
        total += 1;
        if (span.isCustomTerm) {
            const { entry, created } = registerSessionEntry(entryByNormalized, entries, tokenMap, `TERM:${span.match.trim().toLowerCase()}`, 'TERM', customTermSeq + 1, 'SSN', span.match);
            if (created)
                customTermSeq += 1;
            return formatToken(entry.token);
        }
        const { category, match: rawMatch } = span;
        countsByCategory[category] += 1;
        const { entry, created } = registerSessionEntry(entryByNormalized, entries, tokenMap, `${category}:${normalizePiiMatch(category, rawMatch)}`, category, categorySeq[category] + 1, category, rawMatch);
        if (created)
            categorySeq[category] += 1;
        return formatToken(entry.token);
    };
    const redactSensitiveField = (rawVal) => {
        total += 1;
        const token = `[FIELD_${total}]`;
        tokenMap[token] = rawVal;
        entries.push({ token, category: 'SSN', original: rawVal, count: 1 });
        return formatToken(token);
    };
    return {
        countsByCategory,
        entries,
        tokenMap,
        get totalRedactions() {
            return total;
        },
        redactText: (text) => replaceEnabledPiiRules(text, enabled, customTerms, registerMatch),
        redactSensitiveField,
    };
}
/**
 * Scans `text` for PII across the enabled `categories` and replaces matches with
 * consistent numbered tokens (`[EMAIL_1]`, `[IBAN_1]`, etc.) or `[REDACTED]`.
 */
export function redactPiiText(text, options = {}) {
    assertTextWithinMaxBytes(text);
    const session = createPiiSession(options);
    const redactedText = session.redactText(text);
    return {
        redactedText,
        tokenMap: session.tokenMap,
        entries: session.entries,
        totalRedactions: session.totalRedactions,
        countsByCategory: session.countsByCategory,
    };
}
/**
 * Restores numbered PII tokens (`[EMAIL_1]`, `[IBAN_1]`, `[FIELD_1]`, `[TERM_1]`, etc.) in `text`
 * back to their original cleartext values using `tokenMap`.
 */
export function restorePiiTokens(text, tokenMap) {
    return text.replace(/\[(?:EMAIL|IBAN|CARD|IPV4|PHONE|SSN|FIELD|TERM)_\d+\]/g, (token) => Object.prototype.hasOwnProperty.call(tokenMap, token) ? tokenMap[token] : token);
}
function scanRegionalIdRegex(text, regex, kind, matches, validator) {
    regex.lastIndex = 0;
    for (let m = regex.exec(text); m !== null; m = regex.exec(text)) {
        const value = m[0];
        if (!validator || validator(value)) {
            matches.push({
                kind,
                match: value,
                masked: maskIdValue(value),
                start: m.index,
                end: m.index + value.length,
            });
        }
    }
}
/**
 * Detects regional personal identification numbers:
 * - French NIR / INSEE (13 or 15 digits)
 * - UK National Insurance Number (NINO)
 * - Spanish DNI / NIE (with modulo-23 letter check)
 * - German Steuer-Identifikationsnummer (11 digits)
 * - Canadian Social Insurance Number (SIN, Luhn validated)
 */
export function detectRegionalIds(text, regions = REGIONAL_ID_KINDS) {
    if (!text)
        return [];
    const active = new Set(regions);
    const matches = [];
    if (active.has('FR_NIR')) {
        const frNir = /\b[12][ -]?\d{2}[ -]?(?:0[1-9]|1[0-2])[ -]?(?:\d{2}|2[ABab])[ -]?\d{3}[ -]?\d{3}(?:[ -]?\d{2})?\b/g;
        scanRegionalIdRegex(text, frNir, 'FR_NIR', matches);
    }
    if (active.has('UK_NINO')) {
        const ukNino = /\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\s*\d{2}\s*\d{2}\s*\d{2}\s*[A-D]\b/gi;
        scanRegionalIdRegex(text, ukNino, 'UK_NINO', matches);
    }
    if (active.has('ES_DNI')) {
        const esDni = /\b(?:\d{8}|[XYZ]\d{7})[ -]?[A-Z]\b/gi;
        scanRegionalIdRegex(text, esDni, 'ES_DNI', matches, validateEsDniNie);
    }
    if (active.has('DE_STEUER_ID')) {
        const deSteuer = /\b[1-9]\d{1}(?:\s*\d{3}){3}\b|\b[1-9]\d{10}\b/g;
        scanRegionalIdRegex(text, deSteuer, 'DE_STEUER_ID', matches, validateDeSteuerId);
    }
    if (active.has('CA_SIN')) {
        const caSin = /\b\d{3}[ -]?\d{3}[ -]?\d{3}\b/g;
        scanRegionalIdRegex(text, caSin, 'CA_SIN', matches, validateCaSin);
    }
    return matches.sort((a, b) => a.start - b.start);
}
function isFieldSensitive(key, sensitiveFields) {
    if (!key || !sensitiveFields || sensitiveFields.length === 0)
        return false;
    const lower = key.toLowerCase();
    return sensitiveFields.some((f) => f.toLowerCase() === lower);
}
function redactJsonValue(val, key, sensitiveFields, session) {
    if (typeof val === 'string') {
        return isFieldSensitive(key, sensitiveFields)
            ? session.redactSensitiveField(val)
            : session.redactText(val);
    }
    if (Array.isArray(val)) {
        return val.map((item) => redactJsonValue(item, key, sensitiveFields, session));
    }
    if (val !== null && typeof val === 'object') {
        const out = {};
        for (const [k, v] of Object.entries(val)) {
            out[k] = redactJsonValue(v, k, sensitiveFields, session);
        }
        return out;
    }
    return val;
}
function redactJsonPii(content, options) {
    try {
        const parsed = JSON.parse(content);
        const session = createPiiSession(options);
        const transformed = redactJsonValue(parsed, null, options?.sensitiveFields, session);
        return {
            redacted: JSON.stringify(transformed, null, 2),
            totalRedactions: session.totalRedactions,
            tokenMap: session.tokenMap,
            entries: session.entries,
            countsByCategory: session.countsByCategory,
        };
    }
    catch {
        const fallback = redactPiiText(content, options);
        return {
            redacted: fallback.redactedText,
            totalRedactions: fallback.totalRedactions,
            tokenMap: fallback.tokenMap,
            entries: fallback.entries,
            countsByCategory: fallback.countsByCategory,
        };
    }
}
function parseCsvLine(line) {
    const cells = [];
    let i = 0;
    while (i <= line.length) {
        if (i === line.length) {
            cells.push({ value: '', quoted: false });
            break;
        }
        if (line[i] === '"') {
            const parsed = readQuotedCsvCell(line, i + 1);
            cells.push({ value: parsed.value, quoted: true });
            if (parsed.nextIndex >= line.length)
                break;
            i = parsed.nextIndex + 1;
        }
        else {
            const comma = line.indexOf(',', i);
            if (comma === -1) {
                cells.push({ value: line.slice(i), quoted: false });
                break;
            }
            cells.push({ value: line.slice(i, comma), quoted: false });
            i = comma + 1;
        }
    }
    return cells;
}
function readQuotedCsvCell(line, start) {
    let out = '';
    let i = start;
    while (i < line.length) {
        const ch = line[i];
        if (ch === '"') {
            if (line[i + 1] === '"') {
                out += '"';
                i += 2;
                continue;
            }
            i++;
            const comma = line.indexOf(',', i);
            return { value: out, nextIndex: comma === -1 ? line.length : comma };
        }
        out += ch;
        i++;
    }
    return { value: out, nextIndex: line.length };
}
function formatCsvCell(value, forceQuote) {
    if (forceQuote) {
        return `"${value.replace(/"/g, '""')}"`;
    }
    return escapeCsvField(value);
}
function findSensitiveColumnIndices(headerLine, sensitiveFields) {
    const cols = new Set();
    if (!sensitiveFields || sensitiveFields.length === 0)
        return cols;
    const sensitiveLower = sensitiveFields.map((f) => f.toLowerCase());
    const headers = parseCsvLine(headerLine).map((c) => c.value.trim().toLowerCase());
    headers.forEach((h, idx) => {
        if (sensitiveLower.includes(h))
            cols.add(idx);
    });
    return cols;
}
function splitCsvRecords(content) {
    const records = [];
    let inQuotes = false;
    let start = 0;
    for (let i = 0; i < content.length; i++) {
        const ch = content[i];
        if (ch === '"') {
            const stepped = stepCsvQuoteState(content, i, inQuotes);
            i = stepped.nextIndex;
            inQuotes = stepped.nextInQuotes;
        }
        else if (!inQuotes && (ch === '\n' || ch === '\r')) {
            records.push(content.slice(start, i));
            if (ch === '\r' && content[i + 1] === '\n')
                i += 1;
            start = i + 1;
        }
    }
    records.push(content.slice(start));
    return records;
}
function redactCsvPii(content, options) {
    if (!content) {
        return {
            redacted: '',
            totalRedactions: 0,
            tokenMap: {},
            entries: [],
            countsByCategory: emptyCategoryCounter(),
        };
    }
    const lines = splitCsvRecords(content);
    const session = createPiiSession(options);
    const headerLine = lines[0];
    const sensitiveCols = findSensitiveColumnIndices(headerLine, options?.sensitiveFields);
    const outLines = [headerLine];
    for (let r = 1; r < lines.length; r++) {
        const line = lines[r];
        if (!line.trim()) {
            outLines.push(line);
            continue;
        }
        const cells = parseCsvLine(line);
        const newCells = cells.map((cell, colIdx) => {
            const trimmed = cell.value.trim();
            const redactedVal = sensitiveCols.has(colIdx) && trimmed
                ? session.redactSensitiveField(trimmed)
                : session.redactText(cell.value);
            return formatCsvCell(redactedVal, cell.quoted);
        });
        outLines.push(newCells.join(','));
    }
    return {
        redacted: outLines.join('\n'),
        totalRedactions: session.totalRedactions,
        tokenMap: session.tokenMap,
        entries: session.entries,
        countsByCategory: session.countsByCategory,
    };
}
/**
 * Redacts structured JSON or CSV data at field-level or cell-level while
 * maintaining a single deduplicated token map across the entire document.
 */
export function redactStructuredDataPii(content, format, options) {
    assertTextWithinMaxBytes(content);
    return format === 'json' ? redactJsonPii(content, options) : redactCsvPii(content, options);
}
function safeFiniteCoord(val, fallback) {
    return Number.isFinite(val) ? val : fallback;
}
/**
 * Clamps and normalizes a redaction bounding box within image / document dimensions.
 */
export function maskBoundingBox(box, imageWidth, imageHeight) {
    const safeW = Math.max(1, safeFiniteCoord(imageWidth, 1));
    const safeH = Math.max(1, safeFiniteCoord(imageHeight, 1));
    const rawX = safeFiniteCoord(box.x, 0);
    const rawY = safeFiniteCoord(box.y, 0);
    const rawW = safeFiniteCoord(box.width, 1);
    const rawH = safeFiniteCoord(box.height, 1);
    const minX = Math.max(0, Math.min(safeW - 1, rawX));
    const minY = Math.max(0, Math.min(safeH - 1, rawY));
    const width = Math.max(1, Math.min(safeW - minX, rawW));
    const height = Math.max(1, Math.min(safeH - minY, rawH));
    const clamped = minX !== box.x || minY !== box.y || width !== box.width || height !== box.height;
    return {
        x: minX,
        y: minY,
        width,
        height,
        clamped,
    };
}
