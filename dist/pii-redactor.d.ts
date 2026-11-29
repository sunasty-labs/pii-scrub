/**
 * pii-redactor.ts — Local PII (Personally Identifiable Information) Sanitizer &
 * Reversible Tokenization Engine for AI Prompts, Logs, CSV, and JSON.
 *
 * Detects and replaces sensitive entities with deterministic numbered tokens:
 *   - `[EMAIL_1]`, `[IBAN_1]`, `[CARD_1]`, `[IPV4_1]`, `[PHONE_1]`, `[SSN_1]`
 *
 * NO side effects, NO browser dependencies -> 100% unit-testable.
 */
import { isValidIbanMod97, isValidIpv4Address, isValidLuhn, validateCaSin, validateDeSteuerId, validateEsDniNie } from './internal/pii-patterns.js';
export { isValidIbanMod97, isValidIpv4Address, isValidLuhn, validateCaSin, validateDeSteuerId, validateEsDniNie, };
/** Supported built-in personally identifiable information categories. */
export type PiiCategory = 'EMAIL' | 'IBAN' | 'CARD' | 'IPV4' | 'PHONE' | 'SSN';
/** Ordered list of all built-in PII detection categories. */
export declare const PII_CATEGORIES: readonly PiiCategory[];
/** Masking output mode: reversible numbered tokens or fixed `[REDACTED]` markers. */
export type PiiMaskStyle = 'token' | 'redacted';
/** Maximum text payload size accepted in-browser (10 MB). */
export declare const PII_MAX_TEXT_BYTES: number;
/** Configuration options for text and structured PII redaction. */
export interface PiiRedactionOptions {
    /** Which PII categories to detect. Defaults to all `PII_CATEGORIES`. */
    categories?: readonly PiiCategory[];
    /** Replacement format: numbered reversible '[EMAIL_1]' tokens (default) or '[REDACTED]'. */
    maskStyle?: PiiMaskStyle;
    /** Optional custom literal terms/names to redact alongside built-in PII rules. */
    customTerms?: readonly string[];
}
/** Deduplicated token audit entry recorded during a redaction session. */
export interface PiiTokenEntry {
    token: string;
    category: PiiCategory;
    original: string;
    count: number;
}
/** Output returned by {@link redactPiiText}. */
export interface PiiRedactionResult {
    redactedText: string;
    tokenMap: Record<string, string>;
    entries: PiiTokenEntry[];
    totalRedactions: number;
    countsByCategory: Record<PiiCategory, number>;
}
/** Supported checksum-validated regional government identifier kinds. */
export type RegionalIdKind = 'FR_NIR' | 'UK_NINO' | 'ES_DNI' | 'DE_STEUER_ID' | 'CA_SIN';
/** Ordered list of all supported regional government identifier kinds. */
export declare const REGIONAL_ID_KINDS: readonly RegionalIdKind[];
/** Regional identifier detection match with partially masked display form and offsets. */
export interface RegionalIdMatch {
    kind: RegionalIdKind;
    match: string;
    masked: string;
    start: number;
    end: number;
}
/** Masks an identifier string leaving only the trailing 3 characters visible. */
export declare function maskIdValue(val: string): string;
/**
 * Scans `text` for PII across the enabled `categories` and replaces matches with
 * consistent numbered tokens (`[EMAIL_1]`, `[IBAN_1]`, etc.) or `[REDACTED]`.
 */
export declare function redactPiiText(text: string, options?: PiiRedactionOptions): PiiRedactionResult;
/**
 * Restores numbered PII tokens (`[EMAIL_1]`, `[IBAN_1]`, `[FIELD_1]`, `[TERM_1]`, etc.) in `text`
 * back to their original cleartext values using `tokenMap`.
 */
export declare function restorePiiTokens(text: string, tokenMap: Readonly<Record<string, string>>): string;
/**
 * Detects regional personal identification numbers:
 * - French NIR / INSEE (13 or 15 digits)
 * - UK National Insurance Number (NINO)
 * - Spanish DNI / NIE (with modulo-23 letter check)
 * - German Steuer-Identifikationsnummer (11 digits)
 * - Canadian Social Insurance Number (SIN, Luhn validated)
 */
export declare function detectRegionalIds(text: string, regions?: readonly RegionalIdKind[]): RegionalIdMatch[];
/** Output returned by {@link redactStructuredDataPii}. */
export interface StructuredPiiResult {
    redacted: string;
    totalRedactions: number;
    tokenMap: Record<string, string>;
    entries: PiiTokenEntry[];
    countsByCategory: Record<PiiCategory, number>;
}
/**
 * Redacts structured JSON or CSV data at field-level or cell-level while
 * maintaining a single deduplicated token map across the entire document.
 */
export declare function redactStructuredDataPii(content: string, format: 'json' | 'csv', options?: PiiRedactionOptions & {
    sensitiveFields?: readonly string[];
}): StructuredPiiResult;
/** Rectangular region coordinates inside an image or page. */
export interface BoundingBox {
    x: number;
    y: number;
    width: number;
    height: number;
}
/** Clamped rectangular coordinates annotated with whether any bound was adjusted. */
export interface ClampedBoundingBox extends BoundingBox {
    clamped: boolean;
}
/**
 * Clamps and normalizes a redaction bounding box within image / document dimensions.
 */
export declare function maskBoundingBox(box: BoundingBox, imageWidth: number, imageHeight: number): ClampedBoundingBox;
