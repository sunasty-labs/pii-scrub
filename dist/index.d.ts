/**
 * Zero-dependency reversible PII tokenizer and GDPR redactor for plain text,
 * JSON, CSV, regional national identifiers, and bounding boxes.
 *
 * @module
 */
export * from './pii-redactor.js';
export { PII_PATTERN_SOURCES, maskSensitiveString } from './internal/pii-patterns.js';
