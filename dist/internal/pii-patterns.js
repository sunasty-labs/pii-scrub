/**
 * pii-patterns.ts — Pure PII checksum validators, canonical detection regex
 * sources, and sensitive value masking shared across redaction tools.
 *
 * Zero DOM dependencies — 100% unit-tested in Node.
 */
/** Canonical regex source strings (instantiate fresh `new RegExp(src, flags)` per scan). */
export const PII_PATTERN_SOURCES = {
    email: '\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,24}\\b',
    iban: '\\b[A-Z]{2}\\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\\b',
    card: '\\b\\d(?:[ -]?\\d){12,18}\\b',
    ipv4: '\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b',
    usSsn: '\\b(?!000|666|9\\d\\d)\\d{3}[-\\s](?!00)\\d{2}[-\\s](?!0000)\\d{4}\\b',
    frNir: '\\b[12][ -]?\\d{2}[ -]?(?:0[1-9]|1[0-2])[ -]?(?:\\d{2}|2[ABab])[ -]?\\d{3}[ -]?\\d{3}(?:[ -]?\\d{2})?\\b',
    ukNino: '\\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\\s*\\d{2}\\s*\\d{2}\\s*\\d{2}\\s*[A-D]\\b',
    esDniNie: '\\b(?:\\d{8}|[XYZ]\\d{7})[ -]?[A-Z]\\b',
    caSin: '\\b\\d{3}[ -]?\\d{3}[ -]?\\d{3}\\b',
    deSteuerId: '\\b[1-9]\\d{1}(?:\\s*\\d{3}){3}\\b|\\b[1-9]\\d{10}\\b',
};
function computeLuhnChecksum(digits) {
    let sum = 0;
    let shouldDouble = false;
    for (let i = digits.length - 1; i >= 0; i -= 1) {
        let d = digits.charCodeAt(i) - 48;
        if (shouldDouble) {
            d *= 2;
            if (d > 9)
                d -= 9;
        }
        sum += d;
        shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
}
function validateLuhnPattern(raw, pattern, allowUniform = true) {
    const digits = raw.replace(/[ -]/g, '');
    if (!pattern.test(digits))
        return false;
    if (!allowUniform && /^(\d)\1+$/.test(digits))
        return false;
    return computeLuhnChecksum(digits);
}
/**
 * Validates a credit/debit card number using ISO/IEC 7812 Luhn (13–19 digits,
 * rejecting uniform repeated digits such as `0000...`).
 */
export function isValidLuhn(raw) {
    return validateLuhnPattern(raw, /^\d{13,19}$/, false);
}
/** Validates an International Bank Account Number (IBAN) via ISO 13616 Mod-97. */
export function isValidIbanMod97(raw) {
    const cleaned = raw.replace(/[\s-]/g, '').toUpperCase();
    if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(cleaned)) {
        return false;
    }
    const rearranged = cleaned.slice(4) + cleaned.slice(0, 4);
    let remainder = 0;
    for (let i = 0; i < rearranged.length; i += 1) {
        const code = rearranged.charCodeAt(i);
        if (code >= 48 && code <= 57) {
            remainder = (remainder * 10 + (code - 48)) % 97;
        }
        else {
            remainder = (remainder * 100 + (code - 55)) % 97;
        }
    }
    return remainder === 1;
}
/** Validates a dotted-quad IPv4 address (`0..255` per octet, no leading zeros). */
export function isValidIpv4Address(raw) {
    const parts = raw.split('.');
    if (parts.length !== 4)
        return false;
    for (const part of parts) {
        if (!/^(?:0|[1-9]\d{0,2})$/.test(part))
            return false;
        if (Number(part) > 255)
            return false;
    }
    return true;
}
const ES_DNI_LETTERS = 'TRWAGMYFPDXBNJZSQVHLCKE';
const ES_NIE_PREFIX = { X: '0', Y: '1', Z: '2' };
/** Validates a Spanish DNI or NIE control letter (`mod 23`). */
export function validateEsDniNie(raw) {
    const clean = raw.replace(/[\s-]/g, '').toUpperCase();
    if (!/^(?:\d{8}|[XYZ]\d{7})[A-Z]$/.test(clean))
        return false;
    const prefixDigit = ES_NIE_PREFIX[clean[0]];
    const digits = prefixDigit ? prefixDigit + clean.slice(1, 8) : clean.slice(0, 8);
    const expected = ES_DNI_LETTERS[parseInt(digits, 10) % 23];
    return clean.slice(-1) === expected;
}
/** Validates a Canadian Social Insurance Number (9 digits, non-zero start, Luhn). */
export function validateCaSin(raw) {
    return validateLuhnPattern(raw, /^[1-9]\d{8}$/);
}
function countSteuerDigitBuckets(first10) {
    const counts = new Uint8Array(10);
    for (let i = 0; i < 10; i += 1) {
        counts[first10.charCodeAt(i) - 48] += 1;
    }
    let zeros = 0;
    let twos = 0;
    let threes = 0;
    for (let d = 0; d < 10; d += 1) {
        const c = counts[d];
        if (c > 3)
            return { zeros, twos, threes, overflow: true };
        if (c === 0)
            zeros += 1;
        else if (c === 2)
            twos += 1;
        else if (c === 3)
            threes += 1;
    }
    return { zeros, twos, threes, overflow: false };
}
function hasValidSteuerMultiplicity(first10) {
    const { zeros, twos, threes, overflow } = countSteuerDigitBuckets(first10);
    if (overflow)
        return false;
    if (twos === 1 && threes === 0 && zeros === 1)
        return true;
    return twos === 0 && threes === 1 && zeros === 2 && !/(\d)\1\1/.test(first10);
}
function computeIso7064Mod1110CheckDigit(first10) {
    let product = 10;
    for (let i = 0; i < 10; i += 1) {
        let sum = (first10.charCodeAt(i) - 48 + product) % 10;
        if (sum === 0)
            sum = 10;
        product = (sum * 2) % 11;
    }
    return (11 - product) % 10;
}
/**
 * Validates a German Steuer-Identifikationsnummer (11 digits, no leading zero)
 * using BZSt digit-multiplicity and ISO 7064 Mod 11,10 check digit rules.
 */
export function validateDeSteuerId(raw) {
    const digits = raw.replace(/\s+/g, '');
    if (!/^[1-9]\d{10}$/.test(digits))
        return false;
    const first10 = digits.slice(0, 10);
    if (!hasValidSteuerMultiplicity(first10))
        return false;
    return digits.charCodeAt(10) - 48 === computeIso7064Mod1110CheckDigit(first10);
}
/**
 * Masks a sensitive string for preview, keeping at most `visibleTail` trailing
 * characters visible (defaulting to `4` for lengths >= 10 and `2` for 5..9).
 */
export function maskSensitiveString(raw, visibleTail) {
    const clean = raw.trim();
    if (clean.length <= 4) {
        return '*'.repeat(clean.length);
    }
    const tail = visibleTail ?? (clean.length >= 10 ? 4 : 2);
    const clampedTail = Math.max(0, Math.min(tail, clean.length - 1));
    return `${'*'.repeat(clean.length - clampedTail)}${clean.slice(clean.length - clampedTail)}`;
}
