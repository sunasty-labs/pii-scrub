/**
 * pii-patterns.ts — Pure PII checksum validators, canonical detection regex
 * sources, and sensitive value masking shared across redaction tools.
 *
 * Zero DOM dependencies — 100% unit-tested in Node.
 */
/** Canonical regex source strings (instantiate fresh `new RegExp(src, flags)` per scan). */
export declare const PII_PATTERN_SOURCES: {
    readonly email: "\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,24}\\b";
    readonly iban: "\\b[A-Z]{2}\\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\\b";
    readonly card: "\\b\\d(?:[ -]?\\d){12,18}\\b";
    readonly ipv4: "\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b";
    readonly usSsn: "\\b(?!000|666|9\\d\\d)\\d{3}[-\\s](?!00)\\d{2}[-\\s](?!0000)\\d{4}\\b";
    readonly frNir: "\\b[12][ -]?\\d{2}[ -]?(?:0[1-9]|1[0-2])[ -]?(?:\\d{2}|2[ABab])[ -]?\\d{3}[ -]?\\d{3}(?:[ -]?\\d{2})?\\b";
    readonly ukNino: "\\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\\s*\\d{2}\\s*\\d{2}\\s*\\d{2}\\s*[A-D]\\b";
    readonly esDniNie: "\\b(?:\\d{8}|[XYZ]\\d{7})[ -]?[A-Z]\\b";
    readonly caSin: "\\b\\d{3}[ -]?\\d{3}[ -]?\\d{3}\\b";
    readonly deSteuerId: "\\b[1-9]\\d{1}(?:\\s*\\d{3}){3}\\b|\\b[1-9]\\d{10}\\b";
};
/**
 * Validates a credit/debit card number using ISO/IEC 7812 Luhn (13–19 digits,
 * rejecting uniform repeated digits such as `0000...`).
 */
export declare function isValidLuhn(raw: string): boolean;
/** Validates an International Bank Account Number (IBAN) via ISO 13616 Mod-97. */
export declare function isValidIbanMod97(raw: string): boolean;
/** Validates a dotted-quad IPv4 address (`0..255` per octet, no leading zeros). */
export declare function isValidIpv4Address(raw: string): boolean;
/** Validates a Spanish DNI or NIE control letter (`mod 23`). */
export declare function validateEsDniNie(raw: string): boolean;
/** Validates a Canadian Social Insurance Number (9 digits, non-zero start, Luhn). */
export declare function validateCaSin(raw: string): boolean;
/**
 * Validates a German Steuer-Identifikationsnummer (11 digits, no leading zero)
 * using BZSt digit-multiplicity and ISO 7064 Mod 11,10 check digit rules.
 */
export declare function validateDeSteuerId(raw: string): boolean;
/**
 * Masks a sensitive string for preview, keeping at most `visibleTail` trailing
 * characters visible (defaulting to `4` for lengths >= 10 and `2` for 5..9).
 */
export declare function maskSensitiveString(raw: string, visibleTail?: number): string;
