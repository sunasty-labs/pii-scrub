# pii-scrub

[![npm version](https://img.shields.io/npm/v/pii-scrub.svg)](https://www.npmjs.com/package/pii-scrub)
[![JSR](https://jsr.io/badges/@sunasty/pii-redactor)](https://jsr.io/@sunasty/pii-redactor)
[![CI](https://github.com/sunasty-labs/pii-scrub/actions/workflows/ci.yml/badge.svg)](https://github.com/sunasty-labs/pii-scrub/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)

Zero-dependency TypeScript/ESM library and CLI for deterministic, reversible **PII (Personally Identifiable Information)** detection, tokenization, and **GDPR** redaction across plain text, JSON, CSV, and image bounding boxes.

- **Documentation**: [pii-scrub Reference](https://sunasty-docs.readthedocs.io/en/latest/packages/javascript-pii-scrub/)
- **Live Browser Demo**: [sunasty.com/pii-redactor/](https://sunasty.com/pii-redactor/) (runs locally without uploads)
- **Agent Skill (`agentskills.io`)**: `npx skills add sunasty-labs/skills --skill pii-scrub`

## Installation

```bash
# npm (Node.js / bundlers)
npm install pii-scrub

# JSR (@sunasty/pii-redactor for Deno / Bun / Node)
npx jsr add @sunasty/pii-redactor
deno add jsr:@sunasty/pii-redactor
```

## Programmatic Usage

```ts
import {
  redactPiiText,
  restorePiiTokens,
  redactStructuredDataPii,
  detectRegionalIds,
} from 'pii-scrub'; // or '@sunasty/pii-redactor' on JSR

const input = 'Send invoice to alice@example.com for IBAN FR76 3000 6000 0112 3456 7890 189.';
const { redactedText, tokenMap, countsByCategory } = redactPiiText(input, {
  customTerms: ['Acme Corp'],
});

console.log(redactedText);
// "Send invoice to [EMAIL_1] for IBAN [IBAN_1]."

const restored = restorePiiTokens('Confirmed [EMAIL_1] via [IBAN_1]', tokenMap);
console.log(restored, countsByCategory);

const csvClean = redactStructuredDataPii('name,email\nAlice,alice@example.com', 'csv', {
  sensitiveFields: ['name'],
});
console.log(csvClean.redacted);
console.log(detectRegionalIds('Steuer-ID: 86095742719', ['DE_STEUER_ID']));
```

## CLI Usage

```bash
npx pii-scrub prompt.txt
npx pii-scrub prompt.txt --style redacted --regional --json
npx pii-scrub data.csv --format csv --categories EMAIL,IBAN,CARD
npx pii-scrub --stdin < secret.txt > clean.txt
npx pii-scrub --stdin --format csv < records.csv > clean-records.csv
```

## Exported API

| Export | Description |
| :--- | :--- |
| `redactPiiText(text, options?)` | Replaces selected PII entities (`EMAIL`, `IBAN`, `CARD`, `IPV4`, `PHONE`, `SSN`) and literal `customTerms` with reversible numbered tokens (`[EMAIL_1]`, `[TERM_1]`) or `[REDACTED]`. Throws `RangeError` if payload exceeds `PII_MAX_TEXT_BYTES` (`10 MiB`). |
| `restorePiiTokens(text, tokenMap)` | Reverses tokenized placeholders (`EMAIL`, `IBAN`, `CARD`, `IPV4`, `PHONE`, `SSN`, `FIELD`, `TERM`) back to original values from `tokenMap`. |
| `redactStructuredDataPii(content, 'json' \| 'csv', options?)` | Scrubs JSON string leaves and CSV cells without breaking escaping or syntax. Supports `sensitiveFields?: readonly string[]` and returns `{ redacted, totalRedactions, tokenMap, entries, countsByCategory }`. |
| `detectRegionalIds(text, regions?)` | Checksum-validates `FR_NIR`, `UK_NINO`, `ES_DNI`, `DE_STEUER_ID`, and `CA_SIN`. |
| `isValidLuhn`, `isValidIbanMod97`, `isValidIpv4Address` | Payment card Luhn, ISO 13616 IBAN Mod-97, and strict IPv4 validators. |
| `validateEsDniNie`, `validateDeSteuerId`, `validateCaSin` | Regional tax/national identifier checksum validators. |
| `maskSensitiveString`, `maskIdValue`, `maskBoundingBox` | Partial string masking (`maskSensitiveString`, `maskIdValue`) and image bounding box clamping. |
| `PII_CATEGORIES`, `REGIONAL_ID_KINDS`, `PII_PATTERN_SOURCES`, `PII_MAX_TEXT_BYTES` | Built-in category lists, regex sources, and `10 MiB` byte limit constant. |

## When to Use `pii-scrub` vs Alternatives

| Option | Runtime & Dependencies | Reversible Prompt Tokens | Checksum Validators | Free-Text NER (Person Names) |
| :--- | :--- | :--- | :--- | :--- |
| **`pii-scrub`** | JS/TS/Deno/Browser, 0 deps | Built-in (`[EMAIL_1]`, `restorePiiTokens`) | Luhn, IBAN Mod-97, DE/ES/CA/UK/FR | Explicit `customTerms` only |
| Ad-hoc regex replacements | JS/Node | Custom code | Usually absent | No |
| Microsoft Presidio | Python + spaCy/NLP models | Custom anonymizers | Partial | Yes (ML NER) |

Use `pii-scrub` in browsers, Node.js CLIs, or edge workers when you need reversible tokenization and checksum-verified PII scrubbing with zero external binaries. Use Presidio when statistical ML named-entity recognition for arbitrary free-text names and addresses is required.

## Scope and Limitations

- **Deterministic patterns & checksums**: Does not run ML named-entity recognition; free-text person names or custom secrets require `customTerms?: readonly string[]`.
- **In-memory only**: Token maps remain strictly in memory with zero network calls or persistence.

## Security & Governance

- Zero network calls, telemetry, or lifecycle install scripts.
- Governed by [Sunasty Labs Contributing Guidelines](https://github.com/sunasty-labs/.github/blob/main/CONTRIBUTING.md) and [Security Policy](https://github.com/sunasty-labs/.github/blob/main/SECURITY.md).
- Licensed under the [MIT License](./LICENSE).
