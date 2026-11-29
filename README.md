# pii-scrub

[![npm version](https://img.shields.io/npm/v/pii-scrub.svg)](https://www.npmjs.com/package/pii-scrub)
[![CI](https://github.com/sunasty-labs/pii-scrub/actions/workflows/ci.yml/badge.svg)](https://github.com/sunasty-labs/pii-scrub/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)

Zero-dependency TypeScript/ESM library and CLI for deterministic, reversible **PII (Personally Identifiable Information)** detection, tokenization, and **GDPR** redaction across plain text, JSON, CSV, and image bounding boxes.

- **Documentation**: [Sunasty Labs Docs](https://sunasty-docs.readthedocs.io/en/latest/) (`pii-scrub`)
- **Live Browser Demo**: [sunasty.com/pii-redactor/](https://sunasty.com/pii-redactor/) (runs locally without uploads)
- **Agent Skill (`agentskills.io`)**: `npx skills add sunasty-labs/skills --skill pii-scrub`

## Installation

```bash
npm install pii-scrub
```

## Programmatic Usage

```ts
import {
  redactPiiText,
  restorePiiTokens,
  redactStructuredDataPii,
  detectRegionalIds,
} from 'pii-scrub';

const input = 'Send invoice to alice@example.com for IBAN FR76 3000 6000 0112 3456 7890 189.';
const { redactedText, tokenMap, countsByCategory } = redactPiiText(input);

console.log(redactedText);
// "Send invoice to [EMAIL_1] for IBAN [IBAN_1]."

const restored = restorePiiTokens('Confirmed [EMAIL_1] via [IBAN_1]', tokenMap);
console.log(restored, countsByCategory);

const csvClean = redactStructuredDataPii('name,email\nAlice,alice@example.com', 'csv');
console.log(csvClean.redactedContent);
console.log(detectRegionalIds('Steuer-ID: 12345678903', ['DE_STEUER_ID']));
```

## CLI Usage

```bash
npx pii-scrub prompt.txt
npx pii-scrub prompt.txt --style redacted --regional --json
npx pii-scrub data.csv --format csv --categories EMAIL,IBAN,CARD
pii-scrub < secret.txt > clean.txt
```

## Exported API

| Export | Description |
| :--- | :--- |
| `redactPiiText(text, options?)` | Replaces selected PII entities with `[EMAIL_N]`/`[IBAN_N]` tokens or `[REDACTED]` (`PII_MAX_TEXT_BYTES` guard). |
| `restorePiiTokens(text, tokenMap)` | Reverses tokenized placeholders back to original values from `tokenMap`. |
| `redactStructuredDataPii(content, 'json' \| 'csv', options?)` | Scrubs JSON string leaves and CSV cells without breaking escaping or syntax. |
| `detectRegionalIds(text, regions?)` | Checksum-validates `FR_NIR`, `UK_NINO`, `ES_DNI`, `DE_STEUER_ID`, and `CA_SIN`. |
| `isValidLuhn`, `isValidIbanMod97`, `isValidIpv4Address` | Payment card Luhn, ISO 13616 IBAN Mod-97, and strict IPv4 validators. |
| `validateEsDniNie`, `validateDeSteuerId`, `validateCaSin` | Regional tax/national identifier checksum validators. |
| `maskIdValue`, `maskBoundingBox`, `PII_CATEGORIES` | Partial identifier masking, canvas box clamping, and category constants. |

## Scope and Limitations

- **Deterministic patterns & checksums**: Does not run ML named-entity recognition; free-text person names or postal addresses require `customPatterns`.
- **In-memory only**: Token maps remain strictly in memory with zero network calls or persistence.

## Security & Governance

- Zero network calls, telemetry, or lifecycle install scripts.
- Governed by [Sunasty Labs Contributing Guidelines](https://github.com/sunasty-labs/.github/blob/main/CONTRIBUTING.md) and [Security Policy](https://github.com/sunasty-labs/.github/blob/main/SECURITY.md).
- Licensed under the [MIT License](./LICENSE).
