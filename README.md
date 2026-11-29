# pii-scrub

[![CI](https://github.com/sunasty-labs/pii-scrub/actions/workflows/ci.yml/badge.svg)](https://github.com/sunasty-labs/pii-scrub/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)

Zero-dependency reversible PII (Personally Identifiable Information) redactor and tokenizer for logs, LLM prompts, CSV, and JSON payloads.

> **Live zero-upload browser demo**: [sunasty.com/pii-redactor/](https://sunasty.com/pii-redactor/) (runs 100% locally in your browser).

## Features

- **Reversible deterministic tokens**: Replaces sensitive fields with numbered placeholders (`[EMAIL_1]`, `[IBAN_1]`, `[CARD_1]`, `[IPV4_1]`, `[PHONE_1]`, `[SSN_1]`, `[CUSTOM_1]`) and restores original values with `restorePiiTokens()`.
- **Strict checksum & format validators**:
  - `isValidLuhn()` for payment cards
  - `isValidIbanMod97()` for IBANs
  - `isValidIpv4Address()` (no leading-zero octets)
  - Regional national ID validators: French NIR (`FR_NIR`), UK NINO (`UK_NINO`), Spanish DNI/NIE (`ES_DNI`), German Steuer-ID (`DE_STEUER_ID`), Canadian SIN (`CA_SIN`).
- **Structured data awareness**: `redactStructuredDataPii()` scrubs CSV cells and JSON string leaves without breaking syntax or quoting.
- **Zero runtime dependencies**: Runs in Node.js 18+, Deno, Bun, Web Workers, and browsers.

## Installation

```bash
npm install pii-scrub
```

Or via JSR:

```bash
npx jsr add @sunasty/pii-redactor
```

## Programmatic Usage

```ts
import { redactPiiText, restorePiiTokens, detectRegionalIds } from 'pii-scrub';

const input = 'Send invoice to alice@example.com for IBAN FR76 3000 6000 0112 3456 7890 189.';
const { redactedText, tokenMap, countsByCategory } = redactPiiText(input);

console.log(redactedText);
// "Send invoice to [EMAIL_1] for IBAN [IBAN_1]."

const restored = restorePiiTokens('Confirmed [EMAIL_1] via [IBAN_1]', tokenMap);
console.log(restored, countsByCategory);
console.log(detectRegionalIds('ID: DE 12345678901'));
```

## CLI Usage

```bash
npx pii-scrub prompt.txt
npx pii-scrub prompt.txt --style redacted --regional --json
npx pii-scrub data.csv --format csv
cat prompt.txt | npx pii-scrub --stdin
```

## Security & Governance

- Runs 100% in memory with zero network calls or telemetry.
- Governed by [Sunasty Labs Contributing Guidelines](https://github.com/sunasty-labs/.github/blob/main/CONTRIBUTING.md) and [Security Policy](https://github.com/sunasty-labs/.github/blob/main/SECURITY.md).
- Licensed under the [MIT License](./LICENSE).
