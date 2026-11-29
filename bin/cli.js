#!/usr/bin/env node
import fs from 'node:fs';
import {
  PII_CATEGORIES,
  detectRegionalIds,
  redactPiiText,
  redactStructuredDataPii,
} from '../dist/index.js';

function printHelp() {
  process.stdout.write(`pii-scrub - Reversible zero-dependency PII redactor for text, logs, CSV, and JSON

Usage:
  pii-scrub <file> [options]
  cat prompt.txt | pii-scrub --stdin [options]

Options:
  --stdin                 Read input from standard input
  --style token|redacted  Masking style (default: token)
  --format text|json|csv  Structured or plain-text mode (default: text)
  --categories LIST       Comma-separated subset of: ${PII_CATEGORIES.join(',')}
  --regional              Also detect regional national IDs (FR_NIR, UK_NINO, ES_DNI, DE_STEUER_ID, CA_SIN)
  --json                  Output JSON report including tokenMap, countsByCategory, and optional regionalMatches
  -h, --help              Show this help message
`);
}

function getFlagValue(args, flag) {
  const idx = args.indexOf(flag);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : null;
}

const args = process.argv.slice(2);
if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
  printHelp();
  process.exit(0);
}

const input = args.includes('--stdin') || args.includes('-')
  ? fs.readFileSync(0, 'utf8')
  : (() => {
      const f = args.find((a, idx) => !a.startsWith('-') && args[idx - 1] !== '--style' && args[idx - 1] !== '--format' && args[idx - 1] !== '--categories');
      if (!f) {
        printHelp();
        process.exit(1);
      }
      return fs.readFileSync(f, 'utf8');
    })();

const maskStyle = getFlagValue(args, '--style') === 'redacted' ? 'redacted' : 'token';
const format = getFlagValue(args, '--format') || 'text';
if (format !== 'text' && format !== 'json' && format !== 'csv') {
  process.stderr.write(`Invalid --format value '${format}'. Expected text, json, or csv.\n`);
  process.exit(1);
}
const catsRaw = getFlagValue(args, '--categories');
const categories = catsRaw
  ? catsRaw.split(',').map((s) => s.trim().toUpperCase()).filter((s) => PII_CATEGORIES.includes(s))
  : [...PII_CATEGORIES];

const result = format === 'json' || format === 'csv'
  ? redactStructuredDataPii(input, format, { categories, maskStyle })
  : redactPiiText(input, { categories, maskStyle });

const regionalMatches = args.includes('--regional') ? detectRegionalIds(input) : undefined;

if (args.includes('--json')) {
  process.stdout.write(JSON.stringify({ ...result, ...(regionalMatches ? { regionalMatches } : {}) }, null, 2) + '\n');
} else {
  const text = 'redactedText' in result ? result.redactedText : result.redacted;
  process.stdout.write(text + (text.endsWith('\n') ? '' : '\n'));
}
