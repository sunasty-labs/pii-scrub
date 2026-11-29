import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  PII_CATEGORIES,
  PII_MAX_TEXT_BYTES,
  PII_PATTERN_SOURCES,
  REGIONAL_ID_KINDS,
  detectRegionalIds,
  isValidIbanMod97,
  isValidIpv4Address,
  isValidLuhn,
  maskBoundingBox,
  maskIdValue,
  maskSensitiveString,
  redactPiiText,
  redactStructuredDataPii,
  restorePiiTokens,
  validateCaSin,
  validateDeSteuerId,
  validateEsDniNie,
} from '../dist/index.js';

test('exports categories, validators, and pattern helpers', () => {
  assert.deepEqual(PII_CATEGORIES, ['EMAIL', 'IBAN', 'CARD', 'IPV4', 'PHONE', 'SSN']);
  assert.deepEqual(REGIONAL_ID_KINDS, ['FR_NIR', 'UK_NINO', 'ES_DNI', 'DE_STEUER_ID', 'CA_SIN']);
  assert.equal(typeof PII_PATTERN_SOURCES.email, 'string');
  assert.equal(isValidLuhn('4532 0151 1283 0366'), true);
  assert.equal(isValidLuhn('4532 0151 1283 0367'), false);
  assert.equal(isValidIbanMod97('FR76 3000 6000 0112 3456 7890 189'), true);
  assert.equal(isValidIbanMod97('FR76 3000 6000 0112 3456 7890 100'), false);
  assert.equal(isValidIpv4Address('192.168.1.42'), true);
  assert.equal(isValidIpv4Address('999.1.1.1'), false);
  assert.equal(validateEsDniNie('12345678Z'), true);
  assert.equal(validateCaSin('130-692-544'), true);
  assert.equal(validateDeSteuerId('86095742719'), true);
  assert.equal(maskSensitiveString('SECRET1234', 4), '******1234');
  assert.equal(maskIdValue('AB123456C').endsWith('56C'), true);
});

test('redacts and restores reversible tokens cleanly', () => {
  const raw = 'User alice@example.com paid via FR76 3000 6000 0112 3456 7890 189 from 10.20.30.40';
  const res = redactPiiText(raw, { maskStyle: 'token' });
  assert.equal(res.redactedText.includes('[EMAIL_1]'), true);
  assert.equal(res.redactedText.includes('[IBAN_1]'), true);
  assert.equal(res.redactedText.includes('[IPV4_1]'), true);
  assert.equal(res.countsByCategory.EMAIL, 1);
  assert.equal(restorePiiTokens(res.redactedText, res.tokenMap), raw);
});

test('redacts structured JSON/CSV and clamps bounding boxes', () => {
  const jsonRes = redactStructuredDataPii(
    JSON.stringify({ email: 'bob@example.com', note: 'clear' }),
    'json',
  );
  assert.equal(JSON.parse(jsonRes.redacted).email, '[EMAIL_1]');

  const csvRes = redactStructuredDataPii('name,email\nAlice,alice@example.com', 'csv');
  assert.match(csvRes.redacted, /\[EMAIL_1\]/);

  const box = maskBoundingBox({ x: -10, y: 5, width: 200, height: 100 }, 150, 80);
  assert.deepEqual(box, { x: 0, y: 5, width: 150, height: 75, clamped: true });
  assert.ok(Array.isArray(detectRegionalIds('Tax ID 86095742719')));
});

test('CLI scrubs text from stdin in JSON mode', () => {
  const out = execFileSync(
    process.execPath,
    ['bin/cli.js', '--stdin', '--regional', '--json'],
    { input: 'Reach alice@example.com asap', encoding: 'utf8' },
  );
  const parsed = JSON.parse(out);
  assert.equal(parsed.redactedText, 'Reach [EMAIL_1] asap');
  assert.equal(parsed.countsByCategory.EMAIL, 1);
});

test('customTerms round-trip through restorePiiTokens and enforces PII_MAX_TEXT_BYTES', () => {
  const res = redactPiiText('Secret client Acme Corp signed NDA.', { customTerms: ['Acme Corp'] });
  assert.match(res.redactedText, /\[TERM_1\]/);
  assert.equal(restorePiiTokens(res.redactedText, res.tokenMap), 'Secret client Acme Corp signed NDA.');

  const oversized = 'a'.repeat(PII_MAX_TEXT_BYTES + 1);
  assert.throws(() => redactPiiText(oversized), RangeError);
  assert.throws(() => redactStructuredDataPii(oversized, 'csv'), RangeError);
});

test('CLI rejects invalid --format values', () => {
  assert.throws(
    () => execFileSync(process.execPath, ['bin/cli.js', '--stdin', '--format', 'xml'], {
      input: 'alice@example.com',
      encoding: 'utf8',
      stdio: 'pipe',
    }),
    (err) => err.status === 1 && /Invalid --format/.test(String(err.stderr)),
  );
});
