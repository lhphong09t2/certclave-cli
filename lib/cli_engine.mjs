/**
 * Pure ESM CLI engine for @revclamp/certclave-cli (MIT Core).
 * Zero network imports, pure return-value I/O, bounded input <= 512 KiB,
 * strict PEM + DER private-key refusal (exit 2, zero key echo),
 * exact millisecond SC-081v3 evaluation, deterministic exit codes (0/1/2).
 */
import fs from 'node:fs';
import {
  MAX_INPUT_BYTES,
  MS_PER_DAY,
  containsPrivateKeyPem,
  escapeJavaString,
  escapeMarkdown,
  escapeXml,
  escapeXmlComment,
  hasSanExtensionPresent,
  inspectDerBytes,
  inspectPemBundle,
  isDerPrivateKey,
  sanitizeHostname,
} from './x509_der_parser.mjs';

export const CLI_VERSION = '1.0.1';

export const SC081_MILESTONES = Object.freeze({
  200: { targetDays: 200, effectiveDate: '2026-03-15', phase: 'Phase 1 (Active since 2026-03-15)' },
  100: { targetDays: 100, effectiveDate: '2027-03-15', phase: 'Phase 2 (Mandatory 2027-03-15)' },
  47: { targetDays: 47, effectiveDate: '2029-03-15', phase: 'Phase 3 (Mandatory 2029-03-15)' },
});

const PIN_FORMATS = new Set(['raw', 'okhttp', 'ios', 'android', 'json']);

export { containsPrivateKeyPem };

export function getHelpText() {
  return [
    `certclave v${CLI_VERSION} - Zero-egress X.509/CSR inspector, SC-081v3 gate, and SPKI pin generator`,
    '',
    'Usage:',
    '  certclave inspect <file|-> [--json | --markdown | --strict]',
    '  certclave check-sc081 <file|-> [--target 200|100|47] [--warn-days <n>] [--json | --markdown]',
    '  certclave pin <file|-> [--format raw|okhttp|ios|android|json]',
    '  certclave --help | --version',
    '',
    'Commands:',
    '  inspect       Decode PEM cert, multi-cert fullchain, binary DER, or PKCS#10 CSR.',
    '  check-sc081   Verify CA/B Forum Ballot SC-081v3 lifetime ceiling (default --target 100).',
    '  pin           Emit ready-to-paste SPKI SHA-256 pins (raw, OkHttp, iOS ATS, Android, JSON).',
    '',
    'Exit Codes:',
    '  0  Success / SC-081v3 gate PASS',
    '  1  Gate FAIL (SC-081v3 lifetime exceeded, expired, weak crypto, broken chain, or --strict)',
    '  2  CLI usage error, unreadable/oversized input (> 512 KiB), malformed DER/PEM, or private key refused',
    '',
  ].join('\n');
}

function readInputFromFile(filePath) {
  let stat;
  try {
    stat = fs.statSync(filePath);
  } catch (err) {
    return { ok: false, error: `Cannot read file "${filePath}": ${err?.code || err?.message}` };
  }
  if (!stat.isFile()) {
    return { ok: false, error: `Path "${filePath}" is not a regular file.` };
  }
  if (stat.size === 0) {
    return { ok: false, error: `File "${filePath}" is empty.` };
  }
  if (stat.size > MAX_INPUT_BYTES) {
    return {
      ok: false,
      error: `File "${filePath}" (${stat.size} bytes) exceeds maximum safe size (${MAX_INPUT_BYTES} bytes).`,
    };
  }
  const buf = fs.readFileSync(filePath);
  return { ok: true, bytes: new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength) };
}

async function parseInputBytes(bytes, nowDate) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
    return { ok: false, exitCode: 2, error: 'Input is empty.' };
  }
  if (bytes.byteLength > MAX_INPUT_BYTES) {
    return {
      ok: false,
      exitCode: 2,
      error: `Input (${bytes.byteLength} bytes) exceeds maximum safe size (${MAX_INPUT_BYTES} bytes).`,
    };
  }

  const textPreview = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  if (containsPrivateKeyPem(textPreview)) {
    return {
      ok: false,
      exitCode: 2,
      error: 'Private key material detected and refused. Never pass private keys to certclave.',
    };
  }
  if (!textPreview.includes('-----BEGIN ') && isDerPrivateKey(bytes)) {
    return {
      ok: false,
      exitCode: 2,
      error: 'Binary DER private key material detected and refused. Never pass private keys to certclave.',
    };
  }

  try {
    const res = textPreview.includes('-----BEGIN ')
      ? await inspectPemBundle(textPreview, { nowDate })
      : await inspectDerBytes(bytes, 'AUTO', { nowDate });
    if (!res.ok) {
      return { ok: false, exitCode: 2, error: res.error || 'Failed to decode X.509/CSR input.' };
    }
    return { ok: true, result: res };
  } catch (err) {
    if (err?.code === 'PRIVATE_KEY_REFUSED') {
      return {
        ok: false,
        exitCode: 2,
        error: 'Private key material detected and refused. Never pass private keys to certclave.',
      };
    }
    return {
      ok: false,
      exitCode: 2,
      error: `ASN.1 DER/PEM parse error: ${err?.message || String(err)}`,
    };
  }
}

function enrichItemPins(item) {
  const b64 = item.hashes.spkiPinBase64;
  return {
    ...item,
    hashes: {
      ...item.hashes,
      spkiPinRfc7469: `pin-sha256="${b64}"`,
      spkiPinOkHttp: `sha256/${b64}`,
    },
  };
}

function extractSafePrimaryDomain(item) {
  const hasSan = hasSanExtensionPresent(item);
  const dnsSan = (item.sans || []).find((s) => s.startsWith('DNS:'));
  const ipSan = (item.sans || []).find((s) => s.startsWith('IP:'));
  const raw = hasSan
    ? dnsSan
      ? dnsSan.slice(4)
      : ipSan
        ? ipSan.slice(3)
        : ''
    : item.subject?.cn || '';
  return sanitizeHostname(raw);
}

function getSerialIssueLabels(serialMeta) {
  if (!serialMeta) return [];
  const flags = [];
  if (serialMeta.isEmpty) flags.push('empty');
  if (serialMeta.isZero) flags.push('zero');
  if (serialMeta.isNegative) flags.push('negative');
  if (serialMeta.over20Octets) flags.push(`${serialMeta.byteLength} octets > 20`);
  if (serialMeta.nonMinimal) flags.push('non-minimal DER');
  return flags;
}

function formatInspectTerminal(result) {
  const lines = [];
  const critCount = result.findings.filter((f) => f.severity === 'critical').length;
  const warnCount = result.findings.filter((f) => f.severity === 'warning').length;
  lines.push(`CertClave Offline Inspection: ${result.items.length} object(s) | ${critCount} critical | ${warnCount} warning`);
  lines.push('');

  for (const rawItem of result.items) {
    const it = enrichItemPins(rawItem);
    const title = it.kind === 'CSR'
      ? `[CSR #${it.index + 1}] ${it.subject.cn || it.subject.dn || 'Unnamed'}`
      : `[CERT #${it.index + 1}] ${it.subject.cn || it.subject.dn || 'Unnamed'}`;
    lines.push(title);
    lines.push(`  Subject:      ${it.subject.dn || '(empty)'}`);
    if (it.issuer) lines.push(`  Issuer:       ${it.issuer.dn || '(empty)'}`);
    if (it.serialNumber || it.serialMeta?.isEmpty) {
      const serialFlags = getSerialIssueLabels(it.serialMeta);
      const serialText = it.serialNumber || '(empty)';
      lines.push(
        serialFlags.length
          ? `  Serial:       ${serialText} [INVALID: ${serialFlags.join(', ')}]`
          : `  Serial:       ${serialText}`
      );
    }
    if (it.validity) {
      const rem = it.validity.daysRemaining;
      const remLabel = rem < 0 ? `EXPIRED ${Math.abs(rem)}d ago` : `${rem}d remaining`;
      lines.push(`  Validity:     ${it.validity.notBeforeIso} -> ${it.validity.notAfterIso} (${it.validity.lifetimeDays}d; ${remLabel})`);
    }
    lines.push(`  Public Key:   ${it.publicKey.detail}`);
    lines.push(`  Signature:    ${it.signatureAlgorithm}`);
    lines.push(`  SANs:         ${it.sans.length ? it.sans.join(', ') : '(none)'}`);
    if (Array.isArray(it.unrecognizedCriticalExtensionOIDs) && it.unrecognizedCriticalExtensionOIDs.length) {
      lines.push(`  Unrec. Crit.: ${it.unrecognizedCriticalExtensionOIDs.join(', ')}`);
    }
    if (Array.isArray(it.malformedCriticalExtensionOIDs) && it.malformedCriticalExtensionOIDs.length) {
      lines.push(`  Bad Critical: ${it.malformedCriticalExtensionOIDs.join(', ')}`);
    }
    if (Array.isArray(it.duplicateExtensionOIDs) && it.duplicateExtensionOIDs.length) {
      lines.push(`  Dup. Exts:    ${it.duplicateExtensionOIDs.join(', ')}`);
    }
    if (it.basicConstraints.present) {
      const pl = it.basicConstraints.pathLenConstraint !== null ? `, pathlen:${it.basicConstraints.pathLenConstraint}` : '';
      lines.push(`  Constraints:  CA:${it.basicConstraints.isCa ? 'TRUE' : 'FALSE'}${pl}`);
    }
    if (it.subjectKeyIdentifier) lines.push(`  SKI:          ${it.subjectKeyIdentifier}`);
    if (it.authorityKeyIdentifier) lines.push(`  AKI:          ${it.authorityKeyIdentifier}`);
    lines.push(`  Cert SHA-256: ${it.hashes.sha256Fingerprint}`);
    lines.push(`  SPKI Base64:  ${it.hashes.spkiPinBase64}`);
    lines.push(`  SPKI Pin:     ${it.hashes.spkiPinRfc7469}  (${it.hashes.spkiPinOkHttp})`);
    lines.push('');
  }

  if (result.chainLinks.length > 0) {
    lines.push('Chain Links:');
    for (const l of result.chainLinks) {
      const status = l.ok ? 'OK' : 'BROKEN';
      const kid = l.keyIdMatch === null ? 'n/a' : l.keyIdMatch ? 'match' : 'mismatch';
      lines.push(`  #${l.fromIndex + 1} (${l.fromCn}) -> #${l.toIndex + 1} (${l.toCn}): ${status} (DN:${l.dnMatch ? 'match' : 'mismatch'}, AKI/SKI:${kid})`);
    }
    lines.push('');
  }

  lines.push('Diagnostics:');
  for (const f of result.findings) {
    lines.push(`  [${f.severity.toUpperCase()}] ${f.code} (${f.target}): ${f.message}`);
  }
  lines.push('');
  return lines.join('\n');
}

function formatInspectMarkdown(result) {
  const lines = ['# CertClave Offline X.509 / CSR Inspection', ''];
  const critCount = result.findings.filter((f) => f.severity === 'critical').length;
  const warnCount = result.findings.filter((f) => f.severity === 'warning').length;
  lines.push(`- **Objects Parsed:** ${result.items.length}`);
  lines.push(`- **Findings:** ${critCount} critical, ${warnCount} warning`);
  lines.push('');
  lines.push('| # | Kind | Subject CN | Public Key | Signature | Lifetime | SPKI Pin (RFC 7469) |');
  lines.push('|---:|---|---|---|---|---:|---|');
  for (const rawItem of result.items) {
    const it = enrichItemPins(rawItem);
    const life = it.validity ? `${it.validity.lifetimeDays}d` : 'n/a';
    lines.push(
      `| ${it.index + 1} | ${it.kind} | ${escapeMarkdown(it.subject.cn || '(unnamed)')} | ${escapeMarkdown(it.publicKey.detail)} | ${escapeMarkdown(it.signatureAlgorithmShort)} | ${life} | \`${it.hashes.spkiPinRfc7469}\` |`
    );
  }
  lines.push('');
  lines.push('## Details & Diagnostics');
  for (const rawItem of result.items) {
    const it = enrichItemPins(rawItem);
    const serialFlags = getSerialIssueLabels(it.serialMeta);
    const notes = [];
    if (serialFlags.length) notes.push(`Serial issues: ${escapeMarkdown(serialFlags.join(', '))}`);
    if (Array.isArray(it.unrecognizedCriticalExtensionOIDs) && it.unrecognizedCriticalExtensionOIDs.length) {
      notes.push(`Unrecognized critical: ${escapeMarkdown(it.unrecognizedCriticalExtensionOIDs.join(', '))}`);
    }
    if (Array.isArray(it.malformedCriticalExtensionOIDs) && it.malformedCriticalExtensionOIDs.length) {
      notes.push(`Malformed critical: ${escapeMarkdown(it.malformedCriticalExtensionOIDs.join(', '))}`);
    }
    if (Array.isArray(it.duplicateExtensionOIDs) && it.duplicateExtensionOIDs.length) {
      notes.push(`Duplicate exts: ${escapeMarkdown(it.duplicateExtensionOIDs.join(', '))}`);
    }
    const extraNote = notes.length ? `; ${notes.join('; ')}` : '';
    lines.push(
      `- **#${it.index + 1} ${escapeMarkdown(it.subject.cn || it.subject.dn)}**: SHA-256 \`${it.hashes.sha256Fingerprint}\`; SANs: ${it.sans.length ? escapeMarkdown(it.sans.join(', ')) : '(none)'}${extraNote}`
    );
  }
  for (const f of result.findings) {
    lines.push(
      `- **[${f.severity.toUpperCase()}] ${f.code}** (${escapeMarkdown(f.target)}): ${escapeMarkdown(f.message)}`
    );
  }
  lines.push('');
  return lines.join('\n');
}

function evaluateSc081(result, targetDays, warnDays, nowDate) {
  const milestone = SC081_MILESTONES[targetDays];
  const targetMs = targetDays * MS_PER_DAY;
  const certs = result.items.filter((it) => it.kind === 'CERTIFICATE');
  const failures = [];
  const warnings = [];
  const certRows = [];

  for (let idx = 0; idx < certs.length; idx += 1) {
    const cert = certs[idx];
    const isLeafPos = certs.length === 1 || idx === 0;
    const isCa = cert.basicConstraints.isCa;
    const lacksCertSign = cert.keyUsage.length > 0 && !cert.keyUsage.includes('keyCertSign');
    const isLeafCaMisuse =
      isLeafPos && isCa && (certs.length > 1 || lacksCertSign || cert.extKeyUsage.includes('serverAuth'));
    const isLeaf = !isCa || isLeafCaMisuse;
    const role = isLeaf ? 'Leaf' : cert.selfSigned ? 'Root CA' : 'Intermediate CA';
    const label = `Cert #${cert.index + 1} (${cert.subject.cn || 'Unnamed'})`;
    const certFailures = [];
    const certWarnings = [];

    const rawLifetimeMs = cert.validity.notAfterMs - cert.validity.notBeforeMs;
    if (Number.isNaN(rawLifetimeMs) || rawLifetimeMs < 0) {
      certFailures.push('INVALID_VALIDITY_RANGE (notAfter precedes notBefore)');
    } else if (nowDate.getTime() > cert.validity.notAfterMs) {
      certFailures.push(`EXPIRED (${Math.abs(cert.validity.daysRemaining)}d ago on ${cert.validity.notAfterIso})`);
    } else if (nowDate.getTime() < cert.validity.notBeforeMs) {
      certFailures.push(`NOT_YET_VALID (starts ${cert.validity.notBeforeIso})`);
    } else if (cert.validity.daysRemaining <= warnDays) {
      certWarnings.push(`EXPIRING_SOON (${cert.validity.daysRemaining}d remaining <= ${warnDays}d warn threshold)`);
    }

    // Exact raw millisecond ceiling comparison (prevents rounding bypass e.g. 100d + 1h)
    if (isLeaf && Number.isFinite(rawLifetimeMs) && rawLifetimeMs >= 0 && rawLifetimeMs > targetMs) {
      const exactDays = (rawLifetimeMs / MS_PER_DAY).toFixed(2);
      certFailures.push(
        `SC081_LIFETIME_EXCEEDED (${exactDays}d > ${targetDays}d SC-081v3 target)`
      );
    }
    if (cert.signatureWeak) {
      certFailures.push(`WEAK_SIGNATURE (${cert.signatureAlgorithm})`);
    }
    if (cert.publicKey.algorithm === 'RSA' && cert.publicKey.keyBits && cert.publicKey.keyBits < 2048) {
      certFailures.push(`WEAK_RSA_KEY (${cert.publicKey.keyBits}-bit < 2048-bit)`);
    }
    if (isLeafCaMisuse) {
      certFailures.push('CA_LEAF_MISUSE (CA:TRUE on end-entity certificate)');
    }
    if (isLeaf && cert.sans.length === 0) {
      certWarnings.push('MISSING_SAN (no subjectAltName entries)');
    }

    for (const msg of certFailures) failures.push({ target: label, message: msg });
    for (const msg of certWarnings) warnings.push({ target: label, message: msg });

    certRows.push({
      index: cert.index + 1,
      subjectCn: cert.subject.cn || '(unnamed)',
      role,
      lifetimeMs: rawLifetimeMs,
      lifetimeDays: cert.validity.lifetimeDays,
      targetDays: isLeaf ? targetDays : null,
      daysRemaining: cert.validity.daysRemaining,
      publicKey: cert.publicKey.detail,
      signature: cert.signatureAlgorithmShort,
      spkiPinBase64: cert.hashes.spkiPinBase64,
      status: certFailures.length > 0 ? 'FAIL' : certWarnings.length > 0 ? 'WARN' : 'PASS',
    });
  }

  for (const f of result.findings) {
    if (
      f.code === 'MISORDERED_CHAIN' ||
      f.code === 'BROKEN_CHAIN_LINK' ||
      f.code === 'DUPLICATE_EXTENSION_OID' ||
      f.code === 'MALFORMED_CRITICAL_EXTENSION' ||
      (f.code === 'INVALID_SERIAL_NUMBER' && f.severity === 'critical')
    ) {
      failures.push({ target: f.target, message: `${f.code}: ${f.message}` });
    } else if (
      f.code === 'UNRECOGNIZED_CRITICAL_EXTENSION' ||
      (f.code === 'INVALID_SERIAL_NUMBER' && f.severity === 'warning')
    ) {
      warnings.push({ target: f.target, message: `${f.code}: ${f.message}` });
    }
  }

  const passed = failures.length === 0;
  return {
    standard: 'CA/B Forum Ballot SC-081v3',
    targetDays,
    effectiveDate: milestone.effectiveDate,
    phase: milestone.phase,
    warnDays,
    evaluatedAt: nowDate.toISOString(),
    passed,
    exitCode: passed ? 0 : 1,
    certificates: certRows,
    failures,
    warnings,
  };
}

function formatSc081Terminal(report) {
  const lines = [
    `SC-081v3 Readiness Gate: ${report.passed ? 'PASS' : 'FAIL'}`,
    `Target:     <= ${report.targetDays} days (${report.phase})`,
    `Warn Window: <= ${report.warnDays} days remaining`,
    `Evaluated:  ${report.evaluatedAt}`,
    '',
  ];
  for (const c of report.certificates) {
    const tgt = c.targetDays !== null ? `/${c.targetDays}d` : ' (CA)';
    lines.push(
      `  [${c.status}] #${c.index} ${c.subjectCn} (${c.role}) | lifetime=${c.lifetimeDays}d${tgt} | remaining=${c.daysRemaining}d | ${c.publicKey} / ${c.signature}`
    );
  }
  if (report.failures.length > 0) {
    lines.push('');
    lines.push('Failures:');
    for (const f of report.failures) lines.push(`  - [FAIL] ${f.target}: ${f.message}`);
  }
  if (report.warnings.length > 0) {
    lines.push('');
    lines.push('Warnings:');
    for (const w of report.warnings) lines.push(`  - [WARN] ${w.target}: ${w.message}`);
  }
  lines.push('');
  return lines.join('\n');
}

function formatSc081Markdown(report) {
  const lines = [
    `## CertClave SC-081v3 Readiness Gate: ${report.passed ? 'PASS' : 'FAIL'}`,
    '',
    `- **Standard:** ${report.standard}`,
    `- **Target Ceiling:** \`<= ${report.targetDays} days\` (${report.phase})`,
    `- **Expiry Warning Window:** \`<= ${report.warnDays} days\``,
    `- **Evaluated At:** \`${report.evaluatedAt}\``,
    '',
    '| # | Certificate | Role | Lifetime | Limit | Days Remaining | Key / Sig | Status |',
    '|---:|---|---|---:|---:|---:|---|---|',
  ];
  for (const c of report.certificates) {
    const limit = c.targetDays !== null ? `${c.targetDays}d` : 'CA (exempt)';
    lines.push(
      `| ${c.index} | \`${escapeMarkdown(c.subjectCn)}\` | ${c.role} | ${c.lifetimeDays}d | ${limit} | ${c.daysRemaining}d | ${escapeMarkdown(c.publicKey)} / ${escapeMarkdown(c.signature)} | **${c.status}** |`
    );
  }
  if (report.failures.length > 0) {
    lines.push('');
    lines.push('### Failures');
    for (const f of report.failures) {
      lines.push(`- **${escapeMarkdown(f.target)}:** ${escapeMarkdown(f.message)}`);
    }
  }
  if (report.warnings.length > 0) {
    lines.push('');
    lines.push('### Warnings');
    for (const w of report.warnings) {
      lines.push(`- **${escapeMarkdown(w.target)}:** ${escapeMarkdown(w.message)}`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

function formatPins(result, format) {
  const entries = result.items.map((raw) => {
    const it = enrichItemPins(raw);
    return {
      index: it.index + 1,
      kind: it.kind,
      subjectCn: it.subject.cn || '(unnamed)',
      domain: extractSafePrimaryDomain(it),
      spkiSha256Base64: it.hashes.spkiPinBase64,
      rawPin: it.hashes.spkiPinOkHttp,
      rfc7469Pin: it.hashes.spkiPinRfc7469,
      curlPin: it.hashes.spkiPin,
    };
  });

  if (format === 'raw') {
    return entries.map((e) => e.rawPin).join('\n') + '\n';
  }
  if (format === 'json') {
    return JSON.stringify(entries, null, 2) + '\n';
  }
  const primaryDomain = entries[0]?.domain || 'example.com';
  if (format === 'okhttp') {
    const javaDomain = escapeJavaString(primaryDomain);
    const adds = entries
      .map((e) => {
        const cleanComment = String(e.subjectCn)
          .replace(/(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])/g, '')
          .replace(/[\u0000-\u001F\u007F-\u009F\u2028\u2029\uFFFE\uFFFF]+/g, ' ')
          .trim();
        return `    .add("${javaDomain}", "${escapeJavaString(e.rawPin)}") // #${e.index} ${cleanComment}`;
      })
      .join('\n');
    return [
      'CertificatePinner pinner = new CertificatePinner.Builder()',
      adds,
      '    .build();',
      '',
    ].join('\n');
  }
  if (format === 'android') {
    const xmlDomain = escapeXml(primaryDomain);
    const pins = entries
      .map(
        (e) =>
          `      <!-- #${e.index} ${escapeXmlComment(e.subjectCn)} -->\n      <pin digest="SHA-256">${escapeXml(e.spkiSha256Base64)}</pin>`
      )
      .join('\n');
    return [
      '<network-security-config>',
      '  <domain-config>',
      `    <domain includeSubdomains="true">${xmlDomain}</domain>`,
      '    <pin-set>',
      pins,
      '    </pin-set>',
      '  </domain-config>',
      '</network-security-config>',
      '',
    ].join('\n');
  }
  if (format === 'ios') {
    const xmlDomain = escapeXml(primaryDomain);
    const identities = entries
      .map(
        (e) =>
          [
            `          <!-- #${e.index} ${escapeXmlComment(e.subjectCn)} -->`,
            '          <dict>',
            '            <key>SPKI-SHA256-BASE64</key>',
            `            <string>${escapeXml(e.spkiSha256Base64)}</string>`,
            '          </dict>',
          ].join('\n')
      )
      .join('\n');
    return [
      '<key>NSAppTransportSecurity</key>',
      '<dict>',
      '  <key>NSPinnedDomains</key>',
      '  <dict>',
      `    <key>${xmlDomain}</key>`,
      '    <dict>',
      '      <key>NSIncludesSubdomains</key>',
      '      <true/>',
      '      <key>NSPinnedLeafIdentities</key>',
      '      <array>',
      identities,
      '      </array>',
      '    </dict>',
      '  </dict>',
      '</dict>',
      '',
    ].join('\n');
  }
  return '';
}

function parseFlagValue(args, idx, flagName) {
  const next = args[idx + 1];
  if (next === undefined || next.startsWith('--')) {
    return { ok: false, error: `Missing value for ${flagName}.` };
  }
  return { ok: true, value: next };
}

/**
 * Pure CLI dispatcher. Never terminates the process or writes to stdio directly.
 * @param {string[]} argv CLI arguments after executable name
 * @param {{ stdinBytes?: Uint8Array | null, nowDate?: Date }} [io]
 * @returns {Promise<{ exitCode: number, stdout: string, stderr: string }>}
 */
export async function runCli(argv, io = {}) {
  const args = Array.isArray(argv) ? argv : [];
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    return { exitCode: 0, stdout: getHelpText(), stderr: '' };
  }
  if (args.includes('--version') || args.includes('-V')) {
    return { exitCode: 0, stdout: `${CLI_VERSION}\n`, stderr: '' };
  }

  const cmd = args[0];
  const rest = args.slice(1);
  if (!['inspect', 'check-sc081', 'pin'].includes(cmd)) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `Unknown command "${cmd}". Run "certclave --help" for usage.\n`,
    };
  }

  let target = null;
  let jsonOut = false;
  let mdOut = false;
  let strict = false;
  let scTarget = 100;
  let warnDays = 30;
  let pinFormat = 'raw';
  let nowDate = io.nowDate instanceof Date ? io.nowDate : new Date();

  for (let i = 0; i < rest.length; i += 1) {
    const a = rest[i];
    if (a === '--json') {
      jsonOut = true;
    } else if (a === '--markdown') {
      mdOut = true;
    } else if (a === '--strict') {
      if (cmd !== 'inspect') {
        return { exitCode: 2, stdout: '', stderr: `--strict is only valid for "inspect".\n` };
      }
      strict = true;
    } else if (a === '--target') {
      if (cmd !== 'check-sc081') {
        return { exitCode: 2, stdout: '', stderr: `--target is only valid for "check-sc081".\n` };
      }
      const parsed = parseFlagValue(rest, i, '--target');
      if (!parsed.ok) return { exitCode: 2, stdout: '', stderr: `${parsed.error}\n` };
      const num = Number(parsed.value);
      if (!Object.prototype.hasOwnProperty.call(SC081_MILESTONES, num)) {
        return { exitCode: 2, stdout: '', stderr: `Invalid --target "${parsed.value}". Expected 200, 100, or 47.\n` };
      }
      scTarget = num;
      i += 1;
    } else if (a === '--warn-days') {
      if (cmd !== 'check-sc081') {
        return { exitCode: 2, stdout: '', stderr: `--warn-days is only valid for "check-sc081".\n` };
      }
      const parsed = parseFlagValue(rest, i, '--warn-days');
      if (!parsed.ok) return { exitCode: 2, stdout: '', stderr: `${parsed.error}\n` };
      const num = Number(parsed.value);
      if (!Number.isInteger(num) || num < 0 || num > 365) {
        return { exitCode: 2, stdout: '', stderr: `Invalid --warn-days "${parsed.value}". Expected integer 0..365.\n` };
      }
      warnDays = num;
      i += 1;
    } else if (a === '--now') {
      const parsed = parseFlagValue(rest, i, '--now');
      if (!parsed.ok) return { exitCode: 2, stdout: '', stderr: `${parsed.error}\n` };
      const ms = Date.parse(parsed.value);
      if (!Number.isFinite(ms)) {
        return { exitCode: 2, stdout: '', stderr: `Invalid --now timestamp "${parsed.value}".\n` };
      }
      nowDate = new Date(ms);
      i += 1;
    } else if (a === '--format') {
      if (cmd !== 'pin') {
        return { exitCode: 2, stdout: '', stderr: `--format is only valid for "pin".\n` };
      }
      const parsed = parseFlagValue(rest, i, '--format');
      if (!parsed.ok) return { exitCode: 2, stdout: '', stderr: `${parsed.error}\n` };
      if (!PIN_FORMATS.has(parsed.value)) {
        return {
          exitCode: 2,
          stdout: '',
          stderr: `Invalid --format "${parsed.value}". Expected raw, okhttp, ios, android, or json.\n`,
        };
      }
      pinFormat = parsed.value;
      i += 1;
    } else if (a === '-' || !a.startsWith('-')) {
      if (target !== null) {
        return { exitCode: 2, stdout: '', stderr: `Unexpected extra argument "${a}". Only one input target is supported.\n` };
      }
      target = a;
    } else {
      return { exitCode: 2, stdout: '', stderr: `Unknown option "${a}". Run "certclave --help" for usage.\n` };
    }
  }

  if (!target) {
    return { exitCode: 2, stdout: '', stderr: `Missing <file|-> argument for "${cmd}".\n` };
  }
  if (jsonOut && mdOut) {
    return { exitCode: 2, stdout: '', stderr: 'Cannot combine --json and --markdown.\n' };
  }

  let inputBytes;
  if (target === '-') {
    if (!io.stdinBytes || io.stdinBytes.byteLength === 0) {
      return { exitCode: 2, stdout: '', stderr: 'No input received on stdin ("-").\n' };
    }
    inputBytes = io.stdinBytes;
  } else {
    const fileRes = readInputFromFile(target);
    if (!fileRes.ok) {
      return { exitCode: 2, stdout: '', stderr: `Error: ${fileRes.error}\n` };
    }
    inputBytes = fileRes.bytes;
  }

  const parsed = await parseInputBytes(inputBytes, nowDate);
  if (!parsed.ok) {
    return { exitCode: parsed.exitCode, stdout: '', stderr: `Error: ${parsed.error}\n` };
  }
  const { result } = parsed;

  if (cmd === 'inspect') {
    const enriched = {
      ...result,
      items: result.items.map(enrichItemPins),
    };
    const hasIssues = enriched.findings.some((f) => f.severity === 'critical' || f.severity === 'warning');
    const exitCode = strict && hasIssues ? 1 : 0;
    const stdout = jsonOut
      ? JSON.stringify(enriched, null, 2) + '\n'
      : mdOut
        ? formatInspectMarkdown(enriched)
        : formatInspectTerminal(enriched);
    return { exitCode, stdout, stderr: '' };
  }

  if (cmd === 'check-sc081') {
    const certs = result.items.filter((it) => it.kind === 'CERTIFICATE');
    if (certs.length === 0) {
      return {
        exitCode: 2,
        stdout: '',
        stderr: 'Error: check-sc081 requires an X.509 certificate (PKCS#10 CSRs have no validity window).\n',
      };
    }
    const report = evaluateSc081(result, scTarget, warnDays, nowDate);
    const stdout = jsonOut
      ? JSON.stringify(report, null, 2) + '\n'
      : mdOut
        ? formatSc081Markdown(report)
        : formatSc081Terminal(report);
    return { exitCode: report.exitCode, stdout, stderr: '' };
  }

  if (jsonOut) pinFormat = 'json';
  return { exitCode: 0, stdout: formatPins(result, pinFormat), stderr: '' };
}
