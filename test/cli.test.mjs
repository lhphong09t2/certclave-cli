import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  decodeAsn1Time,
  decodeOid,
  parseAsn1,
} from '../lib/x509_der_parser.mjs';

function scanStandaloneSanitization(text) {
  const input = String(text ?? '');
  const patterns = [
    ['AWS_ACCESS_KEY', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
    ['GITHUB_TOKEN', /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g],
    ['STRIPE_LIVE_KEY', /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g],
    ['SLACK_TOKEN', /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g],
    ['PEM_PRIVATE_KEY', /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g],
    ['LOCAL_WORKSTATION_PATH', /(?:\/(?:Users|home)\/[A-Za-z0-9._-]+|(?<=^|[\s"'=])~\/[A-Za-z0-9._/-]+)/g],
    [
      'INTERNAL_MONOREPO_PATH',
      new RegExp(
        '(?:\\.scratch/(?:dos' + 'siers|sand' + 'boxes)/|boun' + 'ties/' + 'veri' + 'fier\\.mjs)',
        'g'
      ),
    ],
    ['HIDDEN_UNICODE_OR_BIDI', /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g],
    [
      'DELIBERATION_TAG',
      new RegExp('\\[[A-Z]{1,2}\\]:|\\bR\\d+-P[0-2]-\\d+\\b|\\bDEL' + 'IB-T\\d+-\\d+\\b', 'g'),
    ],
  ];
  const hits = [];
  for (const [rule, re] of patterns) {
    let m;
    while ((m = re.exec(input)) !== null) {
      hits.push({ rule, len: m[0].length });
    }
  }
  return hits;
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(__dirname, '..');
const binPath = path.join(pkgDir, 'bin', 'certclave.mjs');

function runBin(args, options = {}) {
  return spawnSync(process.execPath, [binPath, ...args], {
    encoding: 'utf8',
    input: options.input,
    timeout: 10000,
  });
}

function ossl(cwd, args) {
  return execFileSync('openssl', args, { cwd, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
}

function opensslSpkiBase64(cwd, file, isCsr = false) {
  const cmd = isCsr
    ? `openssl req -in "${file}" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl enc -base64`
    : `openssl x509 -in "${file}" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl enc -base64`;
  return execFileSync('sh', ['-c', cmd], { cwd, encoding: 'utf8' }).trim();
}

function opensslCertSha256(cwd, file) {
  const out = ossl(cwd, ['x509', '-in', file, '-noout', '-fingerprint', '-sha256']).trim();
  return out.split('=').slice(1).join('=').trim();
}

function buildTempFixtures() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'certclave-cli-test-'));

  // 1. Root CA (ECDSA P-384)
  ossl(tmp, ['ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', 'root.key']);
  fs.writeFileSync(
    path.join(tmp, 'root.cnf'),
    `[req]\ndistinguished_name = dn\nx509_extensions = v3_ca\nprompt = no\n[dn]\nC = US\nO = Test PKI\nCN = Test Root CA G1\n[v3_ca]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always,issuer\nbasicConstraints = critical, CA:TRUE\nkeyUsage = critical, digitalSignature, cRLSign, keyCertSign\n`
  );
  ossl(tmp, ['req', '-x509', '-new', '-key', 'root.key', '-sha384', '-not_before', '20240101000000Z', '-not_after', '20340101000000Z', '-config', 'root.cnf', '-set_serial', '0x1001', '-out', 'root.pem']);

  // 2. Intermediate CA (ECDSA P-256)
  ossl(tmp, ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'inter.key']);
  fs.writeFileSync(
    path.join(tmp, 'inter.cnf'),
    `[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nC = US\nO = Test PKI\nCN = Test Intermediate R1\n[v3_inter]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always,issuer\nbasicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, digitalSignature, cRLSign, keyCertSign\n`
  );
  ossl(tmp, ['req', '-new', '-key', 'inter.key', '-config', 'inter.cnf', '-out', 'inter.csr']);
  ossl(tmp, ['x509', '-req', '-in', 'inter.csr', '-CA', 'root.pem', '-CAkey', 'root.key', '-sha384', '-set_serial', '0x1002', '-not_before', '20250101000000Z', '-not_after', '20300101000000Z', '-extfile', 'inter.cnf', '-extensions', 'v3_inter', '-out', 'inter.pem']);

  // 3. Leaf 90-day RSA-2048 (passes 200 & 100, fails 47)
  ossl(tmp, ['genrsa', '-out', 'leaf90.key', '2048']);
  fs.writeFileSync(
    path.join(tmp, 'leaf.cnf'),
    `[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nC = US\nO = Acme Corp\nCN = api.acme.example\n[v3_leaf]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid,issuer\nbasicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature, keyEncipherment\nextendedKeyUsage = serverAuth\nsubjectAltName = DNS:api.acme.example, DNS:*.api.acme.example\n`
  );
  ossl(tmp, ['req', '-new', '-key', 'leaf90.key', '-config', 'leaf.cnf', '-out', 'leaf90.csr']);
  ossl(tmp, ['x509', '-req', '-in', 'leaf90.csr', '-CA', 'inter.pem', '-CAkey', 'inter.key', '-sha256', '-set_serial', '0x1003', '-not_before', '20261201000000Z', '-not_after', '20270301000000Z', '-extfile', 'leaf.cnf', '-extensions', 'v3_leaf', '-out', 'leaf90.pem']);
  ossl(tmp, ['x509', '-in', 'leaf90.pem', '-outform', 'DER', '-out', 'leaf90.der']);

  // Fullchain PEM (leaf90 + inter + root)
  fs.writeFileSync(
    path.join(tmp, 'fullchain90.pem'),
    [
      fs.readFileSync(path.join(tmp, 'leaf90.pem'), 'utf8'),
      fs.readFileSync(path.join(tmp, 'inter.pem'), 'utf8'),
      fs.readFileSync(path.join(tmp, 'root.pem'), 'utf8'),
    ].join('\n')
  );

  // 4. Short-lived 40-day leaf cert (passes 200, 100, and 47)
  ossl(tmp, ['x509', '-req', '-in', 'leaf90.csr', '-CA', 'inter.pem', '-CAkey', 'inter.key', '-sha256', '-set_serial', '0x1004', '-not_before', '20261215000000Z', '-not_after', '20270124000000Z', '-extfile', 'leaf.cnf', '-extensions', 'v3_leaf', '-out', 'leaf40.pem']);

  // 5. 100d + 1h leaf cert (MUST FAIL --target 100 under exact ms math, PASS --target 200)
  ossl(tmp, ['x509', '-req', '-in', 'leaf90.csr', '-CA', 'inter.pem', '-CAkey', 'inter.key', '-sha256', '-set_serial', '0x1008', '-not_before', '20261201000000Z', '-not_after', '20270311010000Z', '-extfile', 'leaf.cnf', '-extensions', 'v3_leaf', '-out', 'leaf100plus1h.pem']);

  // 6. 150-day leaf cert (passes 200, fails 100 and 47)
  ossl(tmp, ['x509', '-req', '-in', 'leaf90.csr', '-CA', 'inter.pem', '-CAkey', 'inter.key', '-sha256', '-set_serial', '0x1005', '-not_before', '20261101000000Z', '-not_after', '20270331000000Z', '-extfile', 'leaf.cnf', '-extensions', 'v3_leaf', '-out', 'leaf150.pem']);

  // 7. Legacy RSA-1024 + SHA-1 expired cert
  ossl(tmp, ['genrsa', '-out', 'legacy.key', '1024']);
  fs.writeFileSync(
    path.join(tmp, 'legacy.cnf'),
    `[req]\ndistinguished_name = dn\nx509_extensions = v3_leg\nprompt = no\n[dn]\nCN = legacy.internal.example\n[v3_leg]\nbasicConstraints = critical, CA:FALSE\nkeyUsage = digitalSignature\n`
  );
  ossl(tmp, ['req', '-x509', '-new', '-key', 'legacy.key', '-sha1', '-not_before', '20240101000000Z', '-not_after', '20250101000000Z', '-config', 'legacy.cnf', '-set_serial', '0x1006', '-out', 'legacy.pem']);

  // 8. Ed25519 cert (180 days)
  ossl(tmp, ['genpkey', '-algorithm', 'ED25519', '-out', 'ed.key']);
  fs.writeFileSync(
    path.join(tmp, 'ed.cnf'),
    `[req]\ndistinguished_name = dn\nx509_extensions = v3_ed\nprompt = no\n[dn]\nCN = mesh.acme.example\n[v3_ed]\nbasicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nsubjectAltName = DNS:mesh.acme.example\n`
  );
  ossl(tmp, ['req', '-x509', '-new', '-key', 'ed.key', '-not_before', '20261101000000Z', '-not_after', '20270430000000Z', '-config', 'ed.cnf', '-set_serial', '0x1007', '-out', 'ed25519.pem']);

  // 9. Standalone PKCS#10 CSR (ECDSA P-256 with SANs)
  ossl(tmp, ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'req.key']);
  fs.writeFileSync(
    path.join(tmp, 'req.cnf'),
    `[req]\ndistinguished_name = dn\nreq_extensions = v3_req\nprompt = no\n[dn]\nC = US\nO = Edge Ops\nCN = checkout.acme.example\n[v3_req]\nsubjectAltName = DNS:checkout.acme.example, DNS:pay.acme.example\n`
  );
  ossl(tmp, ['req', '-new', '-key', 'req.key', '-sha256', '-config', 'req.cnf', '-out', 'demo.csr']);

  // 10. Hostile CN cert for XML / Java / Markdown escaping verification
  fs.writeFileSync(
    path.join(tmp, 'hostile.cnf'),
    `[req]\ndistinguished_name = dn\nx509_extensions = v3_h\nprompt = no\n[dn]\nCN = evil"<tag>|--[x].example\n[v3_h]\nbasicConstraints = critical, CA:FALSE\n`
  );
  ossl(tmp, ['req', '-x509', '-new', '-key', 'req.key', '-sha256', '-not_before', '20261201000000Z', '-not_after', '20270115000000Z', '-config', 'hostile.cnf', '-set_serial', '0x1009', '-out', 'hostile.pem']);

  // 11. Binary DER private keys (PKCS#8, PKCS#1, EC SEC1)
  ossl(tmp, ['genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-outform', 'DER', '-out', 'pkcs8.der']);
  ossl(tmp, ['rsa', '-inform', 'DER', '-in', 'pkcs8.der', '-traditional', '-outform', 'DER', '-out', 'pkcs1.der']);
  ossl(tmp, ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-outform', 'DER', '-out', 'ec_key.der']);

  return tmp;
}

test('OpenSSL 100% byte-for-byte SPKI SHA-256 & fingerprint parity via real CLI subprocess across all 6 algorithms/types', () => {
  const tmp = buildTempFixtures();
  try {
    const cases = [
      { file: 'leaf90.pem', isCsr: false, alg: 'RSA', bits: 2048 },
      { file: 'inter.pem', isCsr: false, alg: 'EC', bits: 256 },
      { file: 'root.pem', isCsr: false, alg: 'EC', bits: 384 },
      { file: 'ed25519.pem', isCsr: false, alg: 'Ed25519', bits: 256 },
      { file: 'legacy.pem', isCsr: false, alg: 'RSA', bits: 1024 },
      { file: 'demo.csr', isCsr: true, alg: 'EC', bits: 256 },
    ];

    for (const tc of cases) {
      const fp = path.join(tmp, tc.file);
      const expectedB64 = opensslSpkiBase64(tmp, tc.file, tc.isCsr);

      const ins = runBin(['inspect', fp, '--json', '--now', '2026-12-25T12:00:00Z']);
      assert.equal(ins.status, 0, `${tc.file} inspect failed: ${ins.stderr}`);
      const parsed = JSON.parse(ins.stdout);
      const it = parsed.items[0];
      assert.equal(it.publicKey.algorithm, tc.alg);
      assert.equal(it.publicKey.keyBits, tc.bits);
      assert.equal(it.hashes.spkiPinBase64, expectedB64, `${tc.file} SPKI base64 mismatch`);
      assert.equal(it.hashes.spkiPinRfc7469, `pin-sha256="${expectedB64}"`);
      assert.equal(it.hashes.spkiPinOkHttp, `sha256/${expectedB64}`);
      if (!tc.isCsr) {
        assert.equal(it.hashes.sha256Fingerprint, opensslCertSha256(tmp, tc.file));
      }

      const pinRes = runBin(['pin', fp, '--format', 'raw']);
      assert.equal(pinRes.status, 0);
      assert.equal(pinRes.stdout.trim(), `sha256/${expectedB64}`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('CLI subprocess commands: inspect, check-sc081 (exact ms 100d+1h fail, 200/100/47 + JSON/Markdown), pin escaping, DER, stdin', () => {
  const tmp = buildTempFixtures();
  try {
    const nowIso = '2026-12-25T12:00:00Z';

    const help = runBin(['--help']);
    assert.equal(help.status, 0);
    assert.match(help.stdout, /check-sc081/);
    const ver = runBin(['--version']);
    assert.equal(ver.status, 0);
    assert.equal(ver.stdout.trim(), '1.0.1');

    const fullPath = path.join(tmp, 'fullchain90.pem');
    const insTerm = runBin(['inspect', fullPath, '--strict', '--now', nowIso]);
    assert.equal(insTerm.status, 0, insTerm.stderr);
    assert.match(insTerm.stdout, /Chain Links:/);
    assert.match(insTerm.stdout, /pin-sha256="/);

    const insMd = runBin(['inspect', fullPath, '--markdown', '--now', nowIso]);
    assert.equal(insMd.status, 0);
    assert.match(insMd.stdout, /\| # \| Kind \| Subject CN \|/);

    // Deterministic findings severity sort on legacy cert
    const legJson = runBin(['inspect', path.join(tmp, 'legacy.pem'), '--json', '--now', nowIso]);
    assert.equal(legJson.status, 0);
    const legParsed = JSON.parse(legJson.stdout);
    const rank = { critical: 0, warning: 1, info: 2, pass: 3 };
    for (let i = 1; i < legParsed.findings.length; i += 1) {
      assert.ok(rank[legParsed.findings[i - 1].severity] <= rank[legParsed.findings[i].severity]);
    }

    const legStrict = runBin(['inspect', path.join(tmp, 'legacy.pem'), '--strict', '--now', nowIso]);
    assert.equal(legStrict.status, 1);

    const derIns = runBin(['inspect', path.join(tmp, 'leaf90.der'), '--json', '--now', nowIso]);
    assert.equal(derIns.status, 0);
    assert.equal(JSON.parse(derIns.stdout).items[0].subject.cn, 'api.acme.example');

    const stdinIns = runBin(['inspect', '-', '--json', '--now', nowIso], {
      input: fs.readFileSync(path.join(tmp, 'demo.csr'), 'utf8'),
    });
    assert.equal(stdinIns.status, 0);
    assert.equal(JSON.parse(stdinIns.stdout).items[0].kind, 'CSR');

    // Exact raw-ms boundary check: 100d + 1h MUST FAIL --target 100 and PASS --target 200
    const sc100Plus = runBin(['check-sc081', path.join(tmp, 'leaf100plus1h.pem'), '--target', '100', '--json', '--now', nowIso]);
    assert.equal(sc100Plus.status, 1, '100d + 1h MUST fail --target 100 under raw-ms enforcement');
    const sc100PlusJson = JSON.parse(sc100Plus.stdout);
    assert.equal(sc100PlusJson.passed, false);
    assert.ok(sc100PlusJson.failures.some((f) => /SC081_LIFETIME_EXCEEDED/.test(f.message)));
    assert.equal(runBin(['check-sc081', path.join(tmp, 'leaf100plus1h.pem'), '--target', '200', '--now', nowIso]).status, 0);

    // check-sc081 across 40d, 90d, 150d, legacy, and CSR
    assert.equal(runBin(['check-sc081', path.join(tmp, 'leaf40.pem'), '--target', '47', '--now', nowIso]).status, 0);
    assert.equal(runBin(['check-sc081', fullPath, '--target', '200', '--now', nowIso]).status, 0);
    assert.equal(runBin(['check-sc081', fullPath, '--target', '100', '--now', nowIso]).status, 0);
    const fail47 = runBin(['check-sc081', fullPath, '--target', '47', '--json', '--now', nowIso]);
    assert.equal(fail47.status, 1);
    assert.equal(JSON.parse(fail47.stdout).passed, false);
    assert.equal(runBin(['check-sc081', path.join(tmp, 'leaf150.pem'), '--target', '200', '--now', nowIso]).status, 0);
    assert.equal(runBin(['check-sc081', path.join(tmp, 'leaf150.pem'), '--target', '100', '--now', nowIso]).status, 1);
    assert.equal(runBin(['check-sc081', path.join(tmp, 'legacy.pem'), '--target', '200', '--now', nowIso]).status, 1);

    // check-sc081 --markdown & --warn-days
    const scMd = runBin(['check-sc081', fullPath, '--target', '100', '--warn-days', '120', '--markdown', '--now', nowIso]);
    assert.equal(scMd.status, 0);
    assert.match(scMd.stdout, /## CertClave SC-081v3 Readiness Gate: PASS/);
    assert.match(scMd.stdout, /EXPIRING_SOON/);

    assert.equal(runBin(['check-sc081', path.join(tmp, 'demo.csr')]).status, 2);

    // Hostile CN XML, Java & Markdown escaping checks
    const hostilePath = path.join(tmp, 'hostile.pem');
    const hOk = runBin(['pin', hostilePath, '--format', 'okhttp']);
    assert.equal(hOk.status, 0);
    assert.match(hOk.stdout, /\.add\("example\.com", "sha256\//);

    const hIos = runBin(['pin', hostilePath, '--format', 'ios']);
    assert.equal(hIos.status, 0);
    assert.match(hIos.stdout, /<key>example\.com<\/key>/);
    assert.equal(hIos.stdout.includes('<tag>'), false, 'iOS plist must escape hostile XML tags');

    const hAnd = runBin(['pin', hostilePath, '--format', 'android']);
    assert.equal(hAnd.status, 0);
    assert.match(hAnd.stdout, /<domain includeSubdomains="true">example\.com<\/domain>/);
    assert.equal(hAnd.stdout.includes('<!-- evil"<tag>|--'), false, 'Android XML comment must neutralize --');

    const hMd = runBin(['inspect', hostilePath, '--markdown', '--now', nowIso]);
    assert.equal(hMd.status, 0);
    assert.ok(hMd.stdout.includes('\\|') && hMd.stdout.includes('\\[x\\]'), 'Markdown must escape pipes and brackets');

    // pin all 5 formats
    const pRaw = runBin(['pin', fullPath, '--format', 'raw']);
    assert.equal(pRaw.status, 0);
    assert.equal(pRaw.stdout.trim().split('\n').length, 3);

    const pOk = runBin(['pin', fullPath, '--format', 'okhttp']);
    assert.equal(pOk.status, 0);
    assert.match(pOk.stdout, /CertificatePinner\.Builder\(\)/);

    const pIos = runBin(['pin', fullPath, '--format', 'ios']);
    assert.equal(pIos.status, 0);
    assert.match(pIos.stdout, /NSPinnedLeafIdentities/);

    const pAnd = runBin(['pin', fullPath, '--format', 'android']);
    assert.equal(pAnd.status, 0);
    assert.match(pAnd.stdout, /<pin digest="SHA-256">/);

    const pJson = runBin(['pin', '-', '--format', 'json'], {
      input: fs.readFileSync(path.join(tmp, 'leaf90.pem'), 'utf8'),
    });
    assert.equal(pJson.status, 0);
    assert.equal(JSON.parse(pJson.stdout).length, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Adversarial safety: PEM + PGP + X25519 + binary DER private-key refusal, invalid calendar dates, OID VLQ, >512 KiB refusal', () => {
  const tmp = buildTempFixtures();
  try {
    // 1. Standalone PEM private key refused with exit 2 and ZERO key bytes echoed
    const keyPath = path.join(tmp, 'leaf90.key');
    const keyLines = fs.readFileSync(keyPath, 'utf8').split('\n').filter((l) => l && !l.startsWith('-----'));
    const secretChunk = keyLines[1].slice(0, 24);
    for (const cmd of ['inspect', 'check-sc081', 'pin']) {
      const res = runBin([cmd, keyPath]);
      assert.equal(res.status, 2, `${cmd} must exit 2 on private key`);
      assert.equal(res.stdout, '', `${cmd} must emit empty stdout on private key refusal`);
      assert.equal(res.stderr.includes(secretChunk), false, `${cmd} must never echo key material`);
      assert.match(res.stderr, /Private key material detected and refused/i);
    }

    // 2. PGP, X25519-PRIVATE KEY, OPENSSH, and trailing space/tab PEM variants refused with exit 2
    for (const label of [
      ['PGP', 'PRIVATE', 'KEY', 'BLOCK'].join(' '),
      ['X25519', '-', 'PRIVATE', ' ', 'KEY'].join(''),
      ['OPENSSH', 'PRIVATE', 'KEY'].join(' '),
      ['PRIVATE', 'KEY '].join(' '),
      ['RSA', 'PRIVATE', 'KEY\t'].join(' '),
    ]) {
      const payload = `-----BEGIN ${label}-----\nSECRET_NEVER_ECHO_12345\n-----END ${label}-----\n`;
      const res = runBin(['inspect', '-'], { input: payload });
      assert.equal(res.status, 2, `Must refuse ${label}`);
      assert.equal(res.stdout, '');
      assert.equal(res.stderr.includes('SECRET_NEVER_ECHO_12345'), false);
    }

    // 3. Binary DER private keys (PKCS#8, PKCS#1, EC SEC1) refused with exit 2
    for (const derKey of ['pkcs8.der', 'pkcs1.der', 'ec_key.der']) {
      const res = runBin(['inspect', path.join(tmp, derKey)]);
      assert.equal(res.status, 2, `Must refuse binary DER key ${derKey}`);
      assert.equal(res.stdout, '');
      assert.match(res.stderr, /Private key material detected and refused/i);
    }

    // 4. Mixed PEM (valid cert + private key) refused with exit 2
    const mixedPath = path.join(tmp, 'mixed.pem');
    fs.writeFileSync(
      mixedPath,
      fs.readFileSync(path.join(tmp, 'leaf90.pem'), 'utf8') + '\n' + fs.readFileSync(keyPath, 'utf8')
    );
    const mixedRes = runBin(['inspect', mixedPath]);
    assert.equal(mixedRes.status, 2);
    assert.equal(mixedRes.stdout, '');
    assert.equal(mixedRes.stderr.includes(secretChunk), false);

    // 5. Invalid ASN.1 calendar dates (non-leap Feb 29, month 13) & OID VLQ / overlong DER length checks
    for (const bad of ['250229000000Z', '261301000000Z']) {
      const p = new TextEncoder().encode(bad);
      const der = new Uint8Array([23, p.length, ...p]);
      assert.throws(() => decodeAsn1Time(der, parseAsn1(der)), /(?:Invalid|Out-of-range) ASN\.1/i);
    }
    const oid2999 = new Uint8Array([0x06, 0x03, 0x88, 0x37, 0x01]);
    assert.equal(decodeOid(oid2999, parseAsn1(oid2999)), '2.999.1');
    assert.throws(() => parseAsn1(new Uint8Array([0x04, 0x81, 0x05, 1, 2, 3, 4, 5])), /Overlong DER length/i);

    // 6. Oversized file (> 512 KiB) & oversized stdin refused with exit 2
    const bigPath = path.join(tmp, 'big.pem');
    fs.writeFileSync(bigPath, 'A'.repeat(512 * 1024 + 64));
    assert.equal(runBin(['inspect', bigPath]).status, 2);
    const bigStdin = runBin(['inspect', '-'], { input: 'B'.repeat(512 * 1024 + 64) });
    assert.equal(bigStdin.status, 2);
    assert.match(bigStdin.stderr, /exceeds maximum safe size/i);

    // 7. Malformed / truncated DER, missing file, bad flags refused with exit 2
    const badDer = path.join(tmp, 'bad.der');
    fs.writeFileSync(badDer, Buffer.from([0x30, 0x82, 0x05, 0x00, 0x02, 0x01]));
    assert.equal(runBin(['inspect', badDer]).status, 2);
    assert.equal(runBin(['inspect', path.join(tmp, 'does-not-exist.pem')]).status, 2);
    assert.equal(runBin(['check-sc081', path.join(tmp, 'leaf90.pem'), '--target', '999']).status, 2);
    assert.equal(runBin(['pin', path.join(tmp, 'leaf90.pem'), '--format', 'xml']).status, 2);
    assert.equal(runBin(['unknown-cmd']).status, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Static invariants: zero console.log in lib/, zero network imports, zero personal paths, clean README links, pure 7-bit ASCII, deliberation metadata hygiene & sanitization clean', () => {
  const libFiles = ['lib/x509_der_parser.mjs', 'lib/cli_engine.mjs'];
  const allFiles = [
    'package.json',
    'LICENSE',
    'README.md',
    'bin/certclave.mjs',
    ...libFiles,
    'test/cli.test.mjs',
  ];

  const readme = fs.readFileSync(path.join(pkgDir, 'README.md'), 'utf8');
  assert.equal(readme.includes('#founding-team'), false, 'README.md must not reference dead #founding-team anchor');
  assert.match(readme, /support@apps\.revclamp\.com/);
  assert.match(readme, /SC-081v3/);
  assert.match(readme, /398/);

  for (const rel of libFiles) {
    const src = fs.readFileSync(path.join(pkgDir, rel), 'utf8');
    assert.equal(/\bconsole\.log\b/.test(src), false, `${rel} must not call console.log`);
  }

  for (const rel of ['bin/certclave.mjs', ...libFiles]) {
    const src = fs.readFileSync(path.join(pkgDir, rel), 'utf8');
    assert.equal(
      /\bfrom\s+['"](?:node:)?(?:http|https|http2|net|tls|dgram|dns)['"]|\bfetch\s*\(/i.test(src),
      false,
      `${rel} must not import network modules or call fetch()`
    );
  }

  const personalToken = ['phon', 'gle'].join('');
  const metadataRegex = new RegExp(
    '\\[(' + ['G', 'GF', 'O', 'A', 'S', 'SO', 'GO', 'GS', 'X'].join('|') + ')\\]|' +
    ['Rou', 'nd'].join('') + '\\s+[0-9]+|' +
    ['DEL', 'IB-T'].join(''),
    'i'
  );
  for (const rel of allFiles) {
    const src = fs.readFileSync(path.join(pkgDir, rel), 'utf8');
    assert.equal(/[^\x09\x0A\x0D\x20-\x7E]/.test(src), false, `${rel} must be pure 7-bit ASCII`);
    assert.equal(src.toLowerCase().includes(personalToken), false, `${rel} must not contain personal paths`);
    if (rel !== 'test/cli.test.mjs') {
      assert.equal(
        metadataRegex.test(src),
        false,
        `${rel} must not contain deliberation metadata`
      );
      const hits = scanStandaloneSanitization(src);
      assert.deepEqual(hits, [], `${rel} failed standalone sanitization: ${JSON.stringify(hits)}`);
    }
  }
});

test('Negative brand regression, CLI help header, package metadata, and slug-agnostic JetBrains links', () => {
  const legacyBrandRe = new RegExp(
    ['cert', 'lens'].join('[-_]?') + '|' + ['prc', 'cert', 'lens'].join(''),
    'i'
  );
  const allFiles = [
    'package.json',
    'LICENSE',
    'README.md',
    'bin/certclave.mjs',
    'lib/x509_der_parser.mjs',
    'lib/cli_engine.mjs',
    'test/cli.test.mjs',
    'test/hardening.test.mjs',
  ];
  for (const rel of allFiles) {
    const src = fs.readFileSync(path.join(pkgDir, rel), 'utf8');
    assert.equal(legacyBrandRe.test(src), false, `${rel} must not contain retired brand name`);
  }

  const help = runBin(['--help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /^certclave v1\.0\.1/);

  const licenseTxt = fs.readFileSync(path.join(pkgDir, 'LICENSE'), 'utf8');
  assert.ok(licenseTxt.startsWith('MIT License\n\nCopyright (c) 2026 RevClamp'));
  assert.equal(/Commercial Terms/i.test(licenseTxt), false, 'LICENSE must stay standalone SPDX MIT');

  const pkg = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8'));
  assert.equal(pkg.name, '@revclamp/certclave-cli');
  assert.equal(pkg.repository?.url, 'https://github.com/lhphong09t2/certclave-cli.git');
  assert.equal(pkg.bugs?.url, 'https://github.com/lhphong09t2/certclave-cli/issues');
  assert.ok(Array.isArray(pkg.keywords) && pkg.keywords.includes('certclave'));

  const readme = fs.readFileSync(path.join(pkgDir, 'README.md'), 'utf8');
  assert.equal(readme.includes('37672-revclamp'), false, 'README must use slug-agnostic JetBrains plugin URL');
  assert.match(readme, /https:\/\/plugins\.jetbrains\.com\/plugin\/37672\)/);
  assert.match(readme, /https:\/\/certclave\.revclamp\.com\/tools\/x509-inspector\//);
  assert.match(readme, /git\+https:\/\/github\.com\/lhphong09t2\/certclave-cli\.git/);
  assert.equal(/(?:npx|npm\s+i(?:nstall)?(?:\s+-g)?)\s+@revclamp\/certclave-cli/.test(readme), false);
  assert.match(readme, /https:\/\/certclave-cli\.revclamp\.com\//);
  assert.match(readme, /PKCS#8/);
});
