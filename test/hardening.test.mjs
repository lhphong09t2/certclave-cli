import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runCli } from '../lib/cli_engine.mjs';
import {
  MAX_ASN1_NODES,
  MAX_INPUT_BYTES,
  MS_PER_DAY,
  base64ToBytes,
  buildMarkdownReport,
  buildPinSnippets,
  bytesToBase64,
  containsPrivateKeyPem,
  decodeAsn1Time,
  decodeOid,
  extractPemBlocks,
  inspectDerBytes,
  inspectPemBundle,
  isDerPrivateKey,
  isNonLeafCa,
  parseAsn1,
  parsePkcs10CsrDer,
  parseX509CertificateDer,
} from '../lib/x509_der_parser.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(__dirname, '..');
const binPath = path.join(pkgDir, 'bin', 'certclave.mjs');

function ossl(cwd, args) {
  return execFileSync('openssl', args, { cwd, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
}

function makeDerTag(tagByte, payload) {
  const len = payload.length;
  let lenBytes;
  if (len < 128) lenBytes = [len];
  else if (len < 256) lenBytes = [0x81, len];
  else lenBytes = [0x82, (len >> 8) & 0xff, len & 0xff];
  const out = new Uint8Array(1 + lenBytes.length + len);
  out[0] = tagByte;
  out.set(lenBytes, 1);
  out.set(payload, 1 + lenBytes.length);
  return out;
}

function concatBytes(...arrs) {
  const total = arrs.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrs) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

function pemToDer(pemText) {
  const b64 = pemText.replace(/-----BEGIN [A-Z0-9 _-]+-----|-----END [A-Z0-9 _-]+-----|\s+/g, '');
  return base64ToBytes(b64);
}

function buildSyntheticV1CertDer({ notBefore = '261201000000Z', notAfter = '270105000000Z', bmpCn = 'v1-cert.example', extraExtensions = null, unknownPubKeyAlg = false } = {}) {
  const oidSha256Rsa = new Uint8Array([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]);
  const sigAlg = makeDerTag(0x30, concatBytes(oidSha256Rsa, new Uint8Array([0x05, 0x00])));
  const serial = makeDerTag(0x02, new Uint8Array([0x00, 0x80, 0x01]));
  const cnOid = new Uint8Array([0x06, 0x03, 0x55, 0x04, 0x03]);
  const bmpBytes = new Uint8Array(bmpCn.length * 2);
  for (let i = 0; i < bmpCn.length; i += 1) {
    bmpBytes[i * 2] = 0x00;
    bmpBytes[i * 2 + 1] = bmpCn.charCodeAt(i);
  }
  const name = makeDerTag(0x30, makeDerTag(0x31, makeDerTag(0x30, concatBytes(cnOid, makeDerTag(0x1e, bmpBytes)))));
  const validity = makeDerTag(
    0x30,
    concatBytes(
      makeDerTag(0x17, new TextEncoder().encode(notBefore)),
      makeDerTag(0x17, new TextEncoder().encode(notAfter))
    )
  );
  const pubAlgOid = unknownPubKeyAlg
    ? new Uint8Array([0x06, 0x03, 0x2a, 0x03, 0x04])
    : new Uint8Array([0x06, 0x03, 0x2b, 0x65, 0x70]);
  const spki = makeDerTag(0x30, concatBytes(makeDerTag(0x30, pubAlgOid), makeDerTag(0x03, new Uint8Array([0x00, ...new Uint8Array(32).fill(0x42)]))));
  const tbsParts = [serial, sigAlg, name, validity, name, spki];
  if (extraExtensions) {
    tbsParts.unshift(makeDerTag(0xa0, makeDerTag(0x02, new Uint8Array([0x02]))));
    tbsParts.push(makeDerTag(0xa3, extraExtensions));
  }
  const tbs = makeDerTag(0x30, concatBytes(...tbsParts));
  const sigVal = makeDerTag(0x03, new Uint8Array([0x00, 0xaa, 0xbb]));
  return makeDerTag(0x30, concatBytes(tbs, sigAlg, sigVal));
}

function buildCliHardeningFixtures() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'certclave-cli-harden-'));

  // 4-cert chain: Root -> Sub1 -> Sub2 -> Leaf4 (P-521 + all SANs + unknown critical ext)
  ossl(tmp, ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'root.key']);
  fs.writeFileSync(
    path.join(tmp, 'root.cnf'),
    '[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=CLI Root CA\n[v3]\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n'
  );
  ossl(tmp, ['req', '-x509', '-new', '-key', 'root.key', '-sha256', '-not_before', '20240101000000Z', '-not_after', '20340101000000Z', '-config', 'root.cnf', '-out', 'root.pem']);

  for (const [name, pCert, pKey, cn, pl] of [
    ['sub1', 'root.pem', 'root.key', 'CLI Sub CA 1', '1'],
    ['sub2', 'sub1.pem', 'sub1.key', 'CLI Sub CA 2', '0'],
  ]) {
    ossl(tmp, ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', `${name}.key`]);
    fs.writeFileSync(
      path.join(tmp, `${name}.cnf`),
      `[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=${cn}\n[v3]\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\nbasicConstraints=critical,CA:TRUE,pathlen:${pl}\nkeyUsage=critical,keyCertSign,cRLSign\n`
    );
    ossl(tmp, ['req', '-new', '-key', `${name}.key`, '-config', `${name}.cnf`, '-out', `${name}.csr`]);
    ossl(tmp, ['x509', '-req', '-in', `${name}.csr`, '-CA', pCert, '-CAkey', pKey, '-CAcreateserial', '-sha256', '-not_before', '20250101000000Z', '-not_after', '20310101000000Z', '-extfile', `${name}.cnf`, '-extensions', 'v3', '-out', `${name}.pem`]);
  }

  ossl(tmp, ['ecparam', '-name', 'secp521r1', '-genkey', '-noout', '-out', 'p521.key']);
  fs.writeFileSync(
    path.join(tmp, 'leaf4.cnf'),
    '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=all-sans.cli.example\n[v3]\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:all-sans.cli.example,IP:192.0.2.10,IP:2001:db8::1,URI:https://spiffe.cli.example/svc,email:ops@cli.example\n1.2.3.4.5.6.7.8=critical,ASN1:UTF8String:custom\n'
  );
  ossl(tmp, ['req', '-new', '-key', 'p521.key', '-config', 'leaf4.cnf', '-out', 'leaf4.csr']);
  ossl(tmp, ['x509', '-req', '-in', 'leaf4.csr', '-CA', 'sub2.pem', '-CAkey', 'sub2.key', '-CAcreateserial', '-sha512', '-not_before', '20261201000000Z', '-not_after', '20270110000000Z', '-extfile', 'leaf4.cnf', '-extensions', 'v3', '-out', 'leaf4.pem']);

  fs.writeFileSync(
    path.join(tmp, 'chain4.pem'),
    [
      fs.readFileSync(path.join(tmp, 'leaf4.pem'), 'utf8'),
      fs.readFileSync(path.join(tmp, 'sub2.pem'), 'utf8'),
      fs.readFileSync(path.join(tmp, 'sub1.pem'), 'utf8'),
      fs.readFileSync(path.join(tmp, 'root.pem'), 'utf8'),
    ].join('\n')
  );

  // Broken chain (sub1 before leaf4 -> misordered) and unrelated CA chain (broken link)
  fs.writeFileSync(
    path.join(tmp, 'misordered.pem'),
    [fs.readFileSync(path.join(tmp, 'sub2.pem'), 'utf8'), fs.readFileSync(path.join(tmp, 'leaf4.pem'), 'utf8')].join('\n')
  );

  ossl(tmp, ['ecparam', '-name', 'secp256k1', '-genkey', '-noout', '-out', 'k1.key']);
  fs.writeFileSync(
    path.join(tmp, 'k1.cnf'),
    '[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=future.cli.example\n[v3]\nbasicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:future.cli.example\n'
  );
  ossl(tmp, ['req', '-x509', '-new', '-key', 'k1.key', '-sha256', '-not_before', '20500101000000Z', '-not_after', '20500301000000Z', '-config', 'k1.cnf', '-out', 'future2050.pem']);

  // Warning-only cert (valid 40d, SHA-256, RSA-2048, but MISSING_SAN)
  ossl(tmp, ['genrsa', '-out', 'warn.key', '2048']);
  fs.writeFileSync(
    path.join(tmp, 'warn.cnf'),
    '[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=nosan.cli.example\n[v3]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
  );
  ossl(tmp, ['req', '-x509', '-new', '-key', 'warn.key', '-sha256', '-not_before', '20261201000000Z', '-not_after', '20270110000000Z', '-config', 'warn.cnf', '-out', 'warn_only.pem']);

  // CA_LEAF_MISUSE cert (CA:TRUE + serverAuth on leaf)
  fs.writeFileSync(
    path.join(tmp, 'camis.cnf'),
    '[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=camisuse.cli.example\n[v3]\nbasicConstraints=critical,CA:TRUE\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\n'
  );
  ossl(tmp, ['req', '-x509', '-new', '-key', 'warn.key', '-sha256', '-not_before', '20261201000000Z', '-not_after', '20270110000000Z', '-config', 'camis.cnf', '-out', 'camisuse.pem']);

  // No-AKI/SKI 2-cert chain
  fs.writeFileSync(
    path.join(tmp, 'nokid_ca.cnf'),
    '[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=NoKid CA\n[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n'
  );
  ossl(tmp, ['req', '-x509', '-new', '-key', 'k1.key', '-sha256', '-not_before', '20250101000000Z', '-not_after', '20300101000000Z', '-config', 'nokid_ca.cnf', '-out', 'nokid_ca.pem']);
  fs.writeFileSync(
    path.join(tmp, 'nokid_leaf.cnf'),
    '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=nokid.cli.example\n[v3]\nbasicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:nokid.cli.example\n'
  );
  ossl(tmp, ['req', '-new', '-key', 'warn.key', '-config', 'nokid_leaf.cnf', '-out', 'nokid_leaf.csr']);
  ossl(tmp, ['x509', '-req', '-in', 'nokid_leaf.csr', '-CA', 'nokid_ca.pem', '-CAkey', 'k1.key', '-CAcreateserial', '-sha256', '-not_before', '20261201000000Z', '-not_after', '20270201000000Z', '-extfile', 'nokid_leaf.cnf', '-extensions', 'v3', '-out', 'nokid_leaf.pem']);
  fs.writeFileSync(
    path.join(tmp, 'nokid_chain.pem'),
    [fs.readFileSync(path.join(tmp, 'nokid_leaf.pem'), 'utf8'), fs.readFileSync(path.join(tmp, 'nokid_ca.pem'), 'utf8')].join('\n')
  );
  fs.writeFileSync(
    path.join(tmp, 'broken_link.pem'),
    [fs.readFileSync(path.join(tmp, 'leaf4.pem'), 'utf8'), fs.readFileSync(path.join(tmp, 'nokid_ca.pem'), 'utf8')].join('\n')
  );

  // Exact SC-081v3 millisecond boundaries (+0ms vs +1000ms) for 47d, 100d, 200d, 398d
  const boundaries = [
    ['b47_exact', '20261201000000Z', '20270117000000Z'],
    ['b47_plus1s', '20261201000000Z', '20270117000001Z'],
    ['b100_exact', '20261201000000Z', '20270311000000Z'],
    ['b100_plus1s', '20261201000000Z', '20270311000001Z'],
    ['b200_exact', '20261201000000Z', '20270619000000Z'],
    ['b200_plus1s', '20261201000000Z', '20270619000001Z'],
    ['b398_exact', '20260101000000Z', '20270203000000Z'],
    ['b398_plus1s', '20260101000000Z', '20270203000001Z'],
  ];
  for (const [name, nb, na] of boundaries) {
    ossl(tmp, ['req', '-x509', '-new', '-key', 'root.key', '-sha256', '-not_before', nb, '-not_after', na, '-config', 'k1.cnf', '-out', `${name}.pem`]);
  }

  // CSR without SAN, RSA-1024/SHA-1 expired, Encrypted PKCS#8 DER, Public Key PEM, Empty file, Ed448
  ossl(tmp, ['req', '-new', '-key', 'warn.key', '-subj', '/CN=nosan-csr.cli.example', '-out', 'nosan.csr']);
  ossl(tmp, ['genrsa', '-out', 'leg.key', '1024']);
  ossl(tmp, ['req', '-x509', '-new', '-key', 'leg.key', '-sha1', '-not_before', '20240101000000Z', '-not_after', '20250101000000Z', '-config', 'warn.cnf', '-out', 'legacy.pem']);
  ossl(tmp, ['pkcs8', '-topk8', '-v2', 'aes-256-cbc', '-in', 'root.key', '-passout', 'pass:testpass', '-outform', 'DER', '-out', 'enc_pkcs8.der']);
  ossl(tmp, ['pkey', '-in', 'root.key', '-pubout', '-out', 'pubkey.pem']);
  fs.writeFileSync(path.join(tmp, 'empty.pem'), '');

  let hasEd448 = false;
  try {
    ossl(tmp, ['genpkey', '-algorithm', 'ED448', '-out', 'ed448.key']);
    ossl(tmp, ['req', '-x509', '-new', '-key', 'ed448.key', '-not_before', '20261201000000Z', '-not_after', '20270110000000Z', '-config', 'k1.cnf', '-out', 'ed448.pem']);
    hasEd448 = true;
  } catch {
    hasEd448 = false;
  }

  return { tmp, hasEd448 };
}

test('Exact SC-081v3 millisecond boundaries (47d/100d/200d +0ms PASS vs +1000ms FAIL) & complete cli_engine.mjs flag/error matrix', async () => {
  const { tmp } = buildCliHardeningFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');
    const p = (f) => path.join(tmp, f);

    // 1. Exact SC-081v3 ms boundaries via runCli
    for (const [target, exactFile, plusFile] of [
      ['47', 'b47_exact.pem', 'b47_plus1s.pem'],
      ['100', 'b100_exact.pem', 'b100_plus1s.pem'],
      ['200', 'b200_exact.pem', 'b200_plus1s.pem'],
    ]) {
      const passRes = await runCli(['check-sc081', p(exactFile), '--target', target, '--warn-days', '0'], { nowDate: now });
      assert.equal(passRes.exitCode, 0, `${target}d + 0ms MUST PASS --target ${target}: ${passRes.stdout}`);
      assert.match(passRes.stdout, /SC-081v3 Readiness Gate: PASS/);

      const failRes = await runCli(['check-sc081', p(plusFile), '--target', target, '--json'], { nowDate: now });
      assert.equal(failRes.exitCode, 1, `${target}d + 1000ms MUST FAIL --target ${target}`);
      assert.ok(JSON.parse(failRes.stdout).failures.some((f) => /SC081_LIFETIME_EXCEEDED/.test(f.message)));
    }

    // 2. Help / version / empty argv / unknown cmd
    assert.equal((await runCli([])).exitCode, 0);
    assert.equal((await runCli(['-h'])).exitCode, 0);
    assert.equal((await runCli(['-V'])).stdout.trim(), '1.0.0');
    assert.equal((await runCli(['bogus-cmd'])).exitCode, 2);

    // 3. Flag validation errors (every branch in runCli)
    assert.equal((await runCli(['pin', p('chain4.pem'), '--strict'])).exitCode, 2);
    assert.equal((await runCli(['inspect', p('chain4.pem'), '--target', '100'])).exitCode, 2);
    assert.equal((await runCli(['check-sc081', p('chain4.pem'), '--target'])).exitCode, 2);
    assert.equal((await runCli(['check-sc081', p('chain4.pem'), '--target', '--json'])).exitCode, 2);
    assert.equal((await runCli(['check-sc081', p('chain4.pem'), '--target', '90'])).exitCode, 2);
    assert.equal((await runCli(['inspect', p('chain4.pem'), '--warn-days', '10'])).exitCode, 2);
    assert.equal((await runCli(['check-sc081', p('chain4.pem'), '--warn-days'])).exitCode, 2);
    assert.equal((await runCli(['check-sc081', p('chain4.pem'), '--warn-days', '-1'])).exitCode, 2);
    assert.equal((await runCli(['check-sc081', p('chain4.pem'), '--warn-days', '3.5'])).exitCode, 2);
    assert.equal((await runCli(['check-sc081', p('chain4.pem'), '--warn-days', '400'])).exitCode, 2);
    assert.equal((await runCli(['inspect', p('chain4.pem'), '--now'])).exitCode, 2);
    assert.equal((await runCli(['inspect', p('chain4.pem'), '--now', 'not-a-date'])).exitCode, 2);
    assert.equal((await runCli(['inspect', p('chain4.pem'), '--format', 'raw'])).exitCode, 2);
    assert.equal((await runCli(['pin', p('chain4.pem'), '--format'])).exitCode, 2);
    assert.equal((await runCli(['pin', p('chain4.pem'), '--format', 'yaml'])).exitCode, 2);
    assert.equal((await runCli(['inspect', p('chain4.pem'), p('root.pem')])).exitCode, 2);
    assert.equal((await runCli(['inspect'])).exitCode, 2);
    assert.equal((await runCli(['inspect', p('chain4.pem'), '--unknown-flag'])).exitCode, 2);
    assert.equal((await runCli(['inspect', p('chain4.pem'), '--json', '--markdown'])).exitCode, 2);

    // 4. File & stdin I/O edge branches
    assert.equal((await runCli(['inspect', p('empty.pem')])).exitCode, 2);
    assert.equal((await runCli(['inspect', tmp])).exitCode, 2);
    assert.equal((await runCli(['inspect', p('nonexistent.pem')])).exitCode, 2);
    assert.equal((await runCli(['inspect', '-'], { stdinBytes: new Uint8Array(0) })).exitCode, 2);
    assert.equal((await runCli(['inspect', '-'], { stdinBytes: null })).exitCode, 2);
    assert.equal((await runCli(['inspect', '-'], { stdinBytes: new Uint8Array(MAX_INPUT_BYTES + 10) })).exitCode, 2);
    assert.equal((await runCli(['inspect', p('pubkey.pem')])).exitCode, 2);
    assert.equal((await runCli(['inspect', p('enc_pkcs8.der')])).exitCode, 2);
    assert.equal((await runCli(['inspect', '-'], { stdinBytes: new Uint8Array([0x30, 0x82, 0x05, 0x00]) })).exitCode, 2);

    // 5. inspect --strict on warning-only vs clean vs critical, Terminal/Markdown/JSON on 4-cert, broken, no-AKI/SKI, CSR
    assert.equal((await runCli(['inspect', p('warn_only.pem'), '--strict'], { nowDate: now })).exitCode, 1);
    assert.equal((await runCli(['inspect', p('warn_only.pem')], { nowDate: now })).exitCode, 0);
    assert.equal((await runCli(['inspect', p('chain4.pem'), '--strict', '--now', '2026-12-05T12:00:00Z'])).exitCode, 0);

    const termBroken = await runCli(['inspect', p('broken_link.pem')], { nowDate: now });
    assert.equal(termBroken.exitCode, 0);
    assert.match(termBroken.stdout, /BROKEN/);
    const termNoKid = await runCli(['inspect', p('nokid_chain.pem')], { nowDate: now });
    assert.match(termNoKid.stdout, /AKI\/SKI:n\/a/);
    const termCsr = await runCli(['inspect', p('nosan.csr')], { nowDate: now });
    assert.match(termCsr.stdout, /\[CSR #1\]/);
    const mdCsr = await runCli(['inspect', p('nosan.csr'), '--markdown'], { nowDate: now });
    assert.match(mdCsr.stdout, /\| 1 \| CSR \|/);
    const termLeg = await runCli(['inspect', p('legacy.pem')], { nowDate: now });
    assert.match(termLeg.stdout, /EXPIRED/);

    // 6. check-sc081 Terminal / Markdown / JSON across NOT_YET_VALID, EXPIRED, CA_LEAF_MISUSE, MISORDERED, INVALID_VALIDITY_RANGE, WARN
    const scFuture = await runCli(['check-sc081', p('future2050.pem')], { nowDate: now });
    assert.equal(scFuture.exitCode, 1);
    assert.match(scFuture.stdout, /NOT_YET_VALID/);

    const scCamis = await runCli(['check-sc081', p('camisuse.pem'), '--markdown'], { nowDate: now });
    assert.equal(scCamis.exitCode, 1);
    assert.match(scCamis.stdout, /CA_LEAF_MISUSE/);
    assert.match(scCamis.stdout, /### Failures/);
    assert.match(scCamis.stdout, /### Warnings/);

    const scMis = await runCli(['check-sc081', p('misordered.pem')], { nowDate: now });
    assert.equal(scMis.exitCode, 1);
    assert.match(scMis.stdout, /MISORDERED_CHAIN/);

    const scWarn = await runCli(['check-sc081', p('warn_only.pem'), '--warn-days', '60'], { nowDate: now });
    assert.equal(scWarn.exitCode, 0);
    assert.match(scWarn.stdout, /Warnings:/);
    assert.match(scWarn.stdout, /MISSING_SAN/);

    const badRangeDer = buildSyntheticV1CertDer({ notBefore: '270110000000Z', notAfter: '261201000000Z' });
    const scBadRange = await runCli(['check-sc081', '-'], { stdinBytes: badRangeDer, nowDate: now });
    assert.equal(scBadRange.exitCode, 1);
    assert.match(scBadRange.stdout, /INVALID_VALIDITY_RANGE/);

    // 7. pin multi-cert & non-leaf CA across all 5 formats + --json flag override
    for (const fmt of ['raw', 'okhttp', 'ios', 'android', 'json']) {
      const caPin = await runCli(['pin', p('root.pem'), '--format', fmt]);
      assert.equal(caPin.exitCode, 0, `pin root.pem --format ${fmt} failed`);
      const chainPin = await runCli(['pin', p('chain4.pem'), '--format', fmt]);
      assert.equal(chainPin.exitCode, 0, `pin chain4.pem --format ${fmt} failed`);
    }
    const pinJsonFlag = await runCli(['pin', p('chain4.pem'), '--json']);
    assert.equal(pinJsonFlag.exitCode, 0);
    assert.equal(JSON.parse(pinJsonFlag.stdout).length, 4);

    // 8. Real bin/certclave.mjs subprocess edge checks (empty args, -h, -V, empty stdin)
    assert.equal(spawnSync(process.execPath, [binPath], { encoding: 'utf8' }).status, 0);
    assert.equal(spawnSync(process.execPath, [binPath, '-h'], { encoding: 'utf8' }).status, 0);
    assert.equal(spawnSync(process.execPath, [binPath, '-V'], { encoding: 'utf8' }).status, 0);
    assert.equal(spawnSync(process.execPath, [binPath, 'inspect', '-'], { encoding: 'utf8', input: '' }).status, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Parser edge coverage & 5,000-iteration seeded deterministic ASN.1 BER/DER + PEM fuzzer (<1,500ms, 0 crashes, 0 NaN dates)', async () => {
  const { tmp, hasEd448 } = buildCliHardeningFixtures();
  try {
    const fixedNow = new Date('2026-12-25T12:00:00Z');
    const read = (f) => fs.readFileSync(path.join(tmp, f), 'utf8');

    // Edge cases driving parser branch coverage >= 85%
    const c4 = await inspectPemBundle(read('chain4.pem'), { nowDate: fixedNow });
    assert.equal(c4.items[0].publicKey.keyBits, 521);
    assert.ok(c4.items[0].sans.includes('IP:2001:db8:0:0:0:0:0:1'));
    assert.ok(c4.items[0].sans.includes('URI:https://spiffe.cli.example/svc'));
    assert.ok(c4.items[0].sans.includes('Email:ops@cli.example'));
    assert.equal(isNonLeafCa(c4.items[1]), true);
    assert.equal(isNonLeafCa(c4.items[0]), false);
    assert.equal(isNonLeafCa(null), false);

    const partial = await inspectPemBundle([read('leaf4.pem'), read('sub2.pem')].join('\n'), { nowDate: fixedNow });
    assert.ok(partial.findings.some((f) => f.code === 'CHAIN_LINKED_TO_INTERMEDIATE'));
    if (hasEd448) {
      assert.equal((await inspectPemBundle(read('ed448.pem'), { nowDate: fixedNow })).items[0].publicKey.keyBits, 448);
    }

    // 398d exact vs +1s
    assert.equal((await inspectPemBundle(read('b398_exact.pem'), { nowDate: fixedNow })).findings.some((f) => f.code === 'LIFETIME_OVER_398D'), false);
    assert.equal((await inspectPemBundle(read('b398_plus1s.pem'), { nowDate: fixedNow })).findings.some((f) => f.code === 'LIFETIME_OVER_398D'), true);

    // v1 BMPString + Other SAN + bad IP + corrupt KU + buildMarkdownReport + browser base64 fallback
    const v1Der = buildSyntheticV1CertDer({
      notBefore: '261220000000Z',
      notAfter: '270105000000Z',
      bmpCn: 'v1-cli.example',
      unknownPubKeyAlg: true,
    });
    const v1Res = await inspectDerBytes(v1Der, 'CERTIFICATE', { nowDate: fixedNow });
    assert.equal(v1Res.items[0].version, 1);
    assert.match(buildMarkdownReport(v1Res), /SPKI Pin:/);
    assert.match(buildMarkdownReport({ ok: false, error: 'err' }), /Error: err/);

    const otherSanDer = buildSyntheticV1CertDer({
      notBefore: '270110000000Z',
      notAfter: '261201000000Z',
      extraExtensions: makeDerTag(
        0x30,
        concatBytes(
          makeDerTag(0x30, concatBytes(
            new Uint8Array([0x06, 0x03, 0x55, 0x1d, 0x11]),
            makeDerTag(0x04, makeDerTag(0x30, concatBytes(makeDerTag(0x84, new Uint8Array([0xde, 0xad])), makeDerTag(0x87, new Uint8Array([1, 2, 3])))))
          )),
          makeDerTag(0x30, concatBytes(
            new Uint8Array([0x06, 0x03, 0x55, 0x1d, 0x0f]),
            makeDerTag(0x04, makeDerTag(0x03, new Uint8Array([0x09, 0x80])))
          ))
        )
      ),
    });
    const otherSanRes = await inspectDerBytes(otherSanDer, 'CERTIFICATE', { nowDate: fixedNow });
    assert.ok(otherSanRes.items[0].sans.some((s) => s.startsWith('Other[4]:')));

    // Time Y2K/GeneralizedTime + ASN.1 structural guards
    const timeCase = (tag, str) => {
      const b = makeDerTag(tag, new TextEncoder().encode(str));
      return decodeAsn1Time(b, parseAsn1(b));
    };
    assert.equal(timeCase(23, '500101000000Z').iso, '1950-01-01T00:00:00Z');
    assert.equal(timeCase(23, '4912312359Z').iso, '2049-12-31T23:59:00Z');
    assert.equal(timeCase(24, '19481231235959Z').iso, '1948-12-31T23:59:59Z');
    assert.equal(timeCase(24, '20550615123045.250Z').iso, '2055-06-15T12:30:45Z');
    assert.throws(() => timeCase(23, 'bad'), /Invalid UTCTime/i);
    assert.throws(() => timeCase(24, 'bad'), /Invalid GeneralizedTime/i);
    assert.throws(() => timeCase(4, '20260101000000Z'), /Unexpected time/i);

    assert.throws(() => parseAsn1('bad'), TypeError);
    assert.throws(() => parseAsn1(new Uint8Array(0)), /Unexpected end/i);
    assert.throws(() => parseAsn1(new Uint8Array([0x30])), /Truncated ASN\.1 length/i);
    assert.throws(() => parseAsn1(new Uint8Array([0x04, 0x80, 0x00, 0x00])), /only permitted/i);
    assert.throws(() => parseAsn1(new Uint8Array([0x30, 0x80, 0x02, 0x01, 0x01])), /Unterminated/i);
    assert.throws(() => parseAsn1(new Uint8Array([0x30, 0x85, 1, 2, 3, 4, 5])), /octet count/i);
    assert.throws(() => parseAsn1(new Uint8Array([0x30, 0x82, 0x01])), /multi-byte length/i);
    assert.throws(() => parseAsn1(new Uint8Array([0x30, 0xff, 0x00])), /reserved length/i);
    assert.throws(() => parseAsn1(new Uint8Array([0x04, 0x82, 0x00, 0x80, ...new Uint8Array(128)])), /Overlong/i);
    assert.equal(parseAsn1(new Uint8Array([0x9f, 0x1f, 0x01, 0x42])).tagNumber, 31);
    assert.throws(() => parseAsn1(new Uint8Array([0x9f, 0x81])), /Truncated ASN\.1 multi-byte tag/i);
    assert.throws(() => parseAsn1(new Uint8Array([0x9f, 0x80, 0x1f, 0x00])), /Non-minimal/i);
    assert.throws(() => parseAsn1(new Uint8Array([0x9f, 0x05, 0x00])), /Non-minimal/i);
    assert.throws(() => parseAsn1(new Uint8Array([0x9f, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00])), /exceeds 4 bytes/i);

    const manyNulls = new Uint8Array((MAX_ASN1_NODES + 2) * 2);
    for (let i = 0; i < MAX_ASN1_NODES + 2; i += 1) {
      manyNulls[i * 2] = 0x05;
      manyNulls[i * 2 + 1] = 0x00;
    }
    assert.throws(() => parseAsn1(makeDerTag(0x30, manyNulls)), /node count/i);

    const oid0 = new Uint8Array([0x06, 0x02, 0x09, 0x01]);
    assert.equal(decodeOid(oid0, parseAsn1(oid0)), '0.9.1');
    assert.throws(() => decodeOid(new Uint8Array([0x05, 0x00]), parseAsn1(new Uint8Array([0x05, 0x00]))), /Expected ASN\.1/i);
    assert.throws(() => decodeOid(new Uint8Array([0x06, 0x00]), parseAsn1(new Uint8Array([0x06, 0x00]))), /Empty/i);
    assert.throws(() => decodeOid(new Uint8Array([0x06, 0x02, 0x2a, 0x81]), parseAsn1(new Uint8Array([0x06, 0x02, 0x2a, 0x81]))), /Truncated/i);
    assert.throws(() => decodeOid(new Uint8Array([0x06, 18, 0x2a, ...new Uint8Array(17).fill(0x81)]), parseAsn1(new Uint8Array([0x06, 18, 0x2a, ...new Uint8Array(17).fill(0x81)]))), /exceeds 16 bytes/i);

    const leafDer = pemToDer(read('leaf4.pem'));
    const csrDer = pemToDer(read('nosan.csr'));
    await assert.rejects(() => parseX509CertificateDer(concatBytes(leafDer, new Uint8Array([0]))), /Trailing bytes/i);
    await assert.rejects(() => parsePkcs10CsrDer(concatBytes(csrDer, new Uint8Array([0]))), /Trailing bytes/i);
    await assert.rejects(() => inspectDerBytes(new Uint8Array(0)), /Empty DER/i);
    await assert.rejects(() => inspectDerBytes(new Uint8Array(MAX_INPUT_BYTES + 1)), /maximum safe size/i);
    assert.equal((await inspectDerBytes(csrDer, 'CSR', { nowDate: fixedNow })).items[0].kind, 'CSR');

    const manyCerts = Array.from({ length: 34 }, () => read('leaf4.pem')).join('\n');
    assert.equal(extractPemBlocks(manyCerts).blocks.length, 32);
    assert.equal((await inspectPemBundle(`-----BEGIN ${['RSA', 'PRIVATE', 'KEY'].join(' ')}-----\nTRUNC`)).ok, false);

    assert.equal(isDerPrivateKey(new Uint8Array([1, 2, 3])), false);
    assert.equal(isDerPrivateKey('not-u8'), false);
    assert.equal(buildPinSnippets({ kind: 'CSR', subject: { cn: '' }, sans: [], hashes: { spkiPin: 'sha256//A=', spkiPinBase64: 'A=' } }).host, 'example.com');

    const savedBuf = globalThis.Buffer;
    try {
      globalThis.Buffer = undefined;
      assert.equal(bytesToBase64(new Uint8Array([65, 66, 67])), 'QUJD');
      assert.deepEqual([...base64ToBytes('QUJD')], [65, 66, 67]);
    } finally {
      globalThis.Buffer = savedBuf;
    }

    // 5,000-iteration seeded deterministic ASN.1 BER/DER + PEM fuzzer
    let seed = 0x51a7f00d;
    const nextU32 = () => {
      seed ^= (seed << 13) >>> 0;
      seed ^= seed >>> 17;
      seed ^= (seed << 5) >>> 0;
      return seed >>> 0;
    };
    const randInt = (max) => nextU32() % max;

    const startMs = performance.now();
    for (let i = 0; i < 5000; i += 1) {
      const mode = i % 10;
      try {
        if (mode < 4) {
          const src = mode === 3 ? csrDer : leafDer;
          const buf = new Uint8Array(src);
          const edits = 1 + randInt(4);
          for (let e = 0; e < edits; e += 1) {
            const idx = randInt(buf.length);
            const op = randInt(5);
            if (op === 0) buf[idx] ^= 1 << randInt(8);
            else if (op === 1) buf[idx] = 0x80;
            else if (op === 2) buf[idx] = 0xff;
            else if (op === 3) buf[idx] = 0x00;
            else buf[idx] = randInt(256);
          }
          const sliceEnd = mode === 1 ? Math.max(1, randInt(buf.length)) : buf.length;
          const res = await inspectDerBytes(buf.subarray(0, sliceEnd), mode === 3 ? 'CSR' : 'CERTIFICATE');
          if (res.ok) {
            for (const it of res.items) {
              if (it.validity) {
                assert.equal(Number.isNaN(it.validity.notBeforeMs), false);
                assert.equal(Number.isNaN(it.validity.notAfterMs), false);
                assert.equal(Number.isNaN(it.validity.lifetimeMs), false);
              }
            }
          }
        } else if (mode === 4) {
          const depth = 35 + randInt(35);
          const nested = new Uint8Array(depth * 2 + 2);
          for (let d = 0; d < depth; d += 1) {
            nested[d * 2] = 0x30;
            nested[d * 2 + 1] = (depth - d) * 2;
          }
          parseAsn1(nested);
        } else if (mode === 5) {
          const depth = 1 + randInt(40);
          const bytes = [];
          for (let d = 0; d < depth; d += 1) bytes.push(0x30, 0x80);
          bytes.push(0x02, 0x01, 0x05);
          if (randInt(2) === 0) {
            for (let d = 0; d < depth; d += 1) bytes.push(0x00, 0x00);
          }
          parseAsn1(new Uint8Array(bytes));
        } else if (mode === 6 || mode === 7) {
          const len = 1 + randInt(192);
          const garbage = new Uint8Array(len);
          for (let j = 0; j < len; j += 1) garbage[j] = randInt(256);
          isDerPrivateKey(garbage);
          parseAsn1(garbage);
        } else {
          const labels = ['CERTIFICATE', 'CERTIFICATE REQUEST', 'X509 CERTIFICATE', 'UNKNOWN BLOCK'];
          const lbl = labels[randInt(labels.length)];
          const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n !@#';
          let body = '';
          const bodyLen = randInt(96);
          for (let j = 0; j < bodyLen; j += 1) body += chars[randInt(chars.length)];
          await inspectPemBundle(`-----BEGIN ${lbl}-----\n${body}\n-----END ${lbl}-----\n`);
        }
      } catch (err) {
        assert.equal(err instanceof TypeError, false, `Uncaught TypeError at fuzz iter ${i}: ${err.stack}`);
        assert.equal(err instanceof RangeError, false, `Uncaught RangeError at fuzz iter ${i}: ${err.stack}`);
        assert.equal(err instanceof ReferenceError, false, `Uncaught ReferenceError at fuzz iter ${i}: ${err.stack}`);
      }
    }
    const elapsedMs = performance.now() - startMs;
    assert.ok(elapsedMs < 1500, `5,000-iter fuzzer took ${elapsedMs.toFixed(1)}ms (must be < 1,500ms)`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Broadened linear private-key detection (multi-space BEGIN, END-only, PuTTY PPK v2/v3, Proc-Type ENCRYPTED, lowercase) + 512 KiB ReDoS ceiling (<250ms)', async () => {
  const variants = [
    ['-----', 'BEGIN', '   RSA\t', 'PRIVATE', '   ', 'KEY', '-----'].join(''),
    ['-----', 'END', ' ', 'PRIVATE', ' ', 'KEY', '-----'].join(''),
    ['PuTTY', '-', 'User', '-', 'Key', '-', 'File', '-2: ssh-rsa'].join(''),
    ['PuTTY', '-', 'User', '-', 'Key', '-', 'File', '-3: ssh-ed25519'].join(''),
    ['Proc', '-', 'Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00'].join(''),
    ['-----', 'begin', ' ', 'private', ' ', 'key', '-----'].join(''),
  ];
  for (const sample of variants) {
    assert.equal(containsPrivateKeyPem(sample), true, `Must detect private key variant: ${sample.slice(0, 12)}`);
    const cliRes = await runCli(['inspect', '-'], { stdinBytes: new TextEncoder().encode(sample) });
    assert.equal(cliRes.exitCode, 2, `CLI must exit 2 on private key variant: ${sample.slice(0, 12)}`);
  }

  // 512 KiB adversarial ReDoS input must finish strictly linear (< 250ms)
  const evil = '-----BEGIN ' + 'A '.repeat(250 * 1024) + 'PUBLIC KEY-----';
  assert.ok(evil.length >= 500 * 1024);
  const t0 = performance.now();
  const matched = containsPrivateKeyPem(evil);
  const dt = performance.now() - t0;
  assert.equal(matched, false);
  assert.ok(dt < 250, `containsPrivateKeyPem took ${dt.toFixed(1)}ms on 512 KiB input (must be < 250ms)`);
});
