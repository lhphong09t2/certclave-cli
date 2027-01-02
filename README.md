# `@revclamp/certclave-cli` (MIT)

Zero-dependency, offline RFC 5280 X.509/CSR inspector, CA/Browser Forum Ballot `SC-081v3` readiness gate, and SPKI SHA-256 pin generator for Node.js `>=20`.

- **License:** MIT (`LICENSE`)
- **Dependencies:** `0` external npm packages (`dependencies: {}`)
- **Network Egress:** `0` (`http`, `https`, `net`, `tls`, and `fetch` are never imported or called)
- **Private Key Safety:** Strictly refuses both PEM private key headers (`RSA`, `EC`, `OPENSSH`, `PGP`, `X25519`, `ENCRYPTED`) and binary DER private keys (`PKCS#8`, `PKCS#1`, `SEC1`) with `exit 2` and zero key bytes echoed

## Install / Quickstart

```bash
# Clone and run directly from GitHub MIT source (Node.js >=20, zero dependencies)
git clone https://github.com/lhphong09t2/certclave-cli.git
cd certclave-cli
node ./bin/certclave.mjs inspect fullchain.pem

# Or install globally from GitHub MIT source (not published on registry.npmjs.org)
npm install -g git+https://github.com/lhphong09t2/certclave-cli.git
```

### 1. Inspect PEM Fullchains, Binary DER, or PKCS#10 CSRs

```bash
certclave inspect fullchain.pem
certclave inspect cert.der --json
cat request.csr | certclave inspect - --markdown
certclave inspect fullchain.pem --strict
```

Decodes Subject, Issuer, Serial, SANs, Validity & Lifetime Days, Public Key (`RSA`, `ECDSA P-256/P-384/P-521`, `Ed25519`, `Ed448`), Signature Algorithm, `SHA-256` fingerprint, `SPKI SHA-256` pin (`Base64` + `pin-sha256="..."`), `AKI`/`SKI` chain links, and legacy cryptography diagnostics (`RSA < 2048`, `SHA-1`/`MD5`, expired, missing SAN, `CA:TRUE` leaf misuse, misordered chains).

### 2. Gate Certificates Against CA/B Forum Ballot `SC-081v3`

```bash
# Default --target 100 (mandatory 2027-03-15) and --warn-days 30
certclave check-sc081 fullchain.pem

# Target 47-day ceiling (mandatory 2029-03-15) with GitHub Actions step summary
certclave check-sc081 fullchain.pem --target 47 --markdown >> "$GITHUB_STEP_SUMMARY"

# Machine-readable JSON output for CI pipelines
certclave check-sc081 fullchain.pem --target 100 --warn-days 21 --json
```

Exit codes: `0` = PASS, `1` = FAIL (`SC-081v3` lifetime ceiling exceeded, expired/not-yet-valid, weak crypto, or broken chain), `2` = CLI usage error, unreadable/oversized input (`> 512 KiB`), malformed ASN.1, or private key refused.

### 3. Generate Ready-to-Paste SPKI SHA-256 Pins

```bash
certclave pin fullchain.pem --format raw
certclave pin fullchain.pem --format okhttp
certclave pin fullchain.pem --format ios
certclave pin fullchain.pem --format android
certclave pin request.csr --format json
```

All SPKI hashes match `openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl enc -base64` byte-for-byte.

## CA/Browser Forum Ballot `SC-081v3` Timeline

| Phase | Max Leaf TLS Validity | Effective Date | CLI Flag | Operational Impact |
|---|---:|---|---|---|
| **Legacy Cap (Pre-SC-081v3)** | `398` days | Legacy (`2020-09-01`) | `inspect --strict` | Legacy CA/B Forum public TLS ceiling superseded by `SC-081v3`. |
| **Phase 1 (Active)** | `200` days | `2026-03-15` | `--target 200` | Active ceiling eliminating legacy annual public TLS certificates. |
| **Phase 2 (Default)** | `100` days | `2027-03-15` | `--target 100` | Requires automated renewal pipelines (ACME / cert-manager). |
| **Phase 3 (Final)** | `47` days | `2029-03-15` | `--target 47` | Forces sub-monthly rotation cycles and pin-drift automation. |

## Architecture Comparison

| Capability | `certclave` (MIT) | `openssl` | `step-cli` | `testssl.sh` |
|---|---|---|---|---|
| **Runtime & Dependencies** | Pure Node.js ESM (`>=20`), `0` deps | Native C / libcrypto | Compiled Go binary | Bash + OpenSSL binaries |
| **Zero-Network Offline Guarantee** | Hard zero network imports (file/stdin only) | Offline capable (`s_client` uses network) | Mixed offline + live TLS / ACME CA | Primarily live network scanner |
| **Native `SC-081v3` Exit Gate** | Built-in (`200`/`100`/`47` + `$GITHUB_STEP_SUMMARY`) | Manual shell parsing required | Custom template scripting required | Live endpoint checks only |
| **Multi-Platform SPKI Pin Emitter** | Built-in (`raw`, OkHttp, iOS ATS, Android, JSON) | 4-command shell pipeline required | Fingerprint output only | Diagnostic display only |
| **Private Key Handling** | Strictly refused (`exit 2`, zero echo) | Reads & operates on private keys | Generates & signs with private keys | N/A (probe only) |

## Local Verification

```bash
npm test
```

## Companions

- **Browser Inspector (Zero-Egress):** Inspect PEM chains, binary DER, and CSRs offline at [certclave.revclamp.com/tools/x509-inspector/](https://certclave.revclamp.com/tools/x509-inspector/).
- **RevClamp Free Browser-Local Security Tools:** Browse all 97 free browser-local security and compliance utilities at [tools.revclamp.com](https://tools.revclamp.com/) ([`llms.txt`](https://tools.revclamp.com/llms.txt)).
- **CertClave CLI Pro Trust Center (CI/CD & Air-Gapped Fleet Gate):** [certclave-cli.revclamp.com](https://certclave-cli.revclamp.com/)
- **JetBrains IDE Plugin:** Inspect `.jks`, `.p12`, `.pfx`, `.pem`, `.der`, and `.csr` files with Key-Cert-CSR SHA-256 matching and live diff directly inside IntelliJ IDEA, PyCharm, GoLand, WebStorm, and Rider via [RevClamp CertClave IDE](https://plugins.jetbrains.com/plugin/37672) (Read-Only Zero-Egress X.509 & Keystore Inspector; `$29/yr` Individual, `$69/yr` Organization).
- **Live Atlassian & JetBrains Marketplace Suite:** Explore CordonKey for Jira ([686752692](https://marketplace.atlassian.com/apps/686752692/cordonkey-pii-secret-scanner-for-jira)), CordonKey for Confluence ([469451228](https://marketplace.atlassian.com/apps/469451228/cordonkey-pii-secret-scanner-for-confluence)), AuditPack for Jira ([186366063](https://marketplace.atlassian.com/apps/186366063/revclamp-auditpack-excel-pdf-export-for-jira)), CordonKey IDE ([37661](https://plugins.jetbrains.com/plugin/37661)), and the full catalog at [revclamp.com/apps](https://revclamp.com/apps).

Need multi-repo Mobile SPKI Pin-Drift CI Gate (iOS Info.plist / Android network_security_config.xml / OkHttp), offline .jks/.p12 fleet scanning, or GitHub Code-Scanning SARIF + signed waiver ledgers? Explore [certclave-cli.revclamp.com](https://certclave-cli.revclamp.com/) or email `support@apps.revclamp.com`.
