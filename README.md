# Blockchain Cryptography Labs | Modules 7 and 8

Explore how blockchain applications establish shared secrets, verify signatures and decide which identities to trust. Each of the **24 standalone JavaScript labs** includes assertions, expected observations and an exercise.

- [Module 7](module-07-public-key/) covers public-key cryptography and encryption in 8 labs.
- [Module 8](module-08-signatures-pki/) covers signing policies, certificates, mutual TLS and key management in 16 labs.

**First run** — After installing the prerequisites below, try the Ed25519 lab. Its fixed test vector gives you a repeatable result, and its tampering check shows what happens when the signed message changes.

```sh
git clone https://github.com/sdube19k-coder/blockchain-cryptography-labs.git
cd blockchain-cryptography-labs
npm ci
node module-07-public-key/04-eddsa-ed25519.mjs
```

## Requirements and installation

- Node.js **24.7.0 or newer within Node 24 LTS** (or a compatible later release); this is stricter than the previous lab pack because the native KEM API was added in 24.7.0. Its ML-KEM support requires a compatible OpenSSL provider. The KEM API is marked release-candidate in Node 24 documentation.
- OpenSSL **3.x command-line executable accessible in PATH** for labs 8.09–8.12 and 8.16. The TLS lab binds a temporary localhost TCP port. Do not disable OS security controls to run it; use a suitable teaching environment if a policy blocks loopback.
- Internet access for initial npm installation; the lab execution itself requires no internet or external blockchain.
- On Windows, macOS or Linux, open the extracted project folder in VS Code, then run:

```sh
node --version
openssl version
npm ci
npm test
# Run either module:
npm run test:public-key
npm run test:pki
# Run one lab independently:
node module-07-public-key/05-schnorr-signatures.mjs
node module-08-signatures-pki/12-tls13-mutual-tls.mjs
```

Install OpenSSL using your operating system's trusted distribution if the CLI is missing. No cloud credentials, real wallet private keys, real HSM, blockchain RPC, Docker, or external CA are needed. PKI scripts create temporary folders and delete their teaching artifacts in finally blocks; use the printed output when teaching. Fixed test keys are public and MUST NOT be used for real funds or identities.

Every `.mjs` has its own objective, commented implementation, assertions, expected observations, a student exercise/hint and scope limitations. Dependencies are pinned via package-lock.json. No lab imports another lab. Random keys, signatures, serial/fingerprint outputs or host ports vary from run to run (published fixed test vectors remain identical).

## Module 7 — Public-key cryptography

| Lab | File | Practical result |
|---|---|---|
| 7.01 | [01-nist-p256-p384.mjs](module-07-public-key/01-nist-p256-p384.mjs) | P-256 vs P-384, point encoding, group law, ECDH and HKDF |
| 7.02 | [02-curve25519-edwards.mjs](module-07-public-key/02-curve25519-edwards.mjs) | RFC X25519 DH vector, invalid peer test, Edwards signature |
| 7.03 | [03-ecdsa.mjs](module-07-public-key/03-ecdsa.mjs) | secp256k1 sign/verify, r/s, DER vs compact, recovery |
| 7.04 | [04-eddsa-ed25519.mjs](module-07-public-key/04-eddsa-ed25519.mjs) | RFC 8032 Ed25519 vector, deterministic signing and tamper rejection |
| 7.05 | [05-schnorr-signatures.mjs](module-07-public-key/05-schnorr-signatures.mjs) | BIP340 test vector, x-only public key and group equation |
| 7.06 | [06-bls-signatures.mjs](module-07-public-key/06-bls-signatures.mjs) | BLS12-381 signing and explicit pairing verification |
| 7.07 | [07-key-encapsulation-kem.mjs](module-07-public-key/07-key-encapsulation-kem.mjs) | X25519 DHKEM and ML-KEM-768 encapsulation/decapsulation |
| 7.08 | [08-hybrid-encryption.mjs](module-07-public-key/08-hybrid-encryption.mjs) | ML-KEM + HKDF + AES-GCM KEM-DEM packet, tamper rejection |

## Module 8 — Digital signatures, identity and PKI

| Lab | File | Practical result |
|---|---|---|
| 8.01 | [01-signing-and-verification.mjs](module-08-signatures-pki/01-signing-and-verification.mjs) | Domain-framed signing payload, trusted sender key, replay distinction |
| 8.02 | [02-deterministic-nonce-generation.mjs](module-08-signatures-pki/02-deterministic-nonce-generation.mjs) | RFC 6979 P-256 nonce/signature vector and synthetic nonce reuse algebra |
| 8.03 | [03-signature-malleability.mjs](module-08-signatures-pki/03-signature-malleability.mjs) | ECDSA (r,n-s) variant and strict low-S validation |
| 8.04 | [04-signature-aggregation.mjs](module-08-signatures-pki/04-signature-aggregation.mjs) | Distinct-message BLS aggregate verification and byte savings |
| 8.05 | [05-multisignatures.mjs](module-08-signatures-pki/05-multisignatures.mjs) | Independent 2-of-3 signature approval policy |
| 8.06 | [06-threshold-signatures.mjs](module-08-signatures-pki/06-threshold-signatures.mjs) | 2-of-3 threshold BLS, Shamir shares, group signature without key reconstruction |
| 8.07 | [07-musig2.mjs](module-08-signatures-pki/07-musig2.mjs) | Real BIP327 MuSig2 library: n-of-n keys, two rounds, partials, BIP340 signature |
| 8.08 | [08-frost.mjs](module-08-signatures-pki/08-frost.mjs) | Ristretto255/SHA-512 FROST mechanism, 2-of-3, RFC 9591 E.3 vector |
| 8.09 | [09-x509-certificates.mjs](module-08-signatures-pki/09-x509-certificates.mjs) | Actual X.509 cert generation, parsing, SAN, validity and key fingerprint |
| 8.10 | [10-certificate-authorities.mjs](module-08-signatures-pki/10-certificate-authorities.mjs) | Actual CA root, CSR proof of possession, leaf issuance and validation |
| 8.11 | [11-certificate-chains-revocation.mjs](module-08-signatures-pki/11-certificate-chains-revocation.mjs) | Actual root/intermediate/leaf chain, CRL before/after revocation |
| 8.12 | [12-tls13-mutual-tls.mjs](module-08-signatures-pki/12-tls13-mutual-tls.mjs) | Real TLS 1.3 mTLS loopback handshake, missing client cert/wrong hostname/CA rejection |
| 8.13 | [13-hsm.mjs](module-08-signatures-pki/13-hsm.mjs) | Software-only isolated signing worker, opaque key handle, deny private export |
| 8.14 | [14-key-management-systems.mjs](module-08-signatures-pki/14-key-management-systems.mjs) | Local KMS model, KEK/DEK wrap, encryption context, rewrap/rotation |
| 8.15 | [15-key-lifecycle-management.mjs](module-08-signatures-pki/15-key-lifecycle-management.mjs) | Key activation, retirement, compromise, trusted archive policy |
| 8.16 | [16-certificate-pinning-trust-anchors.mjs](module-08-signatures-pki/16-certificate-pinning-trust-anchors.mjs) | Real certificate path+hostname checks, SPKI pin and backup rollover |

## Suggested teaching workflow

1. State the security purpose and explain which party holds which key.
2. Inspect the lab code, then run it once without changes.
3. Predict what happens for an altered message, wrong key, invalid share, untrusted certificate, or missing context; run those checks.
4. Ask students to complete the commented exercise and explain the security assumptions.
5. Connect to real blockchain protocols: Bitcoin/Taproot Schnorr and MuSig2, Ethereum ECDSA and consensus BLS, Ed25519-based networks, Fabric MSP and certificate enrollment, TLS identity and signing-key protection. The scripts do not submit real transactions or exactly reproduce chain-specific serialization.

## Important distinctions and scope

- ECDH, KEM and hybrid encryption are not digital signatures. KEM establishes a secret rather than directly encrypting a user message. Hybrid encryption lab uses asymmetric + symmetric primitives, **not a standardized HPKE packet or classical/PQ hybrid KEM**.
- The BLS aggregate example verifies distinct messages. Same-message aggregation requires an appropriate proof-of-possession or other secure protocol to address rogue keys.
- Multisig policy, aggregation, threshold signatures, MuSig2 and FROST are distinct. MuSig2 is n-of-n; FROST here is 2-of-3. For both, fresh nonces are single-use; reusing nonce material across sessions can expose a secret share.
- The threshold BLS and FROST labs use a trusted teaching dealer, not distributed key generation, network security, malicious-participant handling, side-channel hardening or a durable nonce database. FROST validates the RFC 9591 Ristretto255 vector; it is not a production FROST package or Bitcoin BIP340-compatible.
- Real PKI labs generate short-lived local certificates. CRL demo checks leaf revocation; it does not implement OCSP, full CA revocation policy, public CA enrollment, or certificate transparency.
- The HSM and KMS examples are **software-only models**, not real devices/cloud services. HSM worker process isolation is not hardware-backed protection. KMS roles are simulated; key deletion is not secure erasure. Actual deployments require device/provider integration, threat analysis, access control, audit, and recovery procedures.
- The pinning lab verifies actual certificates offline with OpenSSL, rather than enforcing pins in a real client connection. The mTLS example separately performs a real local TLS handshake. Do not bypass ordinary certificate validation for pinning.
- Educational tests demonstrate selected properties; they are not certification or a full cryptographic security audit.

## Primary references

- NIST SP 800-186: https://csrc.nist.gov/pubs/sp/800/186/final
- FIPS 186-5: https://csrc.nist.gov/pubs/fips/186-5/final
- RFC 7748 (X25519): https://www.rfc-editor.org/rfc/rfc7748
- RFC 8032 (EdDSA): https://www.rfc-editor.org/rfc/rfc8032
- RFC 6979 (deterministic ECDSA): https://www.rfc-editor.org/rfc/rfc6979
- BIP340 and BIP327: https://bips.dev/340/ and https://bips.dev/327/
- BLS draft: https://www.ietf.org/archive/id/draft-irtf-cfrg-bls-signature-05.html
- FIPS 203 (ML-KEM): https://csrc.nist.gov/pubs/fips/203/final
- RFC 9180 (HPKE): https://www.rfc-editor.org/rfc/rfc9180
- RFC 9591 (FROST): https://www.rfc-editor.org/rfc/rfc9591
- RFC 5280 (PKIX): https://www.rfc-editor.org/rfc/rfc5280
- RFC 2986 (CSR): https://www.rfc-editor.org/rfc/rfc2986
- RFC 8446 (TLS 1.3): https://www.rfc-editor.org/rfc/rfc8446
- PKCS#11 v3.1: https://docs.oasis-open.org/pkcs11/pkcs11-base/v3.1/os/pkcs11-base-v3.1-os.html
- NIST SP 800-57 Part 1 Rev 5 (key management): https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
- Node crypto API: https://nodejs.org/docs/latest-v24.x/api/crypto.html
- Dependencies: https://github.com/paulmillr/noble-curves ; https://github.com/paulmillr/noble-hashes ; https://github.com/paulmillr/scure-btc-signer

## Verification
Executed on Node.js 24.24.0 with OpenSSL 3.5.10. Run `npm test` to reproduce all checks in your environment. The runner starts each topic in its own subprocess and fails if any topic fails.
