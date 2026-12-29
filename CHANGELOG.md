# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-12-29

### Added

- Initial Go port of Vanaheimr COSE (`github.com/Vanaheimr/COSE.GO`) on top of `MetrologicalCBOR.GO`.
- Full COSE message suite: `Sign1` (tag 18) with RFC 9338 v2 and RFC 8152 v1 countersignatures, `Sign` (tag 98) with threshold/all/per-signature verification, `Mac0` (tag 17), `Mac` (tag 97), `Encrypt0` (tag 16), `Encrypt` (tag 96), and `Recipient`.
- Classical, Post-Quantum, and hybrid algorithms: RFC 6979 ECDSA across 8 EC2 curves (NIST, secp256k1, Brainpool), strict RFC 8032 Ed25519/Ed448, FIPS 204 ML-DSA-44/65/87, RFC 10073 ML-DSA-44-Ed25519 composite, two-prime and multi-prime RSA (PSS & PKCS#1 v1.5), HMAC, AES-GCM, ChaCha20/Poly1305, AES-KW, and ECDH-ES across all 10 ECDH curves.
- RFC 9679 COSE Key Thumbprints and redacted `Key.String()` / `Key.GoString()`.
- Strict DER X.509 parser and RFC 5280 / RFC 9360 chain validator (`x5chain`, `x5t`), enforcing X.690 §11.2.1 & §11.2.2.
- Bounded CBOR parsing via `ParseLimits` on both wire inputs and decoded CBOR trees.
