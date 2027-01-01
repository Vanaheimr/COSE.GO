// Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

// Package cose implements CBOR Object Signing and Encryption (COSE) per
// RFC 9052, RFC 9053, RFC 8230, RFC 8812, RFC 9338, RFC 9360, RFC 9679,
// RFC 9864, RFC 9964, and RFC 10073 on top of Vanaheimr MetrologicalCBOR.
//
// Supported structures:
//   - COSE_Sign1 (tag 18) and COSE_Sign (tag 98) with RFC 9338 v2 and v1 countersignatures
//   - COSE_Mac0 (tag 17) and COSE_Mac (tag 97)
//   - COSE_Encrypt0 (tag 16) and COSE_Encrypt (tag 96) with Recipients
//   - COSE_Key (EC2, OKP, RSA, Symmetric, AKP) and RFC 9679 COSE Key Thumbprints
//   - Strict DER X.509 certificate and chain validation (RFC 5280 / RFC 9360 / X.690)
//
// Supported algorithms:
//   - ECDSA on P-256, P-384, P-521, secp256k1, and Brainpool P256r1/P320r1/P384r1/P512r1
//     (RFC 6979 deterministic signing, ES256/384/512/256K, ESP256/384/512, ESB256/320/384/512)
//   - EdDSA (Ed25519, Ed448) with strict RFC 8032 canonical encoding checks
//   - Post-Quantum ML-DSA-44/65/87 (FIPS 204 / RFC 9964) and hybrid ML-DSA-44-Ed25519 (RFC 10073)
//   - RSASSA-PSS (PS256/384/512) and RSASSA-PKCS1-v1_5 (RS256/384/512), including multi-prime CRT
//   - HMAC (256/64, 256/256, 384/384, 512/512)
//   - AES-128/192/256-GCM and ChaCha20/Poly1305
//   - Direct, AES-KW (128/192/256), and ECDH-ES + HKDF / AES-KW across all 10 ECDH curves
package cose

// Version is the semantic version of github.com/Vanaheimr/COSE.GO.
const Version = "0.1.0"

