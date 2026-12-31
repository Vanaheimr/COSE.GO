# Vanaheimr COSE for Go

[![CI](https://github.com/Vanaheimr/COSE.GO/actions/workflows/ci.yml/badge.svg?branch=master&event=push)](https://github.com/Vanaheimr/COSE.GO/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)
[![Nightly](https://github.com/Vanaheimr/COSE.GO/actions/workflows/nightly.yml/badge.svg?branch=master&event=schedule)](https://github.com/Vanaheimr/COSE.GO/actions/workflows/nightly.yml?query=branch%3Amaster+event%3Aschedule)
[![Conformance CI](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml/badge.svg?branch=master&event=push)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)
[![Cross-signing](https://img.shields.io/github/actions/workflow/status/Vanaheimr/MCBORConformanceTests/ci.yml?branch=master&event=push&label=cross-signing)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)

Go implementation of **CBOR Object Signing and Encryption (COSE)** on top of
[Vanaheimr MetrologicalCBOR.GO](https://github.com/Vanaheimr/MetrologicalCBOR.GO),
covering classical, Post-Quantum (ML-DSA), and hybrid composite signatures,
MACs, authenticated encryption, ECDH-ES key agreement, RFC 9679 thumbprints,
and strict DER X.509 certificate chain validation.

## Features

- **COSE structures**: `Sign1` (tag 18), `Sign` (tag 98), `Mac0` (tag 17),
  `Mac` (tag 97), `Encrypt0` (tag 16), `Encrypt` (tag 96), `Recipient`,
  RFC 9338 v2 and RFC 8152 v1 countersignatures, and `Key` (EC2, OKP, RSA,
  Symmetric, AKP).
- **Digital signatures**:
  - Deterministic RFC 6979 ECDSA (`ES256`/`384`/`512`/`256K`, `ESP256`/`384`/`512`,
    `ESB256`/`320`/`384`/`512`) across NIST P-256/384/521, `secp256k1`, and
    Brainpool P256r1/P320r1/P384r1/P512r1
  - Strict RFC 8032 EdDSA (`EdDSA`, `Ed25519`, `Ed448`) rejecting non-canonical
    encodings, unused bits, and small-order points
  - Post-Quantum ML-DSA (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, FIPS 204 / RFC 9964)
  - Hybrid Post-Quantum Composite (`ML-DSA-44-Ed25519`, RFC 10073)
  - RSASSA-PSS (`PS256`/`384`/`512`) and strict RSASSA-PKCS1-v1_5
    (`RS256`/`384`/`512`) with two-prime and multi-prime CRT (RFC 8230 / RFC 8812)
- **MAC & AEAD encryption**:
  - `HMAC 256/64`, `HMAC 256/256`, `HMAC 384/384`, `HMAC 512/512`
  - `A128GCM`, `A192GCM`, `A256GCM`, `ChaCha20/Poly1305`
  - `direct`, `A128KW`/`A192KW`/`A256KW` (RFC 3394), `ECDH-ES + HKDF-256/512`,
    and `ECDH-ES + A128KW/A192KW/A256KW` across all 10 ECDH curves (8 EC2 + X25519 + X448)
- **Strict DER X.509 (RFC 5280 / RFC 9360 / X.690)**:
  - `x5chain` and `x5t` validation with strict DER enforcement (including
    X.690 §11.2.1 & §11.2.2), `basicConstraints` + `pathLenConstraint`,
    `keyUsage`, `extendedKeyUsage`, `certificatePolicies`, `nameConstraints`,
    RSASSA-PSS key restriction, and `RequireProtectedCertificate`
- **Hardening**:
  - Bounded parsing via `ParseLimits` on both wire bytes and decoded CBOR trees
  - Secret redaction in `Key.String()` / `Key.GoString()` (`<redacted>`)
  - Mandatory `crit` enforcement (RFC 9052 §3.1) and IV/Partial-IV conflict rejection

## Installation

```sh
go get github.com/Vanaheimr/COSE.GO
```

Requires Go 1.26 or newer.

## Examples

### Sign and verify a `COSE_Sign1` message (ES256)

```go
package main

import (
	"encoding/hex"
	"fmt"

	cose "github.com/Vanaheimr/COSE.GO"
)

func main() {
	alg := cose.AlgES256
	d, _ := hex.DecodeString("57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3")

	priv, err := cose.NewEC2PrivateKey(cose.CurveP256, d, cose.KeyParts{
		Algorithm:     &alg,
		KeyIdentifier: []byte("11"),
	})
	if err != nil {
		panic(err)
	}

	msg, err := cose.SignPayload([]byte("This is the content."), priv, cose.SignOptions{
		SkipCanonicalize: true,
	})
	if err != nil {
		panic(err)
	}

	wire, _ := msg.ToBytes()
	parsed, _ := cose.ParseSign1Bytes(wire)
	pub, _ := priv.PublicKey()

	res := parsed.Verify(pub)
	fmt.Println("Verified:", res.Verified)
}
```

### Post-Quantum ML-DSA-65 and Hybrid ML-DSA-44-Ed25519

```go
seed := make([]byte, 32) // 32-byte seed for ML-DSA-65 (64 bytes for ML-DSA-44-Ed25519)
pqKey, err := cose.NewAKPPrivateKey(cose.AlgMLDSA65, seed, cose.KeyParts{})
if err != nil {
	panic(err)
}
signed, err := cose.SignPayload([]byte("post-quantum reading"), pqKey)
if err != nil {
	panic(err)
}
pqPub, _ := pqKey.PublicKey()
fmt.Println("ML-DSA-65 verified:", signed.Verify(pqPub).Verified)
```

### ECDH-ES + HKDF-256 Encryption (`COSE_Encrypt`)

```go
// Derive a content key for an X25519 recipient and encrypt with A128GCM.
agreed, err := cose.ECDHDirectRecipient(recipientPub, ephemeralPriv, cose.AlgA128GCM, cose.AlgECDHESHKDF256)
if err != nil {
	panic(err)
}
enc, err := cose.EncryptPayload([]byte("secret reading"), agreed.ContentKey, []*cose.Recipient{agreed.Recipient}, cose.EncryptOptions{
	IV: nonce12,
})
if err != nil {
	panic(err)
}
dec := enc.Decrypt(recipientPriv)
fmt.Println("Decrypted:", dec.Decrypted, string(dec.Plaintext))
```

## Development

```sh
go vet ./...
go test -race -v ./...
```

When the sibling conformance vectors from `MCBORConformanceTests` are available
(at `../../vectors` or via `COSE_CONFORMANCE_VECTORS`), `go test ./...`
automatically executes them alongside the standalone unit tests.

## License

Apache-2.0 — see [LICENSE](LICENSE).
