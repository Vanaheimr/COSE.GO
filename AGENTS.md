# Working on COSE.GO

`COSE.GO` is the Go implementation of Vanaheimr COSE (RFC 9052, RFC 9053,
RFC 8230, RFC 8812, RFC 9338, RFC 9360, RFC 9679, RFC 9864, RFC 9964,
RFC 10073) built on top of `github.com/Vanaheimr/MetrologicalCBOR.GO`.

## Layout

- `doc.go`, `errors.go`, `labels.go`, `curve.go`, `algorithm.go`: registries, errors, and algorithm dispatch
- `cbor_bridge.go`: bounded lenient CBOR wire decoder, `ParseLimits`, and deterministic encoding bridge
- `ecdsa.go`, `eddsa.go`, `rsa.go`, `mldsa.go`, `aead.go`: cryptographic primitives
- `headers.go`, `key.go`, `signature.go`, `sign1.go`, `sign.go`, `mac.go`, `recipient.go`, `encrypt.go`: COSE structures
- `asn1.go`, `x509.go`, `x5chain.go`: strict DER reader, X.509 certificate parser, and RFC 5280 chain validator
- `cose_test.go`: standalone golden-vector and unit tests
- `vectors_test.go`: optional runner for `MCBORConformanceTests` COSE vector suites

## Rules

- Use English for code, comments, documentation, and commit messages.
- Keep `Key.String()` / `Key.GoString()` free of secret key bytes (`<redacted>`).
- Never weaken `ParseLimits`, `crit` enforcement, strict RFC 8032 EdDSA checks,
  strict DER X.509 parsing (X.690 §11.2.1 & §11.2.2), or RSASSA-PKCS1-v1_5 ASN.1 `NULL` checks.
- Run `go vet ./... && go test -race ./...` before committing.
