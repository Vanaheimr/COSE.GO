# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately to
`achim.friedland@graphdefined.com` rather than opening a public issue.

## Cryptographic Notes

- Brainpool and non-NIST short-Weierstrass EC2 curves use Go `math/big`
  arithmetic whose execution time may vary with scalar/nonce values.
- AEAD nonces (`EncryptOptions.IV`) are never generated internally; callers
  must supply a unique 96-bit nonce per key.
- `Key.String()` and `Key.GoString()` redact all private/secret parameters.
