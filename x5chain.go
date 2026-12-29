// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	mcbor "github.com/Vanaheimr/MetrologicalCBOR.GO"
)

// ChainValidationOptions controls RFC 5280 certificate path validation.
type ChainValidationOptions struct {
	At                          *UTCTimestamp
	RequiredExtendedKeyUsage    string
	RequiredCertificatePolicy   string
	MaxCertificates             int // 0 defaults to 16; negative rejects all chains
	RequireProtectedCertificate bool
}

// DefaultChainValidationOptions returns the default RFC 5280 chain validation options.
func DefaultChainValidationOptions() ChainValidationOptions {
	return ChainValidationOptions{
		MaxCertificates: 16,
	}
}

func (o ChainValidationOptions) effectiveMaxCertificates() int {
	if o.MaxCertificates == 0 {
		return 16
	}
	return o.MaxCertificates
}

func checkChainLength(count int, opts ChainValidationOptions) Verification {
	limit := opts.effectiveMaxCertificates()
	if count > limit {
		return VerificationFail(fmt.Sprintf("The certificate chain holds %d certificates, which exceeds MaxCertificates (%d)!", count, limit))
	}
	return VerificationOK()
}

// CertificateChain is an ordered COSE_X509 certificate chain (RFC 9360 §2, end-entity first).
type CertificateChain struct {
	certs []*X509Certificate
}

// NewCertificateChain constructs a CertificateChain with at least one certificate.
func NewCertificateChain(certs []*X509Certificate) (*CertificateChain, error) {
	if len(certs) == 0 {
		return nil, newError("A certificate chain must hold at least one certificate!")
	}
	copied := make([]*X509Certificate, len(certs))
	copy(copied, certs)
	return &CertificateChain{certs: copied}, nil
}

// Certificates returns a defensive copy of the chain's certificates.
func (c *CertificateChain) Certificates() []*X509Certificate {
	out := make([]*X509Certificate, len(c.certs))
	copy(out, c.certs)
	return out
}

// EndEntity returns the first (end-entity) certificate in the chain.
func (c *CertificateChain) EndEntity() *X509Certificate { return c.certs[0] }

// PublicKey returns the end-entity certificate's COSE public key.
func (c *CertificateChain) PublicKey() *Key { return c.certs[0].PublicKey }

// ParseCertificateChainCBOR parses a COSE_X509 (bstr / [2*certs: bstr]).
func ParseCertificateChainCBOR(v mcbor.Value) (*CertificateChain, error) {
	var encoded [][]byte
	switch v.Kind {
	case mcbor.KindBytes:
		encoded = append(encoded, v.BytesVal)
	case mcbor.KindArray:
		if len(v.ArrayVal) < 2 {
			return nil, newError("A COSE_X509 of fewer than two certificates must be a bare byte string, not an array!")
		}
		for _, item := range v.ArrayVal {
			b, ok := cborAsBytes(item)
			if !ok {
				return nil, newError("Every certificate of a COSE_X509 must be a byte string!")
			}
			encoded = append(encoded, b)
		}
	default:
		return nil, newErrorf("A COSE_X509 must be a byte string or an array of them, but was a CBOR %s!", cborTypeName(v))
	}

	certs := make([]*X509Certificate, len(encoded))
	for i, der := range encoded {
		cert, err := ParseX509Certificate(der)
		if err != nil {
			return nil, newErrorf("The certificate at position %d of the COSE_X509 could not be read: %v", i, err)
		}
		certs[i] = cert
	}
	return NewCertificateChain(certs)
}

// ToCBOR encodes the chain as bstr (1 cert) or array of bstr (2+ certs).
func (c *CertificateChain) ToCBOR() mcbor.Value {
	if len(c.certs) == 1 {
		return mcbor.BytesValue(c.certs[0].Encoded)
	}
	items := make([]mcbor.Value, len(c.certs))
	for i, cert := range c.certs {
		items[i] = mcbor.BytesValue(cert.Encoded)
	}
	return mcbor.ArrayValue(items)
}

// Validate validates this certificate chain to one of the supplied trust anchors.
func (c *CertificateChain) Validate(trustAnchors []*X509Certificate, opts ChainValidationOptions) Verification {
	if v := checkChainLength(len(c.certs), opts); !v.Verified {
		return v
	}
	at := NowUTC()
	if opts.At != nil {
		at = *opts.At
	}
	if len(trustAnchors) == 0 {
		return VerificationFail("A certificate chain can not be validated without at least one trust anchor!")
	}
	for _, cert := range c.certs {
		if v := cert.IsValidAt(at); !v.Verified {
			return v
		}
	}
	if !c.EndEntity().Allows(KeyUsageDigitalSignature) {
		return VerificationFail(fmt.Sprintf("The end-entity certificate '%s' is not allowed to create digital signatures!", c.EndEntity().Subject.FormatDN()))
	}

	last := c.certs[len(c.certs)-1]
	for _, anchor := range trustAnchors {
		if anchor.Equal(last) {
			if v := c.verifyLinks(); !v.Verified {
				return v
			}
			return validateCertPath(c.certs, opts)
		}
	}

	failure := VerificationFail(fmt.Sprintf("The certificate chain ends at '%s', which is neither a trust anchor nor issued by one!", last.Subject.FormatDN()))
	linksChecked := false
	for _, issuer := range trustAnchors {
		if !last.Issuer.EquivalentTo(issuer.Subject) {
			continue
		}
		if issued := last.VerifySignedBy(issuer); !issued.Verified {
			failure = issued
			continue
		}
		if !linksChecked {
			if links := c.verifyLinks(); !links.Verified {
				return links
			}
			linksChecked = true
		}
		if valid := issuer.IsValidAt(at); !valid.Verified {
			failure = valid
			continue
		}
		if allowed := mayIssueCert(issuer); !allowed.Verified {
			failure = allowed
			continue
		}
		path := make([]*X509Certificate, 0, len(c.certs)+1)
		path = append(path, c.certs...)
		path = append(path, issuer)
		res := validateCertPath(path, opts)
		if res.Verified {
			return res
		}
		failure = res
	}
	return failure
}

func (c *CertificateChain) verifyLinks() Verification {
	for i := len(c.certs) - 2; i >= 0; i-- {
		cert := c.certs[i]
		issuer := c.certs[i+1]
		if v := mayIssueCert(issuer); !v.Verified {
			return v
		}
		if v := cert.VerifySignedBy(issuer); !v.Verified {
			return v
		}
	}
	return VerificationOK()
}

func mayIssueCert(cert *X509Certificate) Verification {
	if !cert.IsCertificateAuthority() {
		return VerificationFail(fmt.Sprintf("The certificate '%s' issued another one although it is not a certification authority!", cert.Subject.FormatDN()))
	}
	if !cert.Allows(KeyUsageKeyCertSign) {
		return VerificationFail(fmt.Sprintf("The certificate '%s' issued another one although it is not allowed to sign certificates!", cert.Subject.FormatDN()))
	}
	return VerificationOK()
}

func validateCertPath(path []*X509Certificate, opts ChainValidationOptions) Verification {
	purpose := opts.RequiredExtendedKeyUsage
	policy := opts.RequiredCertificatePolicy
	if policy == oidAnyPolicy || purpose == oidAnyExtendedUsage {
		return VerificationFail("An application must request a specific policy or purpose OID!")
	}

	intermediates := 0
	for index, cert := range path {
		subject := cert.Subject.FormatDN()
		if len(cert.UnsupportedExtensions) > 0 {
			return VerificationFail(fmt.Sprintf("Unsupported X.509 extension on '%s': %s!", subject, strings.Join(cert.UnsupportedExtensions, ", ")))
		}

		if purpose != "" {
			if !cert.HasExtendedKeyUsage {
				if index == 0 {
					return VerificationFail(fmt.Sprintf("Certificate '%s' does not permit extendedKeyUsage '%s'!", subject, purpose))
				}
			} else if !slices.Contains(cert.ExtendedKeyUsage, purpose) &&
				(index == 0 || !slices.Contains(cert.ExtendedKeyUsage, oidAnyExtendedUsage)) {
				return VerificationFail(fmt.Sprintf("Certificate '%s' does not permit extendedKeyUsage '%s'!", subject, purpose))
			}
		} else if cert.HasExtendedKeyUsage {
			if !slices.Contains(cert.ExtendedKeyUsage, oidAnyExtendedUsage) {
				return VerificationFail(fmt.Sprintf("Certificate '%s' restricts extendedKeyUsage. Specify RequiredExtendedKeyUsage!", subject))
			}
		}

		if policy != "" {
			if index == 0 || index < len(path)-1 {
				if !cert.HasCertPolicies || !slices.Contains(cert.CertificatePolicies, policy) {
					return VerificationFail(fmt.Sprintf("Certificate '%s' does not assert certificate policy '%s'!", subject, policy))
				}
			}
		}

		if cert.BasicConstraints != nil && cert.BasicConstraints.PathLength != nil {
			limit := *cert.BasicConstraints.PathLength
			if intermediates > limit {
				return VerificationFail(fmt.Sprintf("Certificate '%s' exceeds its pathLenConstraint of %d!", subject, limit))
			}
		}

		if cert.NameConstraints != nil {
			if !cert.IsCertificateAuthority() {
				return VerificationFail("Only a CA may impose name constraints!")
			}
			for child := 0; child < index; child++ {
				below := path[child]
				if child != 0 && below.Issuer.EquivalentTo(below.Subject) {
					continue
				}
				if !permitsNames(cert.NameConstraints, below) {
					return VerificationFail(fmt.Sprintf("Certificate '%s' violates name constraints of '%s'!", below.Subject.FormatDN(), subject))
				}
			}
		}

		if index > 0 && !cert.Issuer.EquivalentTo(cert.Subject) {
			intermediates++
		}
	}
	return VerificationOK()
}

func x5chainOf(protected, unprotected Headers) (mcbor.Value, bool) {
	if v, ok := protected.GetInt(HeaderX5Chain); ok {
		return v, true
	}
	return unprotected.GetInt(HeaderX5Chain)
}

func certificateChainOf(protected, unprotected Headers) (*CertificateChain, error) {
	v, ok := x5chainOf(protected, unprotected)
	if !ok {
		return nil, nil
	}
	return ParseCertificateChainCBOR(v)
}

func certificateThumbprintOf(protected, unprotected Headers) (*CertificateHash, error) {
	v, ok := protected.GetInt(HeaderX5T)
	if !ok {
		v, ok = unprotected.GetInt(HeaderX5T)
	}
	if !ok {
		return nil, nil
	}
	return ParseCertificateHashCBOR(v)
}

// CertificateHash represents a COSE_CertHash (x5t, RFC 9360 §2): [hashAlg, hashValue].
type CertificateHash struct {
	Algorithm Algorithm
	Value     []byte
}

func usableHashOf(alg Algorithm) (DigestAlgorithm, bool) {
	if alg.Family() != FamilyHash {
		return 0, false
	}
	return alg.Hash()
}

func notUsableHashError(alg Algorithm, where string) string {
	if alg.Family() == FamilyHash {
		return fmt.Sprintf("The COSE algorithm '%s'%s is a hash algorithm this implementation does not compute!", alg.Name(), where)
	}
	return fmt.Sprintf("The COSE algorithm '%s'%s is not a hash algorithm!", alg.Name(), where)
}

// CertificateHashFromCert computes the x5t thumbprint of cert using alg (e.g. AlgSHA256).
func CertificateHashFromCert(cert *X509Certificate, alg Algorithm) (*CertificateHash, error) {
	h, ok := usableHashOf(alg)
	if !ok {
		return nil, newError(notUsableHashError(alg, ""))
	}
	return &CertificateHash{
		Algorithm: alg,
		Value:     cert.Thumbprint(h),
	}, nil
}

// ParseCertificateHashCBOR parses a CBOR [hashAlg, hashValue] array as COSE_CertHash.
func ParseCertificateHashCBOR(v mcbor.Value) (*CertificateHash, error) {
	if v.Kind != mcbor.KindArray {
		return nil, newErrorf("A COSE_CertHash must be a CBOR array, but was a CBOR %s!", cborTypeName(v))
	}
	if len(v.ArrayVal) != 2 {
		return nil, newErrorf("A COSE_CertHash must hold exactly two elements, but held %d!", len(v.ArrayVal))
	}
	hashBytes, ok := cborAsBytes(v.ArrayVal[1])
	if !ok {
		return nil, newError("The hash value of a COSE_CertHash must be a byte string!")
	}
	algID, ok := cborAsInt64(v.ArrayVal[0])
	if !ok {
		return nil, newError("The hash algorithm of a COSE_CertHash must be an integer!")
	}
	alg, ok := AlgorithmFromID(algID)
	if !ok {
		return nil, newErrorf("The COSE algorithm %d of the COSE_CertHash is not registered!", algID)
	}
	if _, ok := usableHashOf(alg); !ok {
		return nil, newError(notUsableHashError(alg, " of the COSE_CertHash"))
	}
	return &CertificateHash{
		Algorithm: alg,
		Value:     bytes.Clone(hashBytes),
	}, nil
}

// ToCBOR converts CertificateHash to a 2-element CBOR array.
func (h *CertificateHash) ToCBOR() mcbor.Value {
	return mcbor.ArrayValue([]mcbor.Value{
		mcbor.Int64Value(h.Algorithm.ID()),
		mcbor.BytesValue(h.Value),
	})
}

// Matches verifies in constant time that cert's hash equals h.Value.
func (h *CertificateHash) Matches(cert *X509Certificate) Verification {
	digestAlg, ok := usableHashOf(h.Algorithm)
	if !ok {
		return VerificationFail(notUsableHashError(h.Algorithm, " of the certificate thumbprint"))
	}
	computed := cert.Thumbprint(digestAlg)
	if TagsEqual(computed, h.Value) {
		return VerificationOK()
	}
	return VerificationFail(fmt.Sprintf("The certificate thumbprint does not match the certificate '%s'!", cert.Subject.FormatDN()))
}
