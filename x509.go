// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"bytes"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

const (
	oidECPublicKey        = "1.2.840.10045.2.1"
	oidEd25519            = "1.3.101.112"
	oidEd448              = "1.3.101.113"
	oidRSAEncryption      = "1.2.840.113549.1.1.1"
	oidRSASSAPSS          = "1.2.840.113549.1.1.10"
	oidMGF1               = "1.2.840.113549.1.1.8"
	oidMLDSA44            = "2.16.840.1.101.3.4.3.17"
	oidMLDSA65            = "2.16.840.1.101.3.4.3.18"
	oidMLDSA87            = "2.16.840.1.101.3.4.3.19"
	oidMLDSA44Ed25519     = "1.3.6.1.5.5.7.6.39"
	oidBasicConstraints   = "2.5.29.19"
	oidKeyUsage           = "2.5.29.15"
	oidSubjectAltName     = "2.5.29.17"
	oidNameConstraints    = "2.5.29.30"
	oidCertPolicies       = "2.5.29.32"
	oidPolicyMappings     = "2.5.29.33"
	oidPolicyConstraints  = "2.5.29.36"
	oidExtKeyUsage        = "2.5.29.37"
	oidInhibitAnyPolicy   = "2.5.29.54"
	oidAnyPolicy          = "2.5.29.32.0"
	oidAnyExtendedUsage   = "2.5.29.37.0"
	oidEmailAddressAttr   = "1.2.840.113549.1.9.1"
)

// X.509 keyUsage bit indices (RFC 5280 §4.2.1.3).
const (
	KeyUsageDigitalSignature = 0
	KeyUsageNonRepudiation   = 1
	KeyUsageKeyEncipherment  = 2
	KeyUsageDataEncipherment = 3
	KeyUsageKeyAgreement     = 4
	KeyUsageKeyCertSign      = 5
	KeyUsageCRLSign          = 6
	KeyUsageEncipherOnly     = 7
	KeyUsageDecipherOnly     = 8
)

func signatureAlgorithmByOID(oid string) (Algorithm, bool) {
	switch oid {
	case "1.2.840.10045.4.3.2":
		return AlgES256, true
	case "1.2.840.10045.4.3.3":
		return AlgES384, true
	case "1.2.840.10045.4.3.4":
		return AlgES512, true
	case "1.2.840.113549.1.1.11":
		return AlgRS256, true
	case "1.2.840.113549.1.1.12":
		return AlgRS384, true
	case "1.2.840.113549.1.1.13":
		return AlgRS512, true
	case oidEd25519:
		return AlgEd25519, true
	case oidEd448:
		return AlgEd448, true
	case oidMLDSA44:
		return AlgMLDSA44, true
	case oidMLDSA65:
		return AlgMLDSA65, true
	case oidMLDSA87:
		return AlgMLDSA87, true
	case oidMLDSA44Ed25519:
		return AlgMLDSA44Ed25519, true
	default:
		return 0, false
	}
}

func rsassaPSSHashByOID(oid string) (Algorithm, int, bool) {
	switch oid {
	case "2.16.840.1.101.3.4.2.1":
		return AlgPS256, 32, true
	case "2.16.840.1.101.3.4.2.2":
		return AlgPS384, 48, true
	case "2.16.840.1.101.3.4.2.3":
		return AlgPS512, 64, true
	default:
		return 0, 0, false
	}
}

func nameOIDShort(oid string) string {
	switch oid {
	case "2.5.4.3":
		return "CN"
	case "2.5.4.4":
		return "SN"
	case "2.5.4.5":
		return "SERIALNUMBER"
	case "2.5.4.6":
		return "C"
	case "2.5.4.7":
		return "L"
	case "2.5.4.8":
		return "ST"
	case "2.5.4.9":
		return "STREET"
	case "2.5.4.10":
		return "O"
	case "2.5.4.11":
		return "OU"
	case "2.5.4.12":
		return "T"
	case "2.5.4.42":
		return "GIVENNAME"
	case oidEmailAddressAttr:
		return "E"
	case "0.9.2342.19200300.100.1.25":
		return "DC"
	case "0.9.2342.19200300.100.1.1":
		return "UID"
	default:
		return oid
	}
}

// NameAttribute is one attribute in an X.501 Distinguished Name.
type NameAttribute struct {
	OID   string
	Value string
}

// X509Name represents an X.501 Distinguished Name.
type X509Name struct {
	Attributes []NameAttribute
	Encoded    []byte
	rdns       [][]string
}

func parseX509Name(node asn1Node, what string) (X509Name, error) {
	var attrs []NameAttribute
	var rdns [][]string
	relatives := derContents(node, what+": relative distinguished names")

	for !relatives.atEnd() {
		setNode, err := relatives.readTag(asn1TagSet)
		if err != nil {
			return X509Name{}, err
		}
		members := derContents(setNode, what+": relative distinguished name")
		var rdn []string
		for !members.atEnd() {
			pairNode, err := members.readTag(asn1TagSequence)
			if err != nil {
				return X509Name{}, err
			}
			pair := derContents(pairNode, what+": name attribute")
			oidNode, err := pair.readTag(asn1TagOID)
			if err != nil {
				return X509Name{}, err
			}
			oid, err := derOID(oidNode, what+": attribute type")
			if err != nil {
				return X509Name{}, err
			}
			valNode, err := pair.readAny()
			if err != nil {
				return X509Name{}, err
			}
			if err := pair.expectEnd(); err != nil {
				return X509Name{}, err
			}
			text, err := derString(valNode, what+": attribute value "+oid)
			if err != nil {
				return X509Name{}, err
			}
			rdn = append(rdn, oid+"="+normalizeNameStr(text))
			attrs = append(attrs, NameAttribute{OID: oid, Value: text})
		}
		if len(rdn) == 0 {
			return X509Name{}, newError("A relative distinguished name cannot be empty!")
		}
		slices.Sort(rdn)
		rdns = append(rdns, rdn)
	}
	return X509Name{
		Attributes: attrs,
		Encoded:    bytes.Clone(node.encoded),
		rdns:       rdns,
	}, nil
}

func normalizeNameStr(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// EquivalentTo reports whether two DNs match under RFC 5280 name comparison.
func (n X509Name) EquivalentTo(other X509Name) bool {
	if bytes.Equal(n.Encoded, other.Encoded) {
		return true
	}
	return len(n.rdns) == len(other.rdns) && n.IsWithin(other)
}

// IsWithin reports whether n is within the directory subtree base.
func (n X509Name) IsWithin(base X509Name) bool {
	if len(n.rdns) < len(base.rdns) {
		return false
	}
	for i := range base.rdns {
		if !slices.Equal(n.rdns[i], base.rdns[i]) {
			return false
		}
	}
	return true
}

// FormatDN formats the DN for display.
func (n X509Name) FormatDN() string {
	parts := make([]string, len(n.Attributes))
	for i, a := range n.Attributes {
		parts[i] = nameOIDShort(a.OID) + "=" + a.Value
	}
	return strings.Join(parts, ",")
}

func (n X509Name) String() string { return n.FormatDN() }

// BasicConstraints holds RFC 5280 §4.2.1.9 basicConstraints values.
type BasicConstraints struct {
	CertificateAuthority bool
	PathLength           *int
}

// GeneralNameKind identifies a GeneralName variant.
type GeneralNameKind uint8

const (
	GeneralNameEmail GeneralNameKind = iota + 1
	GeneralNameDNS
	GeneralNameURI
	GeneralNameIP
	GeneralNameDirectory
)

// GeneralName represents one SAN or NameConstraints subtree entry.
type GeneralName struct {
	Kind      GeneralNameKind
	Text      string
	IP        []byte
	Directory X509Name
}

// NameConstraints holds RFC 5280 §4.2.1.10 permitted and excluded subtrees.
type NameConstraints struct {
	Permitted []GeneralName
	Excluded  []GeneralName
}

// X509Certificate is a parsed strict-DER X.509 certificate.
type X509Certificate struct {
	Encoded               []byte
	TBSBytes              []byte
	Version               uint8
	SerialNumber          *big.Int
	Issuer                X509Name
	Subject               X509Name
	NotBefore             UTCTimestamp
	NotAfter              UTCTimestamp
	PublicKey             *Key
	RestrictedToRSASSAPSS bool
	SignatureAlgorithm    Algorithm
	SignatureValue        []byte
	BasicConstraints      *BasicConstraints
	KeyUsage              []bool // nil means extension absent
	ExtendedKeyUsage      []string
	HasExtendedKeyUsage   bool
	CertificatePolicies   []string
	HasCertPolicies       bool
	SubjectAltNames       []GeneralName
	HasSubjectAltName     bool
	NameConstraints       *NameConstraints
	UnsupportedExtensions []string
	CriticalExtensions    []string
}

// ParseX509Certificate parses a strict DER-encoded X.509 certificate.
func ParseX509Certificate(der []byte) (*X509Certificate, error) {
	const what = "This X.509 certificate"
	outer := newDerCursor(der, what)
	certNode, err := outer.readTag(asn1TagSequence)
	if err != nil {
		return nil, err
	}
	if err := outer.expectEnd(); err != nil {
		return nil, err
	}

	body := derContents(certNode, what)
	tbs, err := body.readTag(asn1TagSequence)
	if err != nil {
		return nil, err
	}
	outerAlgNode, err := body.readTag(asn1TagSequence)
	if err != nil {
		return nil, err
	}
	sigNode, err := body.readTag(asn1TagBitString)
	if err != nil {
		return nil, err
	}
	if err := body.expectEnd(); err != nil {
		return nil, err
	}

	outerAlg, err := parseAlgorithmIdentifier(outerAlgNode, what+": signature algorithm")
	if err != nil {
		return nil, err
	}
	fields := derContents(tbs, what+": tbsCertificate")

	version := uint8(1)
	if vn, err := fields.readOptional(asn1ContextTag(0)); err != nil {
		return nil, err
	} else if vn != nil {
		vc := derContents(*vn, what+": version")
		intNode, err := vc.readTag(asn1TagInteger)
		if err != nil {
			return nil, err
		}
		v, err := derInteger(intNode, what+": version")
		if err != nil {
			return nil, err
		}
		if err := vc.expectEnd(); err != nil {
			return nil, err
		}
		if !v.IsInt64() {
			return nil, newErrorf("%s: certificate version out of range", what)
		}
		vi := v.Int64()
		if vi < 0 || vi > 2 {
			return nil, newErrorf("%s: version v%d is not defined by X.509", what, vi+1)
		}
		version = uint8(vi + 1)
	}

	serialNode, err := fields.readTag(asn1TagInteger)
	if err != nil {
		return nil, err
	}
	serial, err := derInteger(serialNode, what+": serial number")
	if err != nil {
		return nil, err
	}

	innerAlgNode, err := fields.readTag(asn1TagSequence)
	if err != nil {
		return nil, err
	}
	innerAlg, err := parseAlgorithmIdentifier(innerAlgNode, what+": inner signature algorithm")
	if err != nil {
		return nil, err
	}

	issuerNode, err := fields.readTag(asn1TagSequence)
	if err != nil {
		return nil, err
	}
	issuer, err := parseX509Name(issuerNode, what+": issuer")
	if err != nil {
		return nil, err
	}

	validityNode, err := fields.readTag(asn1TagSequence)
	if err != nil {
		return nil, err
	}
	validity := derContents(validityNode, what+": validity")
	nbNode, err := validity.readAny()
	if err != nil {
		return nil, err
	}
	notBefore, err := derTime(nbNode, what+": notBefore")
	if err != nil {
		return nil, err
	}
	naNode, err := validity.readAny()
	if err != nil {
		return nil, err
	}
	notAfter, err := derTime(naNode, what+": notAfter")
	if err != nil {
		return nil, err
	}
	if err := validity.expectEnd(); err != nil {
		return nil, err
	}

	subjectNode, err := fields.readTag(asn1TagSequence)
	if err != nil {
		return nil, err
	}
	subject, err := parseX509Name(subjectNode, what+": subject")
	if err != nil {
		return nil, err
	}

	spkiNode, err := fields.readTag(asn1TagSequence)
	if err != nil {
		return nil, err
	}
	pubKey, restrictedPSS, err := parseSubjectPublicKey(spkiNode, what)
	if err != nil {
		return nil, err
	}

	if outerAlg.oid != innerAlg.oid {
		return nil, newErrorf("%s: outer signature algorithm '%s' disagrees with inner '%s'", what, outerAlg.oid, innerAlg.oid)
	}
	if outerAlg.oid == oidRSASSAPSS {
		var outerP, innerP []byte
		if outerAlg.parameters != nil {
			outerP = outerAlg.parameters.encoded
		}
		if innerAlg.parameters != nil {
			innerP = innerAlg.parameters.encoded
		}
		if !bytes.Equal(outerP, innerP) {
			return nil, newErrorf("%s: outer RSASSA-PSS parameters disagree with inner parameters", what)
		}
	}

	sigAlg, err := signatureAlgorithmOf(outerAlg, what)
	if err != nil {
		return nil, err
	}

	// Optional v2 issuerUniqueID / subjectUniqueID.
	if _, err := fields.readOptional(0x81); err != nil {
		return nil, err
	}
	if _, err := fields.readOptional(0x82); err != nil {
		return nil, err
	}

	extNode, err := fields.readOptional(asn1ContextTag(3))
	if err != nil {
		return nil, err
	}
	if err := fields.expectEnd(); err != nil {
		return nil, err
	}
	if extNode != nil && version != 3 {
		return nil, newErrorf("%s: carries extensions, which only a v3 certificate may", what)
	}

	var ext parsedExtensions
	if extNode != nil {
		ext, err = parseExtensions(*extNode, what)
		if err != nil {
			return nil, err
		}
	}

	sigVal, err := derBitString(sigNode, what+": signature")
	if err != nil {
		return nil, err
	}

	return &X509Certificate{
		Encoded:               bytes.Clone(certNode.encoded),
		TBSBytes:              bytes.Clone(tbs.encoded),
		Version:               version,
		SerialNumber:          serial,
		Issuer:                issuer,
		Subject:               subject,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		PublicKey:             pubKey,
		RestrictedToRSASSAPSS: restrictedPSS,
		SignatureAlgorithm:    sigAlg,
		SignatureValue:        bytes.Clone(sigVal),
		BasicConstraints:      ext.basicConstraints,
		KeyUsage:              ext.keyUsage,
		ExtendedKeyUsage:      ext.extendedKeyUsage,
		HasExtendedKeyUsage:   ext.hasExtendedKeyUsage,
		CertificatePolicies:   ext.certificatePolicies,
		HasCertPolicies:       ext.hasCertPolicies,
		SubjectAltNames:       ext.subjectAltNames,
		HasSubjectAltName:     ext.hasSubjectAltName,
		NameConstraints:       ext.nameConstraints,
		UnsupportedExtensions: ext.unsupportedExtensions,
		CriticalExtensions:    ext.criticalExtensions,
	}, nil
}

// IsValidAt checks whether the certificate is valid at timestamp at (inclusive).
func (c *X509Certificate) IsValidAt(at UTCTimestamp) Verification {
	if at.UnixSeconds < c.NotBefore.UnixSeconds {
		return VerificationFail(fmt.Sprintf("The certificate '%s' is not valid before %s, checked at %s!", c.Subject.FormatDN(), c.NotBefore, at))
	}
	if at.UnixSeconds > c.NotAfter.UnixSeconds {
		return VerificationFail(fmt.Sprintf("The certificate '%s' expired at %s, checked at %s!", c.Subject.FormatDN(), c.NotAfter, at))
	}
	return VerificationOK()
}

// Allows reports whether keyUsage permits the given bit index (or keyUsage is absent).
func (c *X509Certificate) Allows(usageBit int) bool {
	if c.KeyUsage == nil {
		return true
	}
	if usageBit < 0 || usageBit >= len(c.KeyUsage) {
		return false
	}
	return c.KeyUsage[usageBit]
}

// IsCertificateAuthority reports whether basicConstraints asserts cA=true.
func (c *X509Certificate) IsCertificateAuthority() bool {
	return c.BasicConstraints != nil && c.BasicConstraints.CertificateAuthority
}

// VerifySignedBy verifies that c was issued and signed by issuer.
func (c *X509Certificate) VerifySignedBy(issuer *X509Certificate) Verification {
	if !c.Issuer.EquivalentTo(issuer.Subject) {
		return VerificationFail(fmt.Sprintf("The certificate '%s' names issuer '%s', which does not match '%s'!",
			c.Subject.FormatDN(), c.Issuer.FormatDN(), issuer.Subject.FormatDN()))
	}
	key := issuer.PublicKey
	if issuer.RestrictedToRSASSAPSS {
		if c.SignatureAlgorithm.Family() != FamilyRSAPSS {
			return VerificationFail(fmt.Sprintf("The certificate '%s' is signed with '%s', but '%s' restricts its key to RSASSA-PSS!",
				c.Subject.FormatDN(), c.SignatureAlgorithm.Name(), issuer.Subject.FormatDN()))
		}
		if key.Algorithm != nil && *key.Algorithm != c.SignatureAlgorithm {
			return VerificationFail(fmt.Sprintf("The certificate '%s' is signed with '%s', but '%s' restricts its key to '%s'!",
				c.Subject.FormatDN(), c.SignatureAlgorithm.Name(), issuer.Subject.FormatDN(), key.Algorithm.Name()))
		}
	}

	sigBytes := c.SignatureValue
	if c.SignatureAlgorithm.Family() == FamilyECDSA {
		var err error
		sigBytes, err = rawECDSASignature(c.SignatureValue, key.Curve, c.Subject.FormatDN())
		if err != nil {
			return VerificationFail(err.Error())
		}
	}

	ok, err := verifyWithKey(c.SignatureAlgorithm, key, c.TBSBytes, sigBytes)
	if err != nil {
		return VerificationFail(fmt.Sprintf("The certificate '%s' could not be checked against '%s': %v",
			c.Subject.FormatDN(), issuer.Subject.FormatDN(), err))
	}
	if !ok {
		return VerificationFail(fmt.Sprintf("The certificate '%s' was not signed by '%s'!",
			c.Subject.FormatDN(), issuer.Subject.FormatDN()))
	}
	return VerificationOK()
}

// Thumbprint returns the digest of this certificate's DER encoding.
func (c *X509Certificate) Thumbprint(hash DigestAlgorithm) []byte {
	return Digest(hash, c.Encoded)
}

// Equal reports byte-for-byte equality of two DER certificates.
func (c *X509Certificate) Equal(other *X509Certificate) bool {
	if c == other {
		return true
	}
	if c == nil || other == nil {
		return false
	}
	return bytes.Equal(c.Encoded, other.Encoded)
}

type algID struct {
	oid        string
	parameters *asn1Node
}

func parseAlgorithmIdentifier(node asn1Node, what string) (algID, error) {
	fields := derContents(node, what)
	oidNode, err := fields.readTag(asn1TagOID)
	if err != nil {
		return algID{}, err
	}
	oid, err := derOID(oidNode, what)
	if err != nil {
		return algID{}, err
	}
	var params *asn1Node
	if !fields.atEnd() {
		p, err := fields.readAny()
		if err != nil {
			return algID{}, err
		}
		params = &p
	}
	if err := fields.expectEnd(); err != nil {
		return algID{}, err
	}
	return algID{oid: oid, parameters: params}, nil
}

func expectNoParameters(id algID, what string) error {
	if id.parameters != nil && id.parameters.tag != asn1TagNull {
		return newErrorf("%s: carries unexpected parameters beside '%s'", what, id.oid)
	}
	return nil
}

func parseTaggedAlgorithm(node asn1Node, what string) (algID, error) {
	w := derContents(node, what)
	seq, err := w.readTag(asn1TagSequence)
	if err != nil {
		return algID{}, err
	}
	id, err := parseAlgorithmIdentifier(seq, what)
	if err != nil {
		return algID{}, err
	}
	if err := w.expectEnd(); err != nil {
		return algID{}, err
	}
	return id, nil
}

func parseTaggedInt64(node asn1Node, what string) (int64, error) {
	w := derContents(node, what)
	intNode, err := w.readTag(asn1TagInteger)
	if err != nil {
		return 0, err
	}
	val, err := derInteger(intNode, what)
	if err != nil {
		return 0, err
	}
	if err := w.expectEnd(); err != nil {
		return 0, err
	}
	if !val.IsInt64() {
		return 0, newErrorf("%s: integer out of int64 range", what)
	}
	return val.Int64(), nil
}

func signatureAlgorithmOf(id algID, what string) (Algorithm, error) {
	if id.oid == oidRSASSAPSS {
		return rsassaPSSAlgorithm(id.parameters, what, false)
	}
	alg, ok := signatureAlgorithmByOID(id.oid)
	if !ok {
		return 0, newErrorf("%s: unsupported signature algorithm OID '%s'", what, id.oid)
	}
	if alg.Family() == FamilyRSAPKCS1 {
		if err := expectNoParameters(id, what+": signature algorithm"); err != nil {
			return 0, err
		}
	}
	if alg.Family() == FamilyComposite && id.parameters != nil {
		return 0, newErrorf("%s: composite signature algorithm '%s' must have absent parameters [RFC 10073]", what, alg.Name())
	}
	return alg, nil
}

func rsassaPSSAlgorithm(params *asn1Node, what string, forKey bool) (Algorithm, error) {
	where := what + ": RSASSA-PSS parameters"
	if params == nil {
		return 0, newErrorf("%s: RSASSA-PSS signature parameters must be present [RFC 4055, Section 3.1]", what)
	}
	if params.tag != asn1TagSequence {
		return 0, newErrorf("%s: expected SEQUENCE", where)
	}
	fields := derContents(*params, where)
	hashNode, err := fields.readOptional(asn1ContextTag(0))
	if err != nil {
		return 0, err
	}
	mgfNode, err := fields.readOptional(asn1ContextTag(1))
	if err != nil {
		return 0, err
	}
	saltNode, err := fields.readOptional(asn1ContextTag(2))
	if err != nil {
		return 0, err
	}
	trailerNode, err := fields.readOptional(asn1ContextTag(3))
	if err != nil {
		return 0, err
	}
	if err := fields.expectEnd(); err != nil {
		return 0, err
	}
	if hashNode == nil {
		return 0, newErrorf("%s: missing hashAlgorithm (defaults to SHA-1)", where)
	}
	if mgfNode == nil {
		return 0, newErrorf("%s: missing maskGenAlgorithm (defaults to MGF1-SHA-1)", where)
	}
	hashID, err := parseTaggedAlgorithm(*hashNode, where+": hashAlgorithm")
	if err != nil {
		return 0, err
	}
	if err := expectNoParameters(hashID, where+": hashAlgorithm"); err != nil {
		return 0, err
	}
	alg, digestSize, ok := rsassaPSSHashByOID(hashID.oid)
	if !ok {
		return 0, newErrorf("%s: unsupported RSASSA-PSS hash '%s'", where, hashID.oid)
	}
	mgf, err := parseTaggedAlgorithm(*mgfNode, where+": maskGenAlgorithm")
	if err != nil {
		return 0, err
	}
	if mgf.oid != oidMGF1 {
		return 0, newErrorf("%s: unsupported MGF '%s'", where, mgf.oid)
	}
	if mgf.parameters == nil || mgf.parameters.tag != asn1TagSequence {
		return 0, newErrorf("%s: MGF1 missing hash parameter", where)
	}
	mgfHash, err := parseAlgorithmIdentifier(*mgf.parameters, where+": MGF1 hash")
	if err != nil {
		return 0, err
	}
	if err := expectNoParameters(mgfHash, where+": MGF1 hash"); err != nil {
		return 0, err
	}
	if mgfHash.oid != hashID.oid {
		return 0, newErrorf("%s: hashAlgorithm '%s' differs from MGF1 hash '%s'", where, hashID.oid, mgfHash.oid)
	}

	trailer := int64(1)
	if trailerNode != nil {
		trailer, err = parseTaggedInt64(*trailerNode, where+": trailerField")
		if err != nil {
			return 0, err
		}
	}
	if trailer != 1 {
		return 0, newErrorf("%s: trailerField must be 1, got %d", where, trailer)
	}

	saltLen := int64(20)
	if saltNode != nil {
		saltLen, err = parseTaggedInt64(*saltNode, where+": saltLength")
		if err != nil {
			return 0, err
		}
	}
	if !forKey && saltLen != int64(digestSize) {
		return 0, newErrorf("%s: signature saltLength %d must equal digest size %d", where, saltLen, digestSize)
	}
	if forKey && saltLen > int64(digestSize) {
		return 0, newErrorf("%s: key saltLength floor %d exceeds digest size %d", where, saltLen, digestSize)
	}
	return alg, nil
}

func parseSubjectPublicKey(node asn1Node, what string) (*Key, bool, error) {
	fields := derContents(node, what+": subjectPublicKeyInfo")
	algNode, err := fields.readTag(asn1TagSequence)
	if err != nil {
		return nil, false, err
	}
	alg, err := parseAlgorithmIdentifier(algNode, what+": public key algorithm")
	if err != nil {
		return nil, false, err
	}
	bitNode, err := fields.readTag(asn1TagBitString)
	if err != nil {
		return nil, false, err
	}
	bits, err := derBitString(bitNode, what+": public key")
	if err != nil {
		return nil, false, err
	}
	if err := fields.expectEnd(); err != nil {
		return nil, false, err
	}
	restricted := alg.oid == oidRSASSAPSS
	key, err := parsePublicKeyOf(alg, bits, what)
	if err != nil {
		return nil, false, err
	}
	return key, restricted, nil
}

func parsePublicKeyOf(alg algID, bits []byte, what string) (*Key, error) {
	switch alg.oid {
	case oidECPublicKey:
		if alg.parameters == nil {
			return nil, newErrorf("%s: EC public key does not name its curve", what)
		}
		if alg.parameters.tag != asn1TagOID {
			return nil, newErrorf("%s: EC public key parameters must be a named curve OID", what)
		}
		oid, err := derOID(*alg.parameters, what+": curve OID")
		if err != nil {
			return nil, err
		}
		curve, ok := CurveFromOID(oid)
		if !ok {
			return nil, newErrorf("%s: unsupported EC curve OID '%s'", what, oid)
		}
		return parseECPublicKey(curve, bits, what)
	case oidRSAEncryption:
		if err := expectNoParameters(alg, what+": RSA public key algorithm"); err != nil {
			return nil, err
		}
		return parseRSASPKIPublicKey(bits, what, nil)
	case oidRSASSAPSS:
		var restrictedAlg *Algorithm
		if alg.parameters != nil {
			a, err := rsassaPSSAlgorithm(alg.parameters, what, true)
			if err != nil {
				return nil, err
			}
			restrictedAlg = &a
		}
		return parseRSASPKIPublicKey(bits, what, restrictedAlg)
	case oidEd25519:
		a := AlgEd25519
		return NewOKPPublicKey(CurveEd25519, bits, KeyParts{Algorithm: &a})
	case oidEd448:
		a := AlgEd448
		return NewOKPPublicKey(CurveEd448, bits, KeyParts{Algorithm: &a})
	case oidMLDSA44:
		return NewAKPPublicKey(AlgMLDSA44, bits, KeyParts{})
	case oidMLDSA65:
		return NewAKPPublicKey(AlgMLDSA65, bits, KeyParts{})
	case oidMLDSA87:
		return NewAKPPublicKey(AlgMLDSA87, bits, KeyParts{})
	case oidMLDSA44Ed25519:
		if alg.parameters != nil {
			return nil, newErrorf("%s: composite key must have absent parameters [RFC 10073]", what)
		}
		return NewAKPPublicKey(AlgMLDSA44Ed25519, bits, KeyParts{})
	default:
		return nil, newErrorf("%s: unsupported public key type OID '%s'", what, alg.oid)
	}
}

func parseRSASPKIPublicKey(bits []byte, what string, alg *Algorithm) (*Key, error) {
	where := what + ": RSA public key"
	outer := newDerCursor(bits, where)
	seq, err := outer.readTag(asn1TagSequence)
	if err != nil {
		return nil, err
	}
	if err := outer.expectEnd(); err != nil {
		return nil, err
	}
	fields := derContents(seq, where)
	nNode, err := fields.readTag(asn1TagInteger)
	if err != nil {
		return nil, err
	}
	n, err := derUnsignedInteger(nNode, where+": modulus")
	if err != nil {
		return nil, err
	}
	eNode, err := fields.readTag(asn1TagInteger)
	if err != nil {
		return nil, err
	}
	e, err := derUnsignedInteger(eNode, where+": publicExponent")
	if err != nil {
		return nil, err
	}
	if err := fields.expectEnd(); err != nil {
		return nil, err
	}
	return NewRSAPublicKey(n, e, KeyParts{Algorithm: alg})
}

func parseECPublicKey(curve Curve, point []byte, what string) (*Key, error) {
	w := curve.FieldSize()
	if len(point) == 0 {
		return nil, newErrorf("%s: empty EC public key point", what)
	}
	switch point[0] {
	case 0x04:
		if len(point) != 1+2*w {
			return nil, newErrorf("%s: uncompressed EC point must be %d bytes, got %d", what, 1+2*w, len(point))
		}
		return NewEC2PublicKey(curve, point[1:1+w], point[1+w:], KeyParts{})
	case 0x02, 0x03:
		if len(point) != 1+w {
			return nil, newErrorf("%s: compressed EC point must be %d bytes, got %d", what, 1+w, len(point))
		}
		return NewEC2CompressedPublicKey(curve, point[1:], point[0] == 0x03, KeyParts{})
	default:
		return nil, newErrorf("%s: unsupported EC point prefix 0x%02x", what, point[0])
	}
}

func rawECDSASignature(der []byte, curve *Curve, subject string) ([]byte, error) {
	if curve == nil {
		return nil, newErrorf("Cannot decode ECDSA signature of '%s' without issuer curve!", subject)
	}
	w := curve.OrderSize()
	what := fmt.Sprintf("ECDSA signature of '%s'", subject)
	outer := newDerCursor(der, what)
	seq, err := outer.readTag(asn1TagSequence)
	if err != nil {
		return nil, err
	}
	if err := outer.expectEnd(); err != nil {
		return nil, err
	}
	fields := derContents(seq, what)
	rNode, err := fields.readTag(asn1TagInteger)
	if err != nil {
		return nil, err
	}
	r, err := derUnsignedInteger(rNode, what+": r")
	if err != nil {
		return nil, err
	}
	sNode, err := fields.readTag(asn1TagInteger)
	if err != nil {
		return nil, err
	}
	s, err := derUnsignedInteger(sNode, what+": s")
	if err != nil {
		return nil, err
	}
	if err := fields.expectEnd(); err != nil {
		return nil, err
	}
	if len(r) > w || len(s) > w {
		return nil, newErrorf("%s: r or s exceeds order width %d", what, w)
	}
	raw := make([]byte, 2*w)
	copy(raw[w-len(r):w], r)
	copy(raw[2*w-len(s):], s)
	return raw, nil
}

type parsedExtensions struct {
	basicConstraints      *BasicConstraints
	keyUsage              []bool
	extendedKeyUsage      []string
	hasExtendedKeyUsage   bool
	certificatePolicies   []string
	hasCertPolicies       bool
	subjectAltNames       []GeneralName
	hasSubjectAltName     bool
	nameConstraints       *NameConstraints
	unsupportedExtensions []string
	criticalExtensions    []string
}

func parseExtensions(node asn1Node, what string) (parsedExtensions, error) {
	wrapper := derContents(node, what+": extensions")
	seqNode, err := wrapper.readTag(asn1TagSequence)
	if err != nil {
		return parsedExtensions{}, err
	}
	if err := wrapper.expectEnd(); err != nil {
		return parsedExtensions{}, err
	}
	list := derContents(seqNode, what+": extensions")
	var res parsedExtensions
	seen := make(map[string]bool)

	for !list.atEnd() {
		extNode, err := list.readTag(asn1TagSequence)
		if err != nil {
			return parsedExtensions{}, err
		}
		ext := derContents(extNode, what+": extension")
		oidNode, err := ext.readTag(asn1TagOID)
		if err != nil {
			return parsedExtensions{}, err
		}
		oid, err := derOID(oidNode, what+": extension OID")
		if err != nil {
			return parsedExtensions{}, err
		}
		if seen[oid] {
			return parsedExtensions{}, newErrorf("%s: duplicate extension OID '%s' [RFC 5280]", what, oid)
		}
		seen[oid] = true

		isCritical := false
		if bn, err := ext.readOptional(asn1TagBoolean); err != nil {
			return parsedExtensions{}, err
		} else if bn != nil {
			isCritical, err = derBoolean(*bn, what+": criticality of '"+oid+"'")
			if err != nil {
				return parsedExtensions{}, err
			}
		}
		if isCritical {
			res.criticalExtensions = append(res.criticalExtensions, oid)
		}
		valNode, err := ext.readTag(asn1TagOctetString)
		if err != nil {
			return parsedExtensions{}, err
		}
		if err := ext.expectEnd(); err != nil {
			return parsedExtensions{}, err
		}

		switch oid {
		case oidBasicConstraints:
			bc, err := parseBasicConstraints(valNode, what)
			if err != nil {
				return parsedExtensions{}, err
			}
			res.basicConstraints = &bc
		case oidKeyUsage:
			ku, err := parseKeyUsage(valNode, what)
			if err != nil {
				return parsedExtensions{}, err
			}
			res.keyUsage = ku
		case oidExtKeyUsage, oidCertPolicies, oidSubjectAltName, oidNameConstraints:
			if err := parsePathExtension(&res, oid, valNode, isCritical); err != nil {
				return parsedExtensions{}, err
			}
		case oidPolicyMappings, oidPolicyConstraints, oidInhibitAnyPolicy:
			res.unsupportedExtensions = append(res.unsupportedExtensions, oid)
		default:
			if isCritical {
				res.unsupportedExtensions = append(res.unsupportedExtensions, oid)
			}
		}
	}
	return res, nil
}

func parseBasicConstraints(val asn1Node, what string) (BasicConstraints, error) {
	where := what + ": basicConstraints"
	outer := derContents(val, where)
	seqNode, err := outer.readTag(asn1TagSequence)
	if err != nil {
		return BasicConstraints{}, err
	}
	if err := outer.expectEnd(); err != nil {
		return BasicConstraints{}, err
	}
	seq := derContents(seqNode, where)
	ca := false
	if bn, err := seq.readOptional(asn1TagBoolean); err != nil {
		return BasicConstraints{}, err
	} else if bn != nil {
		ca, err = derBoolean(*bn, where)
		if err != nil {
			return BasicConstraints{}, err
		}
	}
	var pathLen *int
	if pn, err := seq.readOptional(asn1TagInteger); err != nil {
		return BasicConstraints{}, err
	} else if pn != nil {
		v, err := derInteger(*pn, where)
		if err != nil {
			return BasicConstraints{}, err
		}
		if !ca || !v.IsInt64() || v.Int64() < 0 {
			return BasicConstraints{}, newError("Invalid pathLenConstraint in basicConstraints!")
		}
		pl := int(v.Int64())
		pathLen = &pl
	}
	if err := seq.expectEnd(); err != nil {
		return BasicConstraints{}, err
	}
	return BasicConstraints{CertificateAuthority: ca, PathLength: pathLen}, nil
}

func parseKeyUsage(val asn1Node, what string) ([]bool, error) {
	where := what + ": keyUsage"
	outer := derContents(val, where)
	bsNode, err := outer.readTag(asn1TagBitString)
	if err != nil {
		return nil, err
	}
	unused, b, err := derBitStringRaw(bsNode, where)
	if err != nil {
		return nil, err
	}
	if err := outer.expectEnd(); err != nil {
		return nil, err
	}
	// X.690 §11.2.2: a BIT STRING with a NamedBitList must omit trailing zero bits.
	if len(b) > 0 && (b[len(b)-1]&(1<<unused)) == 0 {
		return nil, newErrorf("%s: a named DER BIT STRING must omit trailing zero bits", where)
	}
	totalBits := len(b)*8 - int(unused)
	bits := make([]bool, totalBits)
	for i := 0; i < totalBits; i++ {
		bits[i] = (b[i>>3] & (0x80 >> (i & 7))) != 0
	}
	return bits, nil
}

func parseGeneralName(node asn1Node, isConstraint bool) (*GeneralName, error) {
	if node.tag == asn1ContextTag(4) {
		inner := derContents(node, "directoryName")
		seq, err := inner.readTag(asn1TagSequence)
		if err != nil {
			return nil, err
		}
		name, err := parseX509Name(seq, "directoryName")
		if err != nil {
			return nil, err
		}
		if err := inner.expectEnd(); err != nil {
			return nil, err
		}
		return &GeneralName{Kind: GeneralNameDirectory, Directory: name}, nil
	}
	if node.tag == 0x87 {
		sz := len(node.content)
		ok := (isConstraint && (sz == 8 || sz == 32)) || (!isConstraint && (sz == 4 || sz == 16))
		if !ok {
			return nil, newError("Invalid iPAddress length in GeneralName!")
		}
		return &GeneralName{Kind: GeneralNameIP, IP: bytes.Clone(node.content)}, nil
	}
	if node.tag != 0x81 && node.tag != 0x82 && node.tag != 0x86 {
		return nil, nil
	}
	if len(node.content) == 0 {
		return nil, newError("Expected a non-empty ASCII GeneralName!")
	}
	for _, b := range node.content {
		if b < 33 || b > 126 {
			return nil, newError("Expected a non-empty ASCII GeneralName!")
		}
	}
	text := string(node.content)
	switch node.tag {
	case 0x81:
		return &GeneralName{Kind: GeneralNameEmail, Text: text}, nil
	case 0x82:
		return &GeneralName{Kind: GeneralNameDNS, Text: text}, nil
	default:
		return &GeneralName{Kind: GeneralNameURI, Text: text}, nil
	}
}

func parseSubtrees(node *asn1Node) ([]GeneralName, error) {
	if node == nil {
		return nil, nil
	}
	seq := derContents(*node, "GeneralSubtrees")
	var names []GeneralName
	for !seq.atEnd() {
		subNode, err := seq.readTag(asn1TagSequence)
		if err != nil {
			return nil, err
		}
		sub := derContents(subNode, "GeneralSubtree")
		gnNode, err := sub.readAny()
		if err != nil {
			return nil, err
		}
		gn, err := parseGeneralName(gnNode, true)
		if err != nil {
			return nil, err
		}
		if gn == nil {
			return nil, newError("Unsupported GeneralName in name constraints!")
		}
		if err := sub.expectEnd(); err != nil {
			return nil, err
		}
		names = append(names, *gn)
	}
	if len(names) == 0 {
		return nil, newError("Empty GeneralSubtrees in name constraints!")
	}
	return names, nil
}

func parsePathExtension(res *parsedExtensions, oid string, val asn1Node, isCritical bool) error {
	outer := derContents(val, oid)
	seqNode, err := outer.readTag(asn1TagSequence)
	if err != nil {
		return err
	}
	if err := outer.expectEnd(); err != nil {
		return err
	}
	seq := derContents(seqNode, oid)
	if seq.atEnd() {
		return newErrorf("Empty X.509 extension '%s'!", oid)
	}
	switch oid {
	case oidNameConstraints:
		pNode, err := seq.readOptional(asn1ContextTag(0))
		if err != nil {
			return err
		}
		permitted, err := parseSubtrees(pNode)
		if err != nil {
			return err
		}
		eNode, err := seq.readOptional(asn1ContextTag(1))
		if err != nil {
			return err
		}
		excluded, err := parseSubtrees(eNode)
		if err != nil {
			return err
		}
		if err := seq.expectEnd(); err != nil {
			return err
		}
		res.nameConstraints = &NameConstraints{Permitted: permitted, Excluded: excluded}
	case oidSubjectAltName:
		var names []GeneralName
		for !seq.atEnd() {
			n, err := seq.readAny()
			if err != nil {
				return err
			}
			gn, err := parseGeneralName(n, false)
			if err != nil {
				return err
			}
			if gn != nil {
				names = append(names, *gn)
			} else if isCritical {
				res.unsupportedExtensions = append(res.unsupportedExtensions, oid)
			}
		}
		res.subjectAltNames = names
		res.hasSubjectAltName = true
	case oidCertPolicies, oidExtKeyUsage:
		var ids []string
		seen := make(map[string]bool)
		for !seq.atEnd() {
			var id string
			if oid == oidCertPolicies {
				pSeqNode, err := seq.readTag(asn1TagSequence)
				if err != nil {
					return err
				}
				policy := derContents(pSeqNode, oid)
				idNode, err := policy.readTag(asn1TagOID)
				if err != nil {
					return err
				}
				id, err = derOID(idNode, oid)
				if err != nil {
					return err
				}
				if !policy.atEnd() {
					if _, err := policy.readTag(asn1TagSequence); err != nil {
						return err
					}
					if err := policy.expectEnd(); err != nil {
						return err
					}
					if isCritical {
						res.unsupportedExtensions = append(res.unsupportedExtensions, oid)
					}
				}
			} else {
				idNode, err := seq.readTag(asn1TagOID)
				if err != nil {
					return err
				}
				id, err = derOID(idNode, oid)
				if err != nil {
					return err
				}
			}
			if seen[id] {
				return newErrorf("Duplicate identifier '%s' in '%s'!", id, oid)
			}
			seen[id] = true
			ids = append(ids, id)
		}
		if oid == oidCertPolicies {
			res.certificatePolicies = ids
			res.hasCertPolicies = true
		} else {
			res.extendedKeyUsage = ids
			res.hasExtendedKeyUsage = true
		}
	}
	return nil
}

func permitsNames(constraints *NameConstraints, cert *X509Certificate) bool {
	names := make([]GeneralName, 0, len(cert.SubjectAltNames)+2)
	names = append(names, cert.SubjectAltNames...)
	if len(cert.Subject.Attributes) > 0 {
		names = append(names, GeneralName{Kind: GeneralNameDirectory, Directory: cert.Subject})
	}
	if !cert.HasSubjectAltName {
		for _, attr := range cert.Subject.Attributes {
			if attr.OID == oidEmailAddressAttr {
				names = append(names, GeneralName{Kind: GeneralNameEmail, Text: attr.Value})
			}
		}
	}

	for _, name := range names {
		var permitted, excluded []GeneralName
		for _, b := range constraints.Permitted {
			if b.Kind == name.Kind {
				permitted = append(permitted, b)
			}
		}
		for _, b := range constraints.Excluded {
			if b.Kind == name.Kind {
				excluded = append(excluded, b)
			}
		}
		if len(permitted) == 0 && len(excluded) == 0 {
			continue
		}
		if name.Kind == GeneralNameURI {
			h, ok := extractURIHostname(name.Text)
			if !ok || h == "" || strings.HasPrefix(h, "[") || isIPv4Literal(h) {
				return false
			}
		}
		if name.Kind == GeneralNameEmail {
			parts := strings.Split(name.Text, "@")
			if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
				return false
			}
		}
		for _, b := range excluded {
			if generalNameMatches(name, b) {
				return false
			}
		}
		if len(permitted) > 0 {
			matched := false
			for _, b := range permitted {
				if generalNameMatches(name, b) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
	}
	return true
}

func generalNameMatches(name, base GeneralName) bool {
	if name.Kind != base.Kind {
		return false
	}
	switch name.Kind {
	case GeneralNameDirectory:
		return name.Directory.IsWithin(base.Directory)
	case GeneralNameIP:
		sz := len(name.IP)
		if len(base.IP) != sz*2 {
			return false
		}
		for i := 0; i < sz; i++ {
			if (name.IP[i]^base.IP[i])&base.IP[sz+i] != 0 {
				return false
			}
		}
		return true
	case GeneralNameDNS:
		host := strings.TrimSuffix(strings.ToLower(name.Text), ".")
		constraint := strings.ToLower(base.Text)
		if strings.HasPrefix(constraint, ".") {
			return strings.HasSuffix(host, constraint)
		}
		return host == constraint || strings.HasSuffix(host, "."+constraint)
	case GeneralNameEmail:
		constraint := strings.ToLower(base.Text)
		hostLower := strings.ToLower(name.Text)
		at := strings.LastIndexByte(hostLower, '@')
		if at < 0 {
			return false
		}
		if cAt := strings.LastIndexByte(constraint, '@'); cAt >= 0 {
			return name.Text[:at] == base.Text[:cAt] && hostLower[at:] == constraint[cAt:]
		}
		domain := strings.TrimRight(hostLower[at+1:], ".")
		if strings.HasPrefix(constraint, ".") {
			return strings.HasSuffix(domain, constraint)
		}
		return domain == constraint
	case GeneralNameURI:
		h, ok := extractURIHostname(name.Text)
		if !ok {
			return false
		}
		host := strings.TrimSuffix(strings.ToLower(h), ".")
		constraint := strings.ToLower(base.Text)
		if strings.HasPrefix(constraint, ".") {
			return strings.HasSuffix(host, constraint)
		}
		return host == constraint
	default:
		return false
	}
}

func extractURIHostname(uri string) (string, bool) {
	_, rest, ok := strings.Cut(uri, "://")
	if !ok {
		return "", false
	}
	authority := rest
	if idx := strings.IndexAny(authority, "/?#"); idx >= 0 {
		authority = authority[:idx]
	}
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		authority = authority[at+1:]
	}
	if strings.HasPrefix(authority, "[") {
		return authority, true
	}
	host := authority
	if colon := strings.IndexByte(host, ':'); colon >= 0 {
		host = host[:colon]
	}
	if host == "" {
		return "", false
	}
	return host, true
}

func isIPv4Literal(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if (s[i] < '0' || s[i] > '9') && s[i] != '.' {
			return false
		}
	}
	return true
}
