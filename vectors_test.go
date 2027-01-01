// Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	mcbor "github.com/Vanaheimr/MetrologicalCBOR.GO"
)

func conformanceVectorsDir(t *testing.T) string {
	t.Helper()
	if env := os.Getenv("COSE_CONFORMANCE_VECTORS"); env != "" {
		return env
	}
	cand := filepath.Join("..", "..", "vectors")
	if info, err := os.Stat(cand); err == nil && info.IsDir() {
		return cand
	}
	t.Skip("conformance vectors directory not present (standalone checkout)")
	return ""
}

func loadJSONFile[T any](t *testing.T, path string) T {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	return out
}

func decodeHexStrict(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func TestConformanceSign1Messages(t *testing.T) {
	dir := conformanceVectorsDir(t)
	type sign1MsgCase struct {
		ID        string `json:"id"`
		Class     string `json:"class"`
		Message   string `json:"message"`
		Algorithm string `json:"algorithm"`
		Curve     string `json:"curve"`
		PublicKey string `json:"publicKey"`
		Expected  string `json:"expected"`
	}
	suite := loadJSONFile[struct {
		Cases []sign1MsgCase `json:"cases"`
	}](t, filepath.Join(dir, "cose-sign1-messages.json"))

	for _, tc := range suite.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			alg, ok := AlgorithmFromName(tc.Algorithm)
			if !ok {
				t.Fatalf("unknown alg %q", tc.Algorithm)
			}
			curve, ok := CurveFromName(tc.Curve)
			if !ok {
				t.Fatalf("unknown curve %q", tc.Curve)
			}
			msg, err := ParseSign1Bytes(decodeHexStrict(t, tc.Message))
			if err != nil {
				if tc.Expected == "reject" {
					return
				}
				t.Fatalf("ParseSign1Bytes failed: %v", err)
			}
			pubKey, err := NewOKPPublicKey(curve, decodeHexStrict(t, tc.PublicKey), KeyParts{Algorithm: &alg})
			if err != nil {
				if tc.Expected == "reject" {
					return
				}
				t.Fatalf("NewOKPPublicKey failed: %v", err)
			}
			v := msg.Verify(pubKey)
			if tc.Class == "normative" {
				wantAccept := tc.Expected == "accept"
				if v.Verified != wantAccept {
					t.Fatalf("normative %s: got verified=%v (%s), want %v", tc.ID, v.Verified, v.Reason, wantAccept)
				}
			}
		})
	}
}

func TestConformanceLimits(t *testing.T) {
	dir := conformanceVectorsDir(t)
	type limitCase struct {
		ID       string `json:"id"`
		Class    string `json:"class"`
		Parser   string `json:"parser"`
		Message  string `json:"message"`
		Limit    string `json:"limit"`
		Maximum  int    `json:"maximum"`
		Expected string `json:"expected"`
	}
	suite := loadJSONFile[struct {
		Cases []limitCase `json:"cases"`
	}](t, filepath.Join(dir, "cose-limits.json"))

	for _, tc := range suite.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			lim := DefaultParseLimits()
			switch tc.Limit {
			case "maxMessageBytes":
				lim.MaxMessageBytes = tc.Maximum
			case "maxStringBytes":
				lim.MaxStringBytes = tc.Maximum
			case "maxDepth":
				lim.MaxDepth = tc.Maximum
			case "maxItems":
				lim.MaxItems = tc.Maximum
			case "maxSignatures":
				lim.MaxSignatures = tc.Maximum
			case "maxRecipients":
				lim.MaxRecipients = tc.Maximum
			case "maxRecipientDepth":
				lim.MaxRecipientDepth = tc.Maximum
			default:
				t.Fatalf("unknown limit %q", tc.Limit)
			}

			raw := decodeHexStrict(t, tc.Message)
			parseWire := func() error {
				switch tc.Parser {
				case "sign1":
					_, err := ParseSign1Bytes(raw, lim)
					return err
				case "sign":
					_, err := ParseSignBytes(raw, lim)
					return err
				case "mac0":
					_, err := ParseMac0Bytes(raw, lim)
					return err
				case "mac":
					_, err := ParseMacBytes(raw, lim)
					return err
				case "encrypt0":
					_, err := ParseEncrypt0Bytes(raw, lim)
					return err
				case "encrypt":
					_, err := ParseEncryptBytes(raw, lim)
					return err
				default:
					t.Fatalf("unknown parser %q", tc.Parser)
					return nil
				}
			}

			err := parseWire()
			wantAccept := tc.Expected == "accept"
			if (err == nil) != wantAccept {
				t.Fatalf("wire %s: got err=%v, want accept=%v", tc.ID, err, wantAccept)
			}

			// Also test decoded-tree Parse*CBOR when wire decoded under default limits.
			// (Skip chunk-head-only cases where decoded tree differs from wire chunking.)
			if !strings.Contains(tc.ID, "chunk") && tc.Limit != "maxMessageBytes" {
				if val, derr := decodeLenient(raw, DefaultParseLimits()); derr == nil {
					var cerr error
					switch tc.Parser {
					case "sign1":
						_, cerr = ParseSign1CBOR(val, lim)
					case "sign":
						_, cerr = ParseSignCBOR(val, lim)
					case "mac0":
						_, cerr = ParseMac0CBOR(val, lim)
					case "mac":
						_, cerr = ParseMacCBOR(val, lim)
					case "encrypt0":
						_, cerr = ParseEncrypt0CBOR(val, lim)
					case "encrypt":
						_, cerr = ParseEncryptCBOR(val, lim)
					}
					if (cerr == nil) != wantAccept {
						t.Fatalf("cbor %s: got err=%v, want accept=%v", tc.ID, cerr, wantAccept)
					}
				}
			}
		})
	}
}

func TestConformanceCrit(t *testing.T) {
	dir := conformanceVectorsDir(t)
	type critCase struct {
		ID             string   `json:"id"`
		Algorithm      string   `json:"algorithm"`
		Curve          string   `json:"curve"`
		KeyD           string   `json:"keyD"`
		Payload        string   `json:"payload"`
		Crit           []any    `json:"crit"`
		CritInUnprot   bool     `json:"critUnprotected"`
		ProtectedExtra [][2]any `json:"protectedExtra"`
		UnprotExtra    [][2]any `json:"unprotectedExtra"`
		Expected       string   `json:"expected"`
	}
	suite := loadJSONFile[struct {
		Cases []critCase `json:"cases"`
	}](t, filepath.Join(dir, "cose-crit.json"))

	toCBORLabelOrVal := func(v any) mcbor.Value {
		switch x := v.(type) {
		case float64:
			return mcbor.Int64Value(int64(x))
		case string:
			return mcbor.TextValue(x)
		default:
			t.Fatalf("unsupported json value %T", v)
			return mcbor.NullValue()
		}
	}

	for _, tc := range suite.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			alg, _ := AlgorithmFromName(tc.Algorithm)
			curve, _ := CurveFromName(tc.Curve)
			key, err := NewEC2PrivateKey(curve, decodeHexStrict(t, tc.KeyD), KeyParts{Algorithm: &alg})
			if err != nil {
				t.Fatalf("key: %v", err)
			}
			prot := CreateHeaders(&alg, nil)
			unprot := EmptyHeaders()
			for _, kv := range tc.ProtectedExtra {
				prot, err = prot.Set(toCBORLabelOrVal(kv[0]), toCBORLabelOrVal(kv[1]))
				if err != nil {
					t.Fatalf("prot.Set: %v", err)
				}
			}
			for _, kv := range tc.UnprotExtra {
				unprot, err = unprot.Set(toCBORLabelOrVal(kv[0]), toCBORLabelOrVal(kv[1]))
				if err != nil {
					t.Fatalf("unprot.Set: %v", err)
				}
			}
			if tc.Crit != nil {
				items := make([]mcbor.Value, len(tc.Crit))
				for i, c := range tc.Crit {
					items[i] = toCBORLabelOrVal(c)
				}
				critVal := mcbor.ArrayValue(items)
				if tc.CritInUnprot {
					unprot, err = unprot.Set(IntLabel(HeaderCritical), critVal)
				} else {
					prot, err = prot.Set(IntLabel(HeaderCritical), critVal)
				}
				if err != nil {
					t.Fatalf("set crit: %v", err)
				}
			}
			msg, err := SignPayloadWithHeaders(decodeHexStrict(t, tc.Payload), key, prot, &unprot, nil, SignOptions{SkipCanonicalize: true})
			if err != nil {
				t.Fatalf("SignPayloadWithHeaders: %v", err)
			}
			pub, _ := key.PublicKey()
			v := msg.Verify(pub)
			wantAccept := tc.Expected == "accept"
			if v.Verified != wantAccept {
				t.Fatalf("%s: got verified=%v (%s), want %v", tc.ID, v.Verified, v.Reason, wantAccept)
			}
		})
	}
}

func TestConformanceMac0(t *testing.T) {
	dir := conformanceVectorsDir(t)
	type mac0Case struct {
		ID              string `json:"id"`
		Algorithm       string `json:"algorithm"`
		Key             string `json:"key"`
		KeyIdentifier   string `json:"keyIdentifier"`
		Payload         string `json:"payload"`
		ExternalAAD     string `json:"externalAad"`
		Detached        bool   `json:"detached"`
		Untagged        bool   `json:"untagged"`
		ExpectedMessage string `json:"expectedMessage"`
	}
	suite := loadJSONFile[struct {
		Cases []mac0Case `json:"cases"`
	}](t, filepath.Join(dir, "cose-mac0.json"))

	for _, tc := range suite.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			alg, ok := AlgorithmFromName(tc.Algorithm)
			if !ok {
				t.Fatalf("unknown alg %q", tc.Algorithm)
			}
			var kid []byte
			if tc.KeyIdentifier != "" {
				kid = decodeHexStrict(t, tc.KeyIdentifier)
			}
			key, err := NewSymmetricKey(decodeHexStrict(t, tc.Key), KeyParts{Algorithm: &alg, KeyIdentifier: kid})
			if err != nil {
				t.Fatalf("key: %v", err)
			}
			var aad []byte
			if tc.ExternalAAD != "" {
				aad = decodeHexStrict(t, tc.ExternalAAD)
			}
			payload := decodeHexStrict(t, tc.Payload)
			m, err := CreateMac0(payload, key, MacOptions{
				ExternalAAD:      aad,
				DetachPayload:    tc.Detached,
				Untagged:         tc.Untagged,
				SkipCanonicalize: true,
			})
			if err != nil {
				t.Fatalf("CreateMac0: %v", err)
			}
			wire, err := m.ToBytes()
			if err != nil {
				t.Fatalf("ToBytes: %v", err)
			}
			if tc.ExpectedMessage != "" {
				want := decodeHexStrict(t, tc.ExpectedMessage)
				if !bytes.Equal(wire, want) {
					t.Fatalf("wire mismatch:\ngot:  %x\nwant: %x", wire, want)
				}
			}
			rt, err := ParseMac0Bytes(wire)
			if err != nil {
				t.Fatalf("ParseMac0Bytes: %v", err)
			}
			var detached []byte
			if tc.Detached {
				detached = payload
			}
			if v := rt.Verify(key, MacVerifyOptions{ExternalAAD: aad, DetachedPayload: detached}); !v.Verified {
				t.Fatalf("Verify failed: %s", v.Reason)
			}
		})
	}
}

func TestConformanceECDH(t *testing.T) {
	dir := conformanceVectorsDir(t)
	type partySpec struct {
		Identity string `json:"identity"`
		Nonce    any    `json:"nonce"`
		Other    string `json:"other"`
	}
	type recSpec struct {
		Algorithm     string     `json:"algorithm"`
		Curve         string     `json:"curve"`
		Key           string     `json:"key"`
		PublicKey     string     `json:"publicKey"`
		Ephemeral     string     `json:"ephemeral"`
		KeyIdentifier string     `json:"keyIdentifier"`
		Certificate   string     `json:"certificate"`
		Salt          string     `json:"salt"`
		PartyU        *partySpec `json:"partyU"`
		PartyV        *partySpec `json:"partyV"`
	}
	type ecdhCase struct {
		ID              string    `json:"id"`
		Class           string    `json:"class"`
		Shape           string    `json:"shape"`
		Algorithm       string    `json:"algorithm"`
		IV              string    `json:"iv"`
		Key             string    `json:"key"`
		Payload         string    `json:"payload"`
		ExternalAAD     string    `json:"externalAad"`
		Recipients      []recSpec `json:"recipients"`
		Expected        string    `json:"expected"`
		ExpectedSecret  string    `json:"expectedSecret"`
		ExpectedContext string    `json:"expectedContext"`
		ExpectedKey     string    `json:"expectedKey"`
		ExpectedMessage string    `json:"expectedMessage"`
	}
	suite := loadJSONFile[struct {
		Cases []ecdhCase `json:"cases"`
	}](t, filepath.Join(dir, "cose-ecdh.json"))

	parseParty := func(p *partySpec) *PartyInfo {
		if p == nil {
			return nil
		}
		out := &PartyInfo{}
		if p.Identity != "" {
			out.Identity = decodeHexStrict(t, p.Identity)
		}
		if p.Other != "" {
			out.Other = decodeHexStrict(t, p.Other)
		}
		if p.Nonce != nil {
			switch v := p.Nonce.(type) {
			case string:
				out.Nonce = &PartyNonce{Bytes: decodeHexStrict(t, v)}
			case float64:
				out.Nonce = &PartyNonce{IsInt: true, Int: int64(v)}
			}
		}
		return out
	}

	for _, tc := range suite.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			contentAlg, ok := AlgorithmFromName(tc.Algorithm)
			if !ok {
				t.Fatalf("unknown alg %q", tc.Algorithm)
			}
			var aad []byte
			if tc.ExternalAAD != "" {
				aad = decodeHexStrict(t, tc.ExternalAAD)
			}
			payload := decodeHexStrict(t, tc.Payload)

			var recs []*Recipient
			var recPrivKeys []*Key
			var contentKey *Key

			if tc.Key != "" {
				var err error
				contentKey, err = NewSymmetricKey(decodeHexStrict(t, tc.Key), KeyParts{Algorithm: &contentAlg})
				if err != nil {
					t.Fatalf("contentKey: %v", err)
				}
			}

			var buildErr error
			for _, rs := range tc.Recipients {
				rAlg, ok := AlgorithmFromName(rs.Algorithm)
				if !ok {
					t.Fatalf("unknown rec alg %q", rs.Algorithm)
				}
				curve, ok := CurveFromName(rs.Curve)
				if !ok {
					t.Fatalf("unknown curve %q", rs.Curve)
				}
				var kid []byte
				if rs.KeyIdentifier != "" {
					kid = decodeHexStrict(t, rs.KeyIdentifier)
				}
				var recPub *Key
				if rs.PublicKey != "" {
					pubBytes := decodeHexStrict(t, rs.PublicKey)
					if curve.KeyType() == KeyTypeOKP {
						recPub, buildErr = NewOKPPublicKey(curve, pubBytes, KeyParts{KeyIdentifier: kid})
					} else if len(pubBytes) > 0 && pubBytes[0] == 0x04 {
						fs := curve.FieldSize()
						recPub, buildErr = NewEC2PublicKey(curve, pubBytes[1:1+fs], pubBytes[1+fs:], KeyParts{KeyIdentifier: kid})
					} else {
						buildErr = newError("invalid public key encoding")
					}
					if buildErr != nil {
						break
					}
				} else {
					var rk *Key
					rk, buildErr = NewEC2PrivateKey(curve, decodeHexStrict(t, rs.Key), KeyParts{KeyIdentifier: kid})
					if buildErr != nil {
						break
					}
					recPrivKeys = append(recPrivKeys, rk)
					recPub, _ = rk.PublicKey()
				}

				eph, err := NewEC2PrivateKey(curve, decodeHexStrict(t, rs.Ephemeral), KeyParts{})
				if err != nil {
					buildErr = err
					break
				}

				if tc.ExpectedSecret != "" && len(tc.Recipients) == 1 {
					pubB, _ := recPub.publicKeyBytes()
					privB, _ := eph.privateKeyBytes()
					sec, err := ecdhSharedSecret(curve, privB, pubB)
					if err != nil {
						buildErr = err
						break
					}
					if want := decodeHexStrict(t, tc.ExpectedSecret); !bytes.Equal(sec, want) {
						t.Fatalf("secret mismatch:\ngot:  %x\nwant: %x", sec, want)
					}
				}

				opts := ECDHRecipientOptions{
					KeyIdentifier: kid,
					PartyU:        parseParty(rs.PartyU),
					PartyV:        parseParty(rs.PartyV),
				}
				if rs.Salt != "" {
					opts.Salt = decodeHexStrict(t, rs.Salt)
				}
				if rs.Certificate != "" {
					cert, err := ParseX509Certificate(decodeHexStrict(t, rs.Certificate))
					if err != nil {
						buildErr = err
						break
					}
					tp, err := CertificateHashFromCert(cert, AlgSHA256)
					if err != nil {
						buildErr = err
						break
					}
					opts.CertificateThumbprint = tp
				}

				if rAlg.Family() == FamilyECDHDirect {
					agreed, err := ECDHDirectRecipient(recPub, eph, contentAlg, rAlg, opts)
					if err != nil {
						buildErr = err
						break
					}
					if tc.ExpectedKey != "" {
						if want := decodeHexStrict(t, tc.ExpectedKey); !bytes.Equal(agreed.ContentKey.K, want) {
							t.Fatalf("derived key mismatch:\ngot:  %x\nwant: %x", agreed.ContentKey.K, want)
						}
					}
					contentKey = agreed.ContentKey
					recs = append(recs, agreed.Recipient)
				} else {
					rec, err := ECDHKeyWrapRecipient(contentKey.K, recPub, eph, rAlg, opts)
					if err != nil {
						buildErr = err
						break
					}
					recs = append(recs, rec)
				}
			}

			if tc.Expected == "reject" {
				if buildErr == nil {
					t.Fatalf("expected reject, but ECDH recipient succeeded!")
				}
				return
			}
			if buildErr != nil {
				t.Fatalf("unexpected build error: %v", buildErr)
			}

			switch tc.Shape {
			case "encrypt":
				msg, err := EncryptPayload(payload, contentKey, recs, EncryptOptions{
					IV:          decodeHexStrict(t, tc.IV),
					ExternalAAD: aad,
				})
				if err != nil {
					t.Fatalf("EncryptPayload: %v", err)
				}
				wire, err := msg.ToBytes()
				if err != nil {
					t.Fatalf("ToBytes: %v", err)
				}
				if tc.ExpectedMessage != "" {
					if want := decodeHexStrict(t, tc.ExpectedMessage); !bytes.Equal(wire, want) {
						t.Fatalf("expectedMessage mismatch:\ngot:  %x\nwant: %x", wire, want)
					}
				}
				rt, err := ParseEncryptBytes(wire)
				if err != nil {
					t.Fatalf("ParseEncryptBytes: %v", err)
				}
				for _, rk := range recPrivKeys {
					dec := rt.Decrypt(rk, DecryptOptions{ExternalAAD: aad})
					if !dec.Decrypted || !bytes.Equal(dec.Plaintext, payload) {
						t.Fatalf("Decrypt failed: %s", dec.Reason)
					}
				}
			case "mac":
				msg, err := CreateMac(payload, contentKey, recs, MacOptions{
					ExternalAAD:      aad,
					SkipCanonicalize: true,
				})
				if err != nil {
					t.Fatalf("CreateMac: %v", err)
				}
				wire, err := msg.ToBytes()
				if err != nil {
					t.Fatalf("ToBytes: %v", err)
				}
				if tc.ExpectedMessage != "" {
					if want := decodeHexStrict(t, tc.ExpectedMessage); !bytes.Equal(wire, want) {
						t.Fatalf("expectedMessage mismatch:\ngot:  %x\nwant: %x", wire, want)
					}
				}
				rt, err := ParseMacBytes(wire)
				if err != nil {
					t.Fatalf("ParseMacBytes: %v", err)
				}
				for _, rk := range recPrivKeys {
					if v := rt.Verify(rk, MacVerifyOptions{ExternalAAD: aad}); !v.Verified {
						t.Fatalf("Mac.Verify failed: %s", v.Reason)
					}
				}
			}
		})
	}
}

func TestConformanceX509MessagesAndSigners(t *testing.T) {
	dir := conformanceVectorsDir(t)

	// Load X.509 corpus certificates.
	corpus := loadJSONFile[struct {
		ValidateAt   string            `json:"validateAt"`
		Certificates map[string]string `json:"certificates"`
	}](t, filepath.Join(dir, "cose-x509-corpus.json"))

	corpusCerts := make(map[string]*X509Certificate, len(corpus.Certificates))
	for name, derHex := range corpus.Certificates {
		c, err := ParseX509Certificate(decodeHexStrict(t, derHex))
		if err != nil {
			t.Fatalf("parse corpus cert %q: %v", name, err)
		}
		corpusCerts[name] = c
	}

	atTS, err := ParseISO8601UTC(corpus.ValidateAt)
	if err != nil {
		t.Fatalf("bad corpus validateAt %q: %v", corpus.ValidateAt, err)
	}

	// 1. cose-x509-messages.json
	type x509MsgCase struct {
		ID                          string   `json:"id"`
		Class                       string   `json:"class"`
		Message                     string   `json:"message"`
		TrustAnchors                []string `json:"trustAnchors"`
		AnchorCertificates          []string `json:"anchorCertificates"`
		Expected                    string   `json:"expected"`
		At                          string   `json:"at"`
		RequiredExtendedKeyUsage    string   `json:"requiredExtendedKeyUsage"`
		RequiredCertificatePolicy   string   `json:"requiredCertificatePolicy"`
		MaxCertificates             *int     `json:"maxCertificates"`
		ExpectedAlgorithm           string   `json:"expectedAlgorithm"`
		RequireProtectedCertificate bool     `json:"requireProtectedCertificate"`
	}
	msgSuite := loadJSONFile[struct {
		Cases []x509MsgCase `json:"cases"`
	}](t, filepath.Join(dir, "cose-x509-messages.json"))

	for _, tc := range msgSuite.Cases {
		t.Run("msg/"+tc.ID, func(t *testing.T) {
			var anchors []*X509Certificate
			for _, name := range tc.TrustAnchors {
				c, ok := corpusCerts[name]
				if !ok {
					t.Fatalf("unknown trust anchor %q", name)
				}
				anchors = append(anchors, c)
			}
			for _, rawHex := range tc.AnchorCertificates {
				c, err := ParseX509Certificate(decodeHexStrict(t, rawHex))
				if err != nil {
					if tc.Expected == "reject" {
						return
					}
					t.Fatalf("parse anchor cert: %v", err)
				}
				anchors = append(anchors, c)
			}

			msg, err := ParseSign1Bytes(decodeHexStrict(t, tc.Message))
			if err != nil {
				if tc.Expected == "reject" {
					return
				}
				t.Fatalf("ParseSign1Bytes: %v", err)
			}

			ts := atTS
			if tc.At != "" {
				ts, err = ParseISO8601UTC(tc.At)
				if err != nil {
					t.Fatalf("bad at %q: %v", tc.At, err)
				}
			}
			chainOpts := DefaultChainValidationOptions()
			chainOpts.At = &ts
			chainOpts.RequiredExtendedKeyUsage = tc.RequiredExtendedKeyUsage
			chainOpts.RequiredCertificatePolicy = tc.RequiredCertificatePolicy
			chainOpts.RequireProtectedCertificate = tc.RequireProtectedCertificate
			if tc.MaxCertificates != nil {
				chainOpts.MaxCertificates = *tc.MaxCertificates
			}

			verifyOpts := VerifyOptions{}
			if tc.ExpectedAlgorithm != "" {
				alg, ok := AlgorithmFromName(tc.ExpectedAlgorithm)
				if !ok {
					t.Fatalf("unknown expectedAlgorithm %q", tc.ExpectedAlgorithm)
				}
				verifyOpts.ExpectedAlgorithm = &alg
			}

			res := msg.VerifyWithCertificateChain(anchors, verifyOpts, chainOpts)
			if tc.Class == "normative" {
				wantAccept := tc.Expected == "accept"
				if res.Verified != wantAccept {
					t.Fatalf("normative %s: got verified=%v (%s), want %v", tc.ID, res.Verified, res.Reason, wantAccept)
				}
			}
		})
	}

	// 2. cose-x509-signers.json
	type x509SignersCase struct {
		ID                          string   `json:"id"`
		Class                       string   `json:"class"`
		Message                     string   `json:"message"`
		TrustAnchors                []string `json:"trustAnchors"`
		Verdicts                    []string `json:"verdicts"`
		RequireProtectedCertificate bool     `json:"requireProtectedCertificate"`
	}
	signerSuite := loadJSONFile[struct {
		Cases []x509SignersCase `json:"cases"`
	}](t, filepath.Join(dir, "cose-x509-signers.json"))

	for _, tc := range signerSuite.Cases {
		t.Run("signers/"+tc.ID, func(t *testing.T) {
			var anchors []*X509Certificate
			for _, name := range tc.TrustAnchors {
				anchors = append(anchors, corpusCerts[name])
			}
			msg, err := ParseSignBytes(decodeHexStrict(t, tc.Message))
			if err != nil {
				t.Fatalf("ParseSignBytes: %v", err)
			}
			if len(msg.Signatures) != len(tc.Verdicts) {
				t.Fatalf("signature count %d != verdicts %d", len(msg.Signatures), len(tc.Verdicts))
			}
			chainOpts := DefaultChainValidationOptions()
			chainOpts.At = &atTS
			chainOpts.RequireProtectedCertificate = tc.RequireProtectedCertificate
			for i, sig := range msg.Signatures {
				res := msg.VerifyWithCertificateChain(sig, anchors, VerifyOptions{}, chainOpts)
				if tc.Class == "normative" {
					wantAccept := tc.Verdicts[i] == "accept"
					if res.Verified != wantAccept {
						t.Fatalf("normative %s sig[%d]: got verified=%v (%s), want %v", tc.ID, i, res.Verified, res.Reason, wantAccept)
					}
				}
			}
		})
	}
}
