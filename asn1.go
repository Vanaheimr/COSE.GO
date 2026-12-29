// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// Universal ASN.1 DER tag constants.
const (
	asn1TagBoolean         byte = 0x01
	asn1TagInteger         byte = 0x02
	asn1TagBitString       byte = 0x03
	asn1TagOctetString     byte = 0x04
	asn1TagNull            byte = 0x05
	asn1TagOID             byte = 0x06
	asn1TagUTF8String      byte = 0x0c
	asn1TagPrintableString byte = 0x13
	asn1TagTeletexString   byte = 0x14
	asn1TagIA5String       byte = 0x16
	asn1TagUTCTime         byte = 0x17
	asn1TagGeneralizedTime byte = 0x18
	asn1TagUniversalString byte = 0x1c
	asn1TagBMPString       byte = 0x1e
	asn1TagSequence        byte = 0x30
	asn1TagSet             byte = 0x31
)

func asn1ContextTag(num byte) byte {
	return 0xa0 | num
}

type asn1Node struct {
	tag     byte
	content []byte
	encoded []byte
}

type derCursor struct {
	data []byte
	what string
	at   int
}

func newDerCursor(data []byte, what string) *derCursor {
	return &derCursor{data: data, what: what}
}

func (c *derCursor) atEnd() bool { return c.at >= len(c.data) }

func (c *derCursor) fail(reason string) error {
	return newErrorf("%s: %s", c.what, reason)
}

func (c *derCursor) read(expected *byte) (asn1Node, error) {
	start := c.at
	if c.at+2 > len(c.data) {
		return asn1Node{}, c.fail(fmt.Sprintf("a DER record needs at least two octets, and only %d remain", len(c.data)-c.at))
	}
	id := c.data[c.at]
	c.at++

	if id&0x1f == 0x1f {
		return asn1Node{}, c.fail("a DER identifier of more than one octet is not something a certificate contains")
	}
	if expected != nil && id != *expected {
		return asn1Node{}, c.fail(fmt.Sprintf("expected DER tag 0x%02x, found 0x%02x", *expected, id))
	}

	first := c.data[c.at]
	c.at++

	var length int
	switch {
	case first == 0x80:
		return asn1Node{}, c.fail("an indefinite length is BER, not DER")
	case first == 0xff:
		return asn1Node{}, c.fail("0xFF is not a valid DER length octet")
	case first < 0x80:
		length = int(first)
	default:
		count := int(first & 0x7f)
		if count > 8 {
			return asn1Node{}, c.fail(fmt.Sprintf("DER length of %d octets is too long", count))
		}
		if c.at+count > len(c.data) {
			return asn1Node{}, c.fail("long-form DER length runs past end of data")
		}
		if c.data[c.at] == 0x00 {
			return asn1Node{}, c.fail("DER length must not have a leading zero octet")
		}
		var rawLen uint64
		for i := 0; i < count; i++ {
			rawLen = (rawLen << 8) | uint64(c.data[c.at])
			c.at++
		}
		if rawLen < 0x80 {
			return asn1Node{}, c.fail(fmt.Sprintf("length %d must be encoded in short form", rawLen))
		}
		if rawLen > uint64(math.MaxInt) {
			return asn1Node{}, c.fail("DER length overflows int")
		}
		length = int(rawLen)
	}

	if length > len(c.data)-c.at {
		return asn1Node{}, c.fail(fmt.Sprintf("a record claims %d octets, and only %d remain", length, len(c.data)-c.at))
	}
	content := c.data[c.at : c.at+length]
	c.at += length
	return asn1Node{
		tag:     id,
		content: content,
		encoded: c.data[start:c.at],
	}, nil
}

func (c *derCursor) readTag(expected byte) (asn1Node, error) {
	return c.read(&expected)
}

func (c *derCursor) readAny() (asn1Node, error) {
	return c.read(nil)
}

func (c *derCursor) peekIs(expected byte) bool {
	return !c.atEnd() && c.data[c.at] == expected
}

func (c *derCursor) readOptional(expected byte) (*asn1Node, error) {
	if !c.peekIs(expected) {
		return nil, nil
	}
	n, err := c.readTag(expected)
	if err != nil {
		return nil, err
	}
	return &n, nil
}

func (c *derCursor) expectEnd() error {
	if !c.atEnd() {
		return c.fail(fmt.Sprintf("%d octets follow the structure and should not", len(c.data)-c.at))
	}
	return nil
}

func derContents(node asn1Node, what string) *derCursor {
	return newDerCursor(node.content, what)
}

func derInteger(node asn1Node, what string) (*big.Int, error) {
	b := node.content
	if len(b) == 0 {
		return nil, newErrorf("%s: DER INTEGER must not be empty", what)
	}
	if len(b) > 1 && ((b[0] == 0x00 && b[1]&0x80 == 0) || (b[0] == 0xff && b[1]&0x80 != 0)) {
		return nil, newErrorf("%s: DER INTEGER must be minimally encoded", what)
	}
	// Two's complement big-endian signed integer.
	if b[0]&0x80 == 0 {
		return new(big.Int).SetBytes(b), nil
	}
	// Negative: value = unsigned - 2^(8*len(b))
	unsigned := new(big.Int).SetBytes(b)
	shift := new(big.Int).Lsh(big.NewInt(1), uint(len(b)*8))
	return unsigned.Sub(unsigned, shift), nil
}

func derUnsignedInteger(node asn1Node, what string) ([]byte, error) {
	val, err := derInteger(node, what)
	if err != nil {
		return nil, err
	}
	if val.Sign() <= 0 {
		return nil, newErrorf("%s: expected a positive DER INTEGER", what)
	}
	b := node.content
	if b[0] == 0x00 {
		b = b[1:]
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out, nil
}

func derBitStringRaw(node asn1Node, what string) (byte, []byte, error) {
	content := node.content
	if len(content) == 0 {
		return 0, nil, newErrorf("%s: DER BIT STRING needs at least its unused-bit count", what)
	}
	unused := content[0]
	if unused > 7 {
		return 0, nil, newErrorf("%s: DER BIT STRING cannot have %d unused bits", what, unused)
	}
	if unused != 0 && len(content) == 1 {
		return 0, nil, newErrorf("%s: empty DER BIT STRING must declare 0 unused bits", what)
	}
	// X.690 §11.2.1: unused trailing bits in the last octet must be zero.
	if unused != 0 {
		mask := byte((1 << unused) - 1)
		if content[len(content)-1]&mask != 0 {
			return 0, nil, newErrorf("%s: unused bits in DER BIT STRING must be zero", what)
		}
	}
	return unused, content[1:], nil
}

func derBitString(node asn1Node, what string) ([]byte, error) {
	unused, b, err := derBitStringRaw(node, what)
	if err != nil {
		return nil, err
	}
	if unused != 0 {
		return nil, newErrorf("%s: expected octet-aligned BIT STRING, but %d bits are unused", what, unused)
	}
	return b, nil
}

func derBoolean(node asn1Node, what string) (bool, error) {
	if len(node.content) != 1 {
		return false, newErrorf("%s: DER BOOLEAN must be 1 octet", what)
	}
	switch node.content[0] {
	case 0x00:
		return false, nil
	case 0xff:
		return true, nil
	default:
		return false, newErrorf("%s: DER BOOLEAN must be 0x00 or 0xFF, found 0x%02x", what, node.content[0])
	}
}

func derOID(node asn1Node, what string) (string, error) {
	b := node.content
	if len(b) == 0 {
		return "", newErrorf("%s: DER OBJECT IDENTIFIER must not be empty", what)
	}
	var arcs []string
	val := new(big.Int)
	started := false
	forty := big.NewInt(40)
	eighty := big.NewInt(80)

	for i, octet := range b {
		if !started && octet == 0x80 {
			return "", newErrorf("%s: an arc of a DER OBJECT IDENTIFIER must be minimally encoded", what)
		}
		started = true
		val.Lsh(val, 7)
		val.Or(val, big.NewInt(int64(octet&0x7f)))

		if octet&0x80 != 0 {
			if i == len(b)-1 {
				return "", newErrorf("%s: DER OBJECT IDENTIFIER ends in the middle of an arc", what)
			}
			continue
		}

		if len(arcs) == 0 {
			var first int64
			switch {
			case val.Cmp(forty) < 0:
				first = 0
			case val.Cmp(eighty) < 0:
				first = 1
			default:
				first = 2
			}
			arcs = append(arcs, strconv.FormatInt(first, 10))
			second := new(big.Int).Sub(val, big.NewInt(first*40))
			arcs = append(arcs, second.String())
		} else {
			arcs = append(arcs, val.String())
		}
		val.SetInt64(0)
		started = false
	}
	return strings.Join(arcs, "."), nil
}

func derString(node asn1Node, what string) (string, error) {
	switch node.tag {
	case asn1TagUTF8String, asn1TagPrintableString, asn1TagIA5String:
		if !utf8.Valid(node.content) {
			return "", newErrorf("%s: content is not valid UTF-8", what)
		}
		return string(node.content), nil
	case asn1TagTeletexString:
		runes := make([]rune, len(node.content))
		for i, b := range node.content {
			runes[i] = rune(b)
		}
		return string(runes), nil
	case asn1TagBMPString:
		if len(node.content)%2 != 0 {
			return "", newErrorf("%s: BMPString must have even byte length", what)
		}
		units := make([]uint16, len(node.content)/2)
		for i := range units {
			units[i] = binary.BigEndian.Uint16(node.content[i*2:])
		}
		for i := 0; i < len(units); i++ {
			u := units[i]
			if u >= 0xD800 && u <= 0xDBFF {
				if i+1 >= len(units) || units[i+1] < 0xDC00 || units[i+1] > 0xDFFF {
					return "", newErrorf("%s: invalid UTF-16BE surrogate in BMPString", what)
				}
				i++
			} else if u >= 0xDC00 && u <= 0xDFFF {
				return "", newErrorf("%s: invalid UTF-16BE surrogate in BMPString", what)
			}
		}
		return string(utf16.Decode(units)), nil
	case asn1TagUniversalString:
		if len(node.content)%4 != 0 {
			return "", newErrorf("%s: UniversalString must have length divisible by 4", what)
		}
		var b strings.Builder
		for i := 0; i < len(node.content); i += 4 {
			cp := binary.BigEndian.Uint32(node.content[i:])
			if cp > utf8.MaxRune || (cp >= 0xD800 && cp <= 0xDFFF) {
				return "", newErrorf("%s: 0x%x is not a valid Unicode scalar", what, cp)
			}
			b.WriteRune(rune(cp))
		}
		return b.String(), nil
	default:
		return "", newErrorf("%s: 0x%02x is not a string type an X.509 name may use", what, node.tag)
	}
}

// UTCTimestamp represents a validated UTC timestamp with second precision (RFC 5280).
type UTCTimestamp struct {
	UnixSeconds int64
	Year        int
	Month       int
	Day         int
	Hour        int
	Minute      int
	Second      int
}

// NewUTCTimestamp validates calendar fields and constructs a UTCTimestamp.
func NewUTCTimestamp(year, month, day, hour, minute, second int) (UTCTimestamp, error) {
	if month < 1 || month > 12 || hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59 {
		return UTCTimestamp{}, newErrorf("Invalid UTC timestamp %04d-%02d-%02dT%02d:%02d:%02dZ!", year, month, day, hour, minute, second)
	}
	maxDay := daysInMonth(year, month)
	if day < 1 || day > maxDay {
		return UTCTimestamp{}, newErrorf("Invalid calendar date %04d-%02d-%02d!", year, month, day)
	}
	days := daysFromCivil(year, month, day)
	unix := days*86400 + int64(hour)*3600 + int64(minute)*60 + int64(second)
	return UTCTimestamp{
		UnixSeconds: unix,
		Year:        year,
		Month:       month,
		Day:         day,
		Hour:        hour,
		Minute:      minute,
		Second:      second,
	}, nil
}

// ParseISO8601UTC parses YYYY-MM-DDTHH:MM:SSZ (optional fractional seconds ignored).
func ParseISO8601UTC(text string) (UTCTimestamp, error) {
	s := strings.TrimSpace(text)
	if !strings.HasSuffix(s, "Z") {
		return UTCTimestamp{}, newErrorf("Expected UTC ISO-8601 timestamp ending in 'Z', got '%s'!", s)
	}
	core := strings.TrimSuffix(s, "Z")
	if dot := strings.IndexByte(core, '.'); dot >= 0 {
		core = core[:dot]
	}
	if len(core) != 19 || core[4] != '-' || core[7] != '-' || core[10] != 'T' || core[13] != ':' || core[16] != ':' {
		return UTCTimestamp{}, newErrorf("Invalid ISO-8601 UTC timestamp '%s'!", s)
	}
	year, err1 := strconv.Atoi(core[0:4])
	month, err2 := strconv.Atoi(core[5:7])
	day, err3 := strconv.Atoi(core[8:10])
	hour, err4 := strconv.Atoi(core[11:13])
	minute, err5 := strconv.Atoi(core[14:16])
	second, err6 := strconv.Atoi(core[17:19])
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || err6 != nil {
		return UTCTimestamp{}, newErrorf("Invalid ISO-8601 UTC timestamp '%s'!", s)
	}
	return NewUTCTimestamp(year, month, day, hour, minute, second)
}

// NowUTC returns the current UTC wall-clock time at second precision.
func NowUTC() UTCTimestamp {
	t := time.Now().UTC()
	ts, _ := NewUTCTimestamp(t.Year(), int(t.Month()), t.Day(), t.Hour(), t.Minute(), t.Second())
	return ts
}

// String formats the timestamp as YYYY-MM-DDTHH:MM:SSZ.
func (t UTCTimestamp) String() string {
	return fmt.Sprintf("%04d-%02d-%02dT%02d:%02d:%02dZ", t.Year, t.Month, t.Day, t.Hour, t.Minute, t.Second)
}

func isAllASCIIDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func derTime(node asn1Node, what string) (UTCTimestamp, error) {
	if !utf8.Valid(node.content) {
		return UTCTimestamp{}, newErrorf("%s: non-UTF-8 time value", what)
	}
	text := string(node.content)
	switch node.tag {
	case asn1TagUTCTime:
		if len(text) != 13 || text[12] != 'Z' || !isAllASCIIDigits(text[:12]) {
			return UTCTimestamp{}, newErrorf("%s: '%s' is not a DER UTCTime of the form YYMMDDHHMMSSZ", what, text)
		}
		yy, _ := strconv.Atoi(text[0:2])
		year := 2000 + yy
		if yy >= 50 {
			year = 1900 + yy
		}
		month, _ := strconv.Atoi(text[2:4])
		day, _ := strconv.Atoi(text[4:6])
		hour, _ := strconv.Atoi(text[6:8])
		minute, _ := strconv.Atoi(text[8:10])
		second, _ := strconv.Atoi(text[10:12])
		ts, err := NewUTCTimestamp(year, month, day, hour, minute, second)
		if err != nil {
			return UTCTimestamp{}, newErrorf("%s: '%s' is not a valid UTC time", what, text)
		}
		return ts, nil
	case asn1TagGeneralizedTime:
		if len(text) != 15 || text[14] != 'Z' || !isAllASCIIDigits(text[:14]) {
			return UTCTimestamp{}, newErrorf("%s: '%s' is not a DER GeneralizedTime of the form YYYYMMDDHHMMSSZ", what, text)
		}
		year, _ := strconv.Atoi(text[0:4])
		month, _ := strconv.Atoi(text[4:6])
		day, _ := strconv.Atoi(text[6:8])
		hour, _ := strconv.Atoi(text[8:10])
		minute, _ := strconv.Atoi(text[10:12])
		second, _ := strconv.Atoi(text[12:14])
		ts, err := NewUTCTimestamp(year, month, day, hour, minute, second)
		if err != nil {
			return UTCTimestamp{}, newErrorf("%s: '%s' is not a valid UTC time", what, text)
		}
		return ts, nil
	default:
		return UTCTimestamp{}, newErrorf("%s: 0x%02x is not a DER time tag", what, node.tag)
	}
}

func isLeapYear(year int) bool {
	return (year%4 == 0 && year%100 != 0) || year%400 == 0
}

func daysInMonth(year, month int) int {
	switch month {
	case 1, 3, 5, 7, 8, 10, 12:
		return 31
	case 4, 6, 9, 11:
		return 30
	case 2:
		if isLeapYear(year) {
			return 29
		}
		return 28
	default:
		return 0
	}
}

func daysFromCivil(year, month, day int) int64 {
	y := int64(year)
	if month <= 2 {
		y--
	}
	var era int64
	if y >= 0 {
		era = y / 400
	} else {
		era = (y - 399) / 400
	}
	yoe := uint64(y - era*400)
	m := uint64(month)
	d := uint64(day)
	var mAdj uint64
	if m > 2 {
		mAdj = m - 3
	} else {
		mAdj = m + 9
	}
	doy := (153*mAdj+2)/5 + d - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return era*146097 + int64(doe) - 719468
}
