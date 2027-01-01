// Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.GO>
// SPDX-License-Identifier: Apache-2.0

package cose

import "fmt"

// Error is returned when a COSE structure, key, header, algorithm,
// cryptographic operation, or X.509 certificate is invalid.
type Error struct {
	Message string
	Cause   error
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %v", e.Message, e.Cause)
	}
	return e.Message
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func newError(msg string) error {
	return &Error{Message: msg}
}

func newErrorf(format string, args ...any) error {
	return &Error{Message: fmt.Sprintf(format, args...)}
}

func wrapError(msg string, cause error) error {
	return &Error{Message: msg, Cause: cause}
}

// Verification is the structured result of a signature or MAC check.
// On failure, Reason explains why verification did not succeed.
type Verification struct {
	Verified bool
	Reason   string
}

// VerificationOK returns a passing Verification.
func VerificationOK() Verification {
	return Verification{Verified: true}
}

// VerificationFail returns a failing Verification with an explanatory reason.
func VerificationFail(reason string) Verification {
	return Verification{Verified: false, Reason: reason}
}
