package rnp

import (
	"context"
	"errors"
	"strings"
)

// AttemptMode selects one decrypt path. A failure does not try the other.
type AttemptMode int

const (
	AttemptKey AttemptMode = iota
	AttemptPassword
)

// AttemptRequest is one controlled decrypt.
// Key mode imports only the public ring bytes and the one secret group
// the caller supplies. Password mode imports nothing.
// UnlockPass is offered only to UnlockFP, and only for the "decrypt" context.
type AttemptRequest struct {
	Data        []byte
	Mode        AttemptMode
	Public      []byte
	Secret      []byte
	AllowHidden bool
	UnlockFP    string
	UnlockPass  []byte
	// TextStrict drops plaintext when a signature is present and its
	// status is not success. That is the existing DecryptText rule.
	// File decrypt leaves the plaintext when integrity already succeeded.
	TextStrict bool
}

// AttemptResult is plaintext plus what the library reported using.
// Plain is wiped by the caller. A subkey is named only when UsedKeyID
// matches a key the caller loaded.
type AttemptResult struct {
	Plain     []byte
	UsedKeyID string
	UsedSym   bool
	Verify    VerifyResult
	SigCount  int
}

// UnlockError means the attempt stopped because a key must be unlocked.
// Fingerprints are the encrypt keys librnp asked for in this isolated
// group. A single fingerprint uses the ordinary passphrase dialog.
// More than one does not say which fingerprint already matched.
type UnlockError struct {
	Fingerprint  string
	Fingerprints []string
}

func (e *UnlockError) Error() string { return "private key unlock required" }

var (
	// ErrMessagePassword means the password path did not decrypt.
	ErrMessagePassword = errors.New("message password was not accepted")
	// ErrDecryptMismatch means the selected key did not decrypt the message.
	ErrDecryptMismatch = errors.New("private key does not match this message")
	// ErrBadKeyPass means the passphrase offered for that key was rejected.
	ErrBadKeyPass = errors.New("private key passphrase was not accepted")
)

// AttemptDecrypt opens a disposable session and decrypts once.
// It does not read a keyring from disk. The caller wipes Secret and
// the passphrases. The callback does not re-enter the session.
func AttemptDecrypt(ctx context.Context, lib string, req AttemptRequest) (AttemptResult, error) {
	if len(req.Data) == 0 {
		return AttemptResult{}, ErrEmpty
	}
	if len(req.Data) > MaxInput {
		return AttemptResult{}, ErrTooLarge
	}
	sess, err := OpenOptionalPass(lib, nil)
	if err != nil {
		return AttemptResult{}, err
	}
	defer sess.Close()
	switch req.Mode {
	case AttemptPassword:
		if len(req.Secret) > 0 {
			return AttemptResult{}, ErrDecryptMismatch
		}
		pass := req.UnlockPass
		if err := sess.SetPassPolicy(PassPolicySymmetric, nil, pass); err != nil && len(pass) > 0 {
			return AttemptResult{}, err
		}
		if len(pass) == 0 {
			if err := sess.SetPassPolicy(PassPolicySymmetric, nil, nil); err != nil {
				return AttemptResult{}, err
			}
		}
		if len(req.Public) > 0 {
			if _, err := sess.ImportKeys(ctx, req.Public); err != nil {
				return AttemptResult{}, err
			}
		}
	default:
		policy := PassPolicyObserve
		var allow []string
		pass := []byte(nil)
		if len(req.UnlockPass) > 0 {
			policy = PassPolicyKey
			allow = []string{req.UnlockFP}
			pass = req.UnlockPass
		}
		if err := sess.SetPassPolicy(policy, allow, pass); err != nil {
			return AttemptResult{}, err
		}
		if len(req.Public) > 0 {
			if _, err := sess.ImportKeys(ctx, req.Public); err != nil {
				return AttemptResult{}, err
			}
		}
		if len(req.Secret) > 0 {
			if _, err := sess.ImportKeys(ctx, req.Secret); err != nil {
				return AttemptResult{}, err
			}
		}
	}
	return sess.finishAttempt(ctx, req)
}

func (s *Session) finishAttempt(ctx context.Context, req AttemptRequest) (AttemptResult, error) {
	var out AttemptResult
	err := s.Do(ctx, func(context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		in, err := memInput(req.Data)
		if err != nil {
			return err
		}
		defer bound.inDestroy(in)
		var output uintptr
		if err := bound.check("output", bound.outMem(&output, MaxOutput)); err != nil {
			return err
		}
		defer bound.outDestroy(output)
		var op uintptr
		if err := bound.check("verify", bound.verCreate(&op, s.ffi, in, output)); err != nil {
			return err
		}
		defer bound.verDestroy(op)
		flags := FlagVerifyIgnoreSigsOnDecrypt
		if req.Mode == AttemptKey && req.AllowHidden {
			flags |= FlagVerifyAllowHiddenRecipient
		}
		if bound.verSetFlags != nil {
			if err := bound.check("verify_flags", bound.verSetFlags(op, flags)); err != nil {
				return err
			}
		}
		exec := bound.verExec(op)
		execText := ""
		if exec != 0 && bound.resultString != nil {
			execText = bound.resultString(exec)
		}
		var prot MailOutcome
		readProtection(op, &prot)
		usedID, _ := readUsedRecipient(op)
		usedSym := false
		if bound.verUsedSym != nil {
			var sym uintptr
			if bound.verUsedSym(op, &sym) == 0 && sym != 0 {
				usedSym = true
			}
		}
		vr, verr := s.verifyResultFromOp(op)
		if verr != nil {
			return verr
		}
		var n uintptr
		if bound.verCount != nil {
			_ = bound.verCount(op, &n)
		}
		probe := s.ProbePass()
		if err := ctx.Err(); err != nil {
			return err
		}
		integrityOK := !prot.Encrypted || prot.Integrity
		success := exec == 0 && integrityOK
		authFail := prot.Encrypted && !prot.Integrity
		sessionUsed := usedSym || strings.TrimSpace(usedID) != ""
		// A used session whose integrity failed is not a wrong password,
		// unless the library itself names a rejected key passphrase.
		keyPassRejected := req.Mode == AttemptKey && probe.Supplied > 0 && badKeyPassText(execText)
		if authFail && sessionUsed && !keyPassRejected {
			return ErrDecryptMismatch
		}
		if req.Mode == AttemptPassword {
			if !success || !usedSym {
				return ErrMessagePassword
			}
		} else if !success {
			if keyPassRejected {
				return ErrBadKeyPass
			}
			asked := probe.AskedFPs
			if len(asked) == 0 && probe.AskedFP != "" {
				asked = []string{probe.AskedFP}
			}
			if probe.Supplied == 0 && len(asked) > 0 {
				unlock := &UnlockError{Fingerprints: append([]string(nil), asked...)}
				if len(asked) == 1 {
					unlock.Fingerprint = asked[0]
				}
				return unlock
			}
			return ErrDecryptMismatch
		} else if usedSym && strings.TrimSpace(usedID) == "" {
			// The key path refused the symmetric callback. A password
			// success must not be reported as the selected key.
			return ErrDecryptMismatch
		} else if req.Mode == AttemptKey && (!prot.Encrypted || strings.TrimSpace(usedID) == "") {
			// A missing recipient handle is not an anonymous key id.
			// Anonymous success still carries the all-zero key id.
			return ErrDecryptMismatch
		}
		if req.TextStrict && n > 0 && vr.Status != 0 {
			return bound.check("verify", vr.Status)
		}
		plain, err := takeOutput(output)
		if err != nil {
			return err
		}
		out.Plain = plain
		out.UsedKeyID = normalizeFP(usedID)
		out.UsedSym = usedSym
		out.Verify = vr
		out.SigCount = int(n)
		return nil
	})
	if err != nil {
		wipe(out.Plain)
		out.Plain = nil
		return AttemptResult{}, err
	}
	return out, nil
}

func badKeyPassText(text string) bool {
	t := strings.ToLower(text)
	return strings.Contains(t, "password") || strings.Contains(t, "passphrase")
}

// VerifyInline verifies an unencrypted signature that carries its text.
// Plaintext is returned only when the signature math is valid. A missing
// signer key or a bad signature returns the verify error and no text.
func (s *Session) VerifyInline(ctx context.Context, data []byte) (VerifyResult, []byte, error) {
	var vr VerifyResult
	var plain []byte
	err := s.Do(ctx, func(context.Context) error {
		if len(data) == 0 {
			return ErrEmpty
		}
		if len(data) > MaxInput {
			return ErrTooLarge
		}
		in, err := memInput(data)
		if err != nil {
			return err
		}
		defer bound.inDestroy(in)
		var output uintptr
		if err := bound.check("output", bound.outMem(&output, MaxOutput)); err != nil {
			return err
		}
		defer bound.outDestroy(output)
		var op uintptr
		if err := bound.check("verify", bound.verCreate(&op, s.ffi, in, output)); err != nil {
			return err
		}
		defer bound.verDestroy(op)
		exec := bound.verExec(op)
		got, ferr := s.verifyResultFromOp(op)
		if ferr != nil {
			return ferr
		}
		vr = got
		if exec != 0 {
			return bound.check("verify", exec)
		}
		if !vr.MathValid {
			if vr.Status != 0 {
				return bound.check("verify", vr.Status)
			}
			return errorsNew("no valid signature")
		}
		b, err := takeOutput(output)
		if err != nil {
			return err
		}
		plain = b
		return nil
	})
	if err != nil {
		wipe(plain)
		return vr, nil, err
	}
	return vr, plain, nil
}
