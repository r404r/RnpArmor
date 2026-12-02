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
	// ErrDecryptIntegrity means a session key was used and the integrity
	// check failed. It is not a wrong password and not a mismatched key.
	ErrDecryptIntegrity = errors.New("message integrity check failed")
	// ErrDecryptUndetermined means the attempt failed without a proven
	// passphrase rejection, key mismatch, or integrity failure.
	ErrDecryptUndetermined = errors.New("decrypt failed without a proven cause")
)

const (
	// Measured on librnp 0.18.1: rnp_result_to_string of these codes.
	rnpErrorBadPassword   uint32 = 0x12000004 // "Bad password"
	rnpErrorNoSuitableKey uint32 = 0x12000006 // "No suitable key"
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
	res, err := sess.finishAttempt(ctx, req)
	if !shouldSoloPKESK(ctx, req, err) {
		return res, err
	}
	// librnp 0.18.1 stops at the first anonymous PKESK. Each later session
	// packet is tried alone with the same encrypted body, reusing one buffer.
	return retrySoloPKESK(ctx, sess, req, err)
}

// shouldSoloPKESK reports whether another session packet may still succeed.
// A supplied passphrase retries only a mismatch or a proven bad passphrase.
// With no passphrase, an unlock ask is not final until every session packet
// for the selected secret has been tried. A password packet or a marker
// does not end that scan. Cancel and a confirmed integrity failure stop it.
func shouldSoloPKESK(ctx context.Context, req AttemptRequest, err error) bool {
	if err == nil || ctx.Err() != nil || req.Mode != AttemptKey {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, ErrDecryptIntegrity) {
		return false
	}
	if len(req.UnlockPass) > 0 {
		return errors.Is(err, ErrDecryptMismatch) || errors.Is(err, ErrBadKeyPass)
	}
	var unlock *UnlockError
	if errors.As(err, &unlock) {
		return true
	}
	return errors.Is(err, ErrDecryptMismatch)
}

func retrySoloPKESK(ctx context.Context, sess *Session, req AttemptRequest, first error) (AttemptResult, error) {
	var bad, unlockErr, last, stopErr error
	var won AttemptResult
	ok := false
	visited, scanErr := walkSoloPKESK(ctx, req.Data, func(part []byte) bool {
		if err := ctx.Err(); err != nil {
			stopErr = err
			return true
		}
		one := req
		one.Data = part
		got, ferr := sess.finishAttempt(ctx, one)
		if ferr == nil {
			won = got
			ok = true
			return true
		}
		wipe(got.Plain)
		if errors.Is(ferr, ErrDecryptIntegrity) || errors.Is(ferr, context.Canceled) {
			stopErr = ferr
			return true
		}
		last = ferr
		if errors.Is(ferr, ErrBadKeyPass) {
			bad = ferr
		}
		var unlock *UnlockError
		if errors.As(ferr, &unlock) {
			unlockErr = ferr
		}
		return false
	})
	if scanErr != nil {
		return AttemptResult{}, scanErr
	}
	if visited == 0 {
		return AttemptResult{}, first
	}
	if ok {
		return won, nil
	}
	if stopErr != nil {
		return AttemptResult{}, stopErr
	}
	if len(req.UnlockPass) > 0 && bad != nil {
		return AttemptResult{}, bad
	}
	if len(req.UnlockPass) == 0 && unlockErr != nil {
		return AttemptResult{}, unlockErr
	}
	if last != nil {
		return AttemptResult{}, last
	}
	return AttemptResult{}, first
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
		// 0x12000004 is the library's bad-password code. A generic failure
		// string is not proof, and password mode never uses this error.
		keyPassRejected := req.Mode == AttemptKey && probe.Supplied > 0 && exec == rnpErrorBadPassword
		if authFail && sessionUsed && !keyPassRejected {
			return ErrDecryptIntegrity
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
			if exec == rnpErrorNoSuitableKey {
				return ErrDecryptMismatch
			}
			return ErrDecryptUndetermined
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

// walkSoloPKESK calls fn with one public-key or password session packet
// plus the shared encrypted body. Marker packets are skipped, matching
// classification. The scan stops at the encrypted data, at the same packet
// cap as classification, or when ctx is canceled. Fewer than two session
// packets returns 0 and does not call fn. The packet bytes occupy one
// buffer that is wiped between calls. fn returns true to stop.
func walkSoloPKESK(ctx context.Context, data []byte, fn func(part []byte) bool) (int, error) {
	raw := data
	if armoredPrefix(data) {
		raw = dearmorPrefix(data, MaxInput)
		if len(raw) == 0 {
			return 0, nil
		}
	}
	var spans [][2]int
	end := 0
	for n := 0; n < maxDecryptRecips+8 && end < len(raw); n++ {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		hdr, body, stop, ok := packetFrame(raw, end)
		if !ok || stop || hdr <= 0 || body < 0 || end+hdr+body > len(raw) {
			break
		}
		tag := packetTag(raw[end])
		if tag == 10 {
			end += hdr + body
			continue
		}
		if tag == 1 || tag == 3 {
			spans = append(spans, [2]int{end, end + hdr + body})
			end += hdr + body
			continue
		}
		break
	}
	if len(spans) < 2 {
		return 0, nil
	}
	tail := raw[end:]
	width := 0
	for _, sp := range spans {
		n := sp[1] - sp[0] + len(tail)
		if n > width {
			width = n
		}
	}
	if width > MaxInput {
		width = MaxInput
	}
	buf := make([]byte, width)
	defer wipe(buf)
	visited := 0
	for _, sp := range spans {
		if err := ctx.Err(); err != nil {
			return visited, err
		}
		n := copy(buf, raw[sp[0]:sp[1]])
		n += copy(buf[n:], tail)
		if n == 0 || n > MaxInput {
			continue
		}
		visited++
		if fn(buf[:n]) {
			return visited, nil
		}
		for i := 0; i < n; i++ {
			buf[i] = 0
		}
	}
	return visited, nil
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
