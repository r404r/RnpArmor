package rnp

import (
	"context"
	"regexp"
	"strings"
	"time"
	"unsafe"
)

const (
	// FlagVerifyIgnoreSigsOnDecrypt is RNP_VERIFY_IGNORE_SIGS_ON_DECRYPT.
	// Authenticated plaintext is returned even when a signature cannot be checked.
	FlagVerifyIgnoreSigsOnDecrypt uint32 = 1 << 0

	// MailMaxBytes is the mail-path cap for one decoded body or attachment.
	// It is intentionally above MaxOutput so a decoded attachment over 50 MiB
	// fits without raising the global file cap.
	MailMaxBytes = 96 << 20
)

// MailSig is one signature from a mail verify or decrypt. Status is the
// librnp code. Errors are rnp_signature_error_at values. Expired is the
// primary or signing key's validity end, not the signature's own lifetime.
type MailSig struct {
	Status       uint32
	StatusText   string
	Hash         string
	Created      uint32
	ExpireAfter  uint32
	KeyID        string
	Fingerprint  string
	PrimaryFP    string
	PrimaryKeyID string
	UID          string
	Revoked      bool
	Expired      bool
	Protected    bool
	Errors       []uint32
}

// MailRecipient is a PKESK or a librnp recipient handle. KeyID is the packet
// value. It may be an encryption subkey, all zeros for one hidden packet,
// or empty when the handle had no id.
type MailRecipient struct {
	KeyID string
	Alg   string
}

// MailOutcome is the raw librnp result for one OpenPGP blob. Plain is set
// only when the bytes are safe to keep: non-encrypted output, or encrypted
// output whose protection info says the integrity check passed. A failed
// MDC or AEAD check leaves Plain empty. UsedKeyID is the raw used-recipient
// id and may be set even when integrity failed; callers map it to a
// fingerprint only after Integrity is true.
type MailOutcome struct {
	Plain      []byte
	Encrypted  bool
	Integrity  bool
	Mode       string
	Cipher     string
	Exec       uint32
	ExecText   string
	Recipients []MailRecipient
	UsedKeyID  string
	UsedAlg    string
	Sigs       []MailSig
}

// Wipe zeros plaintext held by the outcome.
func (m *MailOutcome) Wipe() {
	wipe(m.Plain)
	m.Plain = nil
}

// MailPublicBytes exports the public ring this session has loaded.
func (s *Session) MailPublicBytes(ctx context.Context) ([]byte, error) {
	var out []byte
	err := s.Do(ctx, func(context.Context) error {
		b, err := s.exportKeys(flagPublic)
		if err != nil {
			return err
		}
		out = b
		return nil
	})
	return out, err
}

// MailSecretBytes exports one secret key and its subkeys. The caller wipes the bytes.
func (s *Session) MailSecretBytes(ctx context.Context, fp string) ([]byte, error) {
	return s.exportKeyBinaryFlags(ctx, fp, keyExportSecret|keyExportSubkeys)
}

// MailEncrypt encrypts with the mail output cap. It does not change EncryptText.
func (s *Session) MailEncrypt(ctx context.Context, plain []byte, opts EncryptOptions) ([]byte, error) {
	var out []byte
	err := s.Do(ctx, func(context.Context) error {
		b, err := s.encryptLimited(plain, opts)
		if err != nil {
			wipe(b)
			return err
		}
		out = b
		return nil
	})
	return out, err
}

func (s *Session) encryptLimited(plain []byte, opts EncryptOptions) ([]byte, error) {
	in, err := memInput(plain)
	if err != nil {
		return nil, err
	}
	defer bound.inDestroy(in)

	var output uintptr
	if err := bound.check("output", bound.outMem(&output, MailMaxBytes)); err != nil {
		return nil, err
	}
	defer bound.outDestroy(output)

	var op uintptr
	if err := bound.check("encrypt", bound.encCreate(&op, s.ffi, in, output)); err != nil {
		return nil, err
	}
	defer bound.encDestroy(op)

	hasRecipient := false
	for _, fp := range opts.RecipientFprints {
		fp = strings.TrimSpace(fp)
		if fp == "" {
			continue
		}
		key, err := s.locateKeyHandle("fingerprint", fp)
		if err != nil {
			return nil, err
		}
		err = bound.check("encrypt", bound.encRecipient(op, key))
		bound.keyDestroy(key)
		if err != nil {
			return nil, err
		}
		hasRecipient = true
	}
	if strings.TrimSpace(opts.Password) != "" {
		cipher := defaultAlg(opts.Cipher, "AES256")
		if err := bound.check("encrypt", bound.encPassword(op, opts.Password, "SHA256", 0, cipher)); err != nil {
			return nil, err
		}
	}
	if !hasRecipient && strings.TrimSpace(opts.Password) == "" {
		return nil, ErrNoKey
	}
	if signer := strings.TrimSpace(opts.SignerFprint); signer != "" {
		key, err := s.locateKeyHandle("fingerprint", signer)
		if err != nil {
			return nil, err
		}
		var sig uintptr
		err = bound.check("encrypt", bound.encSign(op, key, &sig))
		bound.keyDestroy(key)
		if err != nil {
			return nil, err
		}
	}
	if err := bound.check("encrypt", bound.encCipher(op, defaultAlg(opts.Cipher, "AES256"))); err != nil {
		return nil, err
	}
	if comp := normalizeCompression(opts.Compression); comp != "" {
		level := int32(opts.CompressionLevel)
		if level < 0 || level > 9 {
			level = 6
		}
		if err := bound.check("encrypt", bound.encCompress(op, comp, level)); err != nil {
			return nil, err
		}
	}
	if err := bound.check("encrypt", bound.encArmor(op, opts.Armor)); err != nil {
		return nil, err
	}
	if err := bound.check("encrypt", bound.encFileName(op, "")); err != nil {
		return nil, err
	}
	if err := bound.check("encrypt", bound.encExec(op)); err != nil {
		return nil, err
	}
	return takeOutputLimit(output, MailMaxBytes)
}

// MailOpen verifies or decrypts one OpenPGP message. IGNORE_SIGS_ON_DECRYPT
// is set so a bad or missing signature does not drop authenticated plaintext.
func (s *Session) MailOpen(ctx context.Context, data []byte) (MailOutcome, error) {
	var out MailOutcome
	err := s.Do(ctx, func(context.Context) error {
		o, err := s.mailVerify(data, nil)
		out = o
		return err
	})
	if err != nil {
		out.Wipe()
	}
	return out, err
}

// MailVerifyDetached checks a detached signature over data. data is the
// canonical signed entity. No plaintext is copied out.
func (s *Session) MailVerifyDetached(ctx context.Context, data, sig []byte) (MailOutcome, error) {
	var out MailOutcome
	err := s.Do(ctx, func(context.Context) error {
		o, err := s.mailVerify(data, sig)
		out = o
		return err
	})
	if err != nil {
		out.Wipe()
	}
	return out, err
}

func (s *Session) mailVerify(data, detached []byte) (MailOutcome, error) {
	var out MailOutcome
	if len(data) == 0 || (detached != nil && len(detached) == 0) {
		return out, ErrEmpty
	}
	if len(data) > MailMaxBytes || len(detached) > MailMaxBytes {
		return out, ErrTooLarge
	}
	in, err := memInput(data)
	if err != nil {
		return out, err
	}
	defer bound.inDestroy(in)

	var sigIn uintptr
	if detached != nil {
		sigIn, err = memInput(detached)
		if err != nil {
			return out, err
		}
		defer bound.inDestroy(sigIn)
	}

	var output uintptr
	if detached == nil {
		if err := bound.check("output", bound.outMem(&output, MailMaxBytes)); err != nil {
			return out, err
		}
		defer bound.outDestroy(output)
	}

	var op uintptr
	if detached != nil {
		err = bound.check("verify", bound.verDetached(&op, s.ffi, in, sigIn))
	} else {
		err = bound.check("verify", bound.verCreate(&op, s.ffi, in, output))
	}
	if err != nil {
		return out, err
	}
	defer bound.verDestroy(op)

	if detached == nil && bound.verSetFlags != nil {
		if err := bound.check("verify_flags", bound.verSetFlags(op, FlagVerifyIgnoreSigsOnDecrypt)); err != nil {
			return out, err
		}
	}

	exec := bound.verExec(op)
	out.Exec = exec
	if exec != 0 && bound.resultString != nil {
		out.ExecText = bound.resultString(exec)
	}
	if detached == nil {
		readProtection(op, &out)
	} else {
		out.Integrity = true
	}
	out.Recipients = readRecipients(op)
	out.UsedKeyID, out.UsedAlg = readUsedRecipient(op)
	out.Sigs = readMailSigs(op)

	if detached != nil {
		return out, nil
	}
	if out.Encrypted && !out.Integrity {
		// Do not return a body when the MDC or AEAD check failed.
		if b, err := takeOutputLimit(output, MailMaxBytes); err == nil {
			wipe(b)
		}
		out.Plain = nil
		return out, nil
	}
	b, err := takeOutputLimit(output, MailMaxBytes)
	if err != nil && err != ErrEmpty {
		return out, err
	}
	out.Plain = b
	return out, nil
}

func readProtection(op uintptr, out *MailOutcome) {
	if bound.verProtInfo == nil {
		return
	}
	var mode, cipher uintptr
	var valid bool
	if bound.verProtInfo(op, &mode, &cipher, &valid) != 0 {
		return
	}
	out.Mode = takeAllocatedCString(mode)
	out.Cipher = takeAllocatedCString(cipher)
	// librnp reports mode and cipher "none" when the message is not encrypted.
	// That sentinel is not ciphertext, and its valid flag is not an MDC result.
	out.Encrypted = protectionEncrypted(out.Mode, out.Cipher)
	out.Integrity = valid
	if !out.Encrypted {
		// A signature or literal has no ciphertext integrity bit.
		out.Integrity = true
	}
}

func protectionEncrypted(mode, cipher string) bool {
	none := func(s string) bool {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "", "none", "null":
			return true
		default:
			return false
		}
	}
	return !none(mode) || !none(cipher)
}

func readRecipients(op uintptr) []MailRecipient {
	if bound.verRecipCount == nil || bound.verRecipAt == nil {
		return nil
	}
	var n uintptr
	if bound.verRecipCount(op, &n) != 0 || n == 0 || n > 64 {
		return nil
	}
	out := make([]MailRecipient, 0, n)
	for i := uintptr(0); i < n; i++ {
		var r uintptr
		if bound.verRecipAt(op, i, &r) != 0 || r == 0 {
			continue
		}
		out = append(out, MailRecipient{
			KeyID: takeRecipientString(bound.recipGetKeyID, r),
			Alg:   takeRecipientString(bound.recipGetAlg, r),
		})
	}
	return out
}

func takeRecipientString(fn func(uintptr, *uintptr) uint32, r uintptr) string {
	if fn == nil || r == 0 {
		return ""
	}
	var p uintptr
	if fn(r, &p) != 0 {
		return ""
	}
	return takeAllocatedCString(p)
}

func readUsedRecipient(op uintptr) (string, string) {
	if bound.verUsedRecip == nil {
		return "", ""
	}
	var r uintptr
	if bound.verUsedRecip(op, &r) != 0 || r == 0 {
		return "", ""
	}
	return takeRecipientString(bound.recipGetKeyID, r), takeRecipientString(bound.recipGetAlg, r)
}

func readMailSigs(op uintptr) []MailSig {
	if bound.verCount == nil || bound.verAt == nil {
		return nil
	}
	var n uintptr
	if bound.verCount(op, &n) != 0 || n == 0 {
		return nil
	}
	if n > 32 {
		n = 32
	}
	out := make([]MailSig, 0, n)
	now := uint64(time.Now().Unix())
	for i := uintptr(0); i < n; i++ {
		var sig uintptr
		if bound.verAt(op, i, &sig) != 0 || sig == 0 {
			continue
		}
		ms := MailSig{}
		if bound.verStatus != nil {
			ms.Status = bound.verStatus(sig)
			if ms.Status != 0 && bound.resultString != nil {
				ms.StatusText = bound.resultString(ms.Status)
			}
		}
		var p uintptr
		if bound.verSigHash != nil && bound.verSigHash(sig, &p) == 0 {
			ms.Hash = takeAllocatedCString(p)
		}
		if bound.verSigTimes != nil {
			_ = bound.verSigTimes(sig, &ms.Created, &ms.ExpireAfter)
		}
		if bound.verSigHandle != nil && bound.sigDestroy != nil {
			var h uintptr
			if bound.verSigHandle(sig, &h) == 0 && h != 0 {
				ms.Errors = signatureErrors(h)
				if bound.sigKeyID != nil && bound.sigKeyID(h, &p) == 0 {
					ms.KeyID = takeAllocatedCString(p)
				}
				if bound.sigFprint != nil && bound.sigFprint(h, &p) == 0 {
					ms.Fingerprint = takeAllocatedCString(p)
				}
				bound.sigDestroy(h)
			}
		}
		if bound.verSigKey != nil {
			var key uintptr
			if bound.verSigKey(sig, &key) == 0 && key != 0 {
				fillSigKey(&ms, key, now)
				bound.keyDestroy(key)
			}
		}
		out = append(out, ms)
	}
	return out
}

func signatureErrors(h uintptr) []uint32 {
	if bound.sigErrCount == nil || bound.sigErrAt == nil {
		return nil
	}
	var n uintptr
	if bound.sigErrCount(h, &n) != 0 || n == 0 {
		return nil
	}
	if n > 32 {
		n = 32
	}
	out := make([]uint32, 0, n)
	for i := uintptr(0); i < n; i++ {
		var code uint32
		if bound.sigErrAt(h, i, &code) != 0 {
			break
		}
		out = append(out, code)
	}
	return out
}

func fillSigKey(ms *MailSig, key uintptr, now uint64) {
	var p uintptr
	if bound.keyKeyID != nil && bound.keyKeyID(key, &p) == 0 {
		id := takeAllocatedCString(p)
		if id != "" {
			ms.KeyID = id
		}
	}
	if bound.keyFprint != nil && bound.keyFprint(key, &p) == 0 {
		fp := takeAllocatedCString(p)
		if fp != "" {
			ms.Fingerprint = fp
		}
	}
	if bound.keyPrimaryID != nil && bound.keyPrimaryID(key, &p) == 0 {
		ms.UID = takeAllocatedCString(p)
	}
	if bound.keyRevoked != nil {
		var rev bool
		if bound.keyRevoked(key, &rev) == 0 {
			ms.Revoked = rev
		}
	}
	if bound.keyProtected != nil {
		var prot bool
		if bound.keyProtected(key, &prot) == 0 {
			ms.Protected = prot
		}
	}
	var sub bool
	if bound.keyIsSub != nil && bound.keyIsSub(key, &sub) == 0 && !sub {
		ms.PrimaryFP = ms.Fingerprint
		ms.PrimaryKeyID = ms.KeyID
	}
	if bound.keyValidTill64 != nil {
		var till uint64
		if bound.keyValidTill64(key, &till) == 0 {
			if till != 0 && till != ^uint64(0) && now >= till {
				ms.Expired = true
			}
		}
	}
}

func takeOutputLimit(output uintptr, limit uintptr) ([]byte, error) {
	var p, n uintptr
	if err := bound.check("output", bound.outGet(output, &p, &n, true)); err != nil {
		return nil, err
	}
	if p == 0 || n == 0 {
		return nil, ErrEmpty
	}
	if n > limit {
		bound.bufClear(p, n)
		bound.bufDestroy(p)
		return nil, ErrTooLarge
	}
	b := make([]byte, n)
	copy(b, unsafe.Slice((*byte)(cPtr(p)), n))
	bound.bufClear(p, n)
	bound.bufDestroy(p)
	return b, nil
}

var packetKeyID = regexp.MustCompile(`(?i)"key[ _]?id"\s*:\s*"([0-9A-Fa-f]{16})"`)

// MailPacketRecipients reads PKESK key ids from a packet dump. The dump is
// inspection, not a second crypto implementation. A long blob is cut to the
// leading packets, where the session-key packets sit.
func (s *Session) MailPacketRecipients(ctx context.Context, data []byte) ([]MailRecipient, error) {
	var out []MailRecipient
	err := s.Do(ctx, func(context.Context) error {
		if len(data) == 0 {
			return ErrEmpty
		}
		blob := data
		if len(blob) > 64<<10 {
			blob = blob[:64<<10]
		}
		in, err := memInput(blob)
		if err != nil {
			return err
		}
		defer bound.inDestroy(in)
		var p uintptr
		if err := bound.check("dump_packets_to_json", bound.dumpToJSON(in, 0, &p)); err != nil {
			return err
		}
		js := takeAllocatedCString(p)
		seen := map[string]bool{}
		for _, m := range packetKeyID.FindAllStringSubmatch(js, 32) {
			id := strings.ToUpper(m[1])
			if seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, MailRecipient{KeyID: id})
		}
		return nil
	})
	return out, err
}
