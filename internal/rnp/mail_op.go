package rnp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"regexp"
	"strings"
	"time"
	"unsafe"
)

const (
	// FlagVerifyIgnoreSigsOnDecrypt is RNP_VERIFY_IGNORE_SIGS_ON_DECRYPT.
	// Authenticated plaintext is returned even when a signature cannot be checked.
	FlagVerifyIgnoreSigsOnDecrypt uint32 = 1 << 0

	// FlagVerifyAllowHiddenRecipient is RNP_VERIFY_ALLOW_HIDDEN_RECIPIENT.
	// It applies only to a session that already holds the one secret the user selected.
	FlagVerifyAllowHiddenRecipient uint32 = 1 << 2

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
	Alg          string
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

// MailSecretOne exports one secret key and not its sibling subkeys.
// An explicit decrypt choice uses this so librnp cannot try another subkey.
func (s *Session) MailSecretOne(ctx context.Context, fp string) ([]byte, error) {
	return s.exportKeyBinaryFlags(ctx, fp, keyExportSecret)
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
// Hidden recipients stay off so an automatic trial cannot guess an anonymous key.
func (s *Session) MailOpen(ctx context.Context, data []byte) (MailOutcome, error) {
	return s.mailOpen(ctx, data, FlagVerifyIgnoreSigsOnDecrypt)
}

// MailOpenAllowHidden is MailOpen plus the hidden-recipient flag. Call it only
// when this session imported the single secret the user named.
func (s *Session) MailOpenAllowHidden(ctx context.Context, data []byte) (MailOutcome, error) {
	return s.mailOpen(ctx, data, FlagVerifyIgnoreSigsOnDecrypt|FlagVerifyAllowHiddenRecipient)
}

func (s *Session) mailOpen(ctx context.Context, data []byte, flags uint32) (MailOutcome, error) {
	var out MailOutcome
	err := s.Do(ctx, func(context.Context) error {
		o, err := s.mailVerify(data, nil, flags)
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
		o, err := s.mailVerify(data, sig, 0)
		out = o
		return err
	})
	if err != nil {
		out.Wipe()
	}
	return out, err
}

func (s *Session) mailVerify(data, detached []byte, flags uint32) (MailOutcome, error) {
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
	var sinkID uintptr
	var sink *wipeSink
	if detached == nil {
		// Plaintext is copied through a callback so a grown block can be wiped.
		// librnp may still realloc ordinary caches of its own; those old blocks
		// are not visible here and are not wiped by this sink.
		sinkID, sink = newWipeSink(int(MailMaxBytes))
		defer func() {
			if output != 0 {
				bound.outDestroy(output)
			}
			if sink != nil {
				sink.clear()
			}
			dropWipeSink(sinkID)
		}()
		if mailOutCB == 0 {
			return out, errors.New("mail output callback is not bound")
		}
		if err := bound.check("output", bound.outCallback(&output, mailOutCB, 0, sinkID)); err != nil {
			return out, err
		}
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

	if detached == nil && flags != 0 && bound.verSetFlags != nil {
		if err := bound.check("verify_flags", bound.verSetFlags(op, flags)); err != nil {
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
	// Ciphertext is delivered only after encryption, integrity, and exec success.
	// A signature or literal keeps its output. IGNORE_SIGS_ON_DECRYPT still
	// returns authenticated plaintext when the signature itself is bad.
	if out.Encrypted && (!out.Integrity || exec != 0) {
		sink.clear()
		out.Plain = nil
		return out, nil
	}
	if sink.err != nil {
		err := sink.err
		sink.clear()
		return out, err
	}
	if output != 0 {
		bound.outDestroy(output)
		output = 0
	}
	out.Plain = sink.take()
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
	if bound.verRecipCount(op, &n) != 0 || n == 0 {
		return nil
	}
	if n > maxMailRecipients {
		return []MailRecipient{{KeyID: mailRecipientOverflow}}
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

const maxMailRecipients = 64

// mailRecipientOverflow is an internal marker, not a key id.
const mailRecipientOverflow = "*"

func recipientOverflow(recips []MailRecipient) bool {
	return len(recips) == 1 && recips[0].KeyID == mailRecipientOverflow
}

// RecipientListOverflow reports that the native recipient list is past the
// supported count. The slice is not a real recipient list in that case.
func RecipientListOverflow(recips []MailRecipient) bool {
	return recipientOverflow(recips)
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
				if bound.sigAlg != nil && bound.sigAlg(h, &p) == 0 {
					ms.Alg = takeAllocatedCString(p)
				}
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
// inspection, not a second crypto implementation. Armor is decoded only far
// enough to recover the leading session-key packets. The dump input stops on
// a complete packet boundary and never includes a partial-length body, so a
// cut inside armor or a large SEIPD packet cannot drop the PKESK.
func (s *Session) MailPacketRecipients(ctx context.Context, data []byte) ([]MailRecipient, error) {
	var out []MailRecipient
	err := s.Do(ctx, func(context.Context) error {
		if len(data) == 0 {
			return ErrEmpty
		}
		blob := leadingPacketPrefix(data, 64<<10)
		if len(blob) == 0 {
			return ErrEmpty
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
		matches := packetKeyID.FindAllStringSubmatch(js, maxMailRecipients+1)
		if len(matches) > maxMailRecipients {
			return ErrTooLarge
		}
		for _, m := range matches {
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

// leadingPacketPrefix returns the leading OpenPGP packets, capped at limit.
// It is framing inspection for the existing JSON dump, not a cipher.
func leadingPacketPrefix(data []byte, limit int) []byte {
	if len(data) == 0 || limit <= 0 {
		return nil
	}
	raw := data
	if armoredPrefix(data) {
		raw = dearmorPrefix(data, limit)
		if len(raw) == 0 {
			return nil
		}
	}
	return completePacketPrefix(raw, limit)
}

func armoredPrefix(data []byte) bool {
	i := 0
	for i < len(data) && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r' || data[i] == '\n') {
		i++
		if i > 64 {
			return false
		}
	}
	const begin = "-----BEGIN PGP"
	return i+len(begin) <= len(data) && string(data[i:i+len(begin)]) == begin
}

// dearmorPrefix collects only enough base64 for binLimit decoded bytes.
// Newlines and armor headers are skipped, including a run of blank lines
// inserted after the header, so a 64 KiB text slice is not the cutoff.
func dearmorPrefix(data []byte, binLimit int) []byte {
	if binLimit <= 0 {
		return nil
	}
	begin := bytes.Index(data, []byte("-----BEGIN "))
	if begin < 0 {
		return nil
	}
	rest := data[begin:]
	nl := bytes.IndexByte(rest, '\n')
	if nl < 0 {
		return nil
	}
	rest = rest[nl+1:]
	for {
		if len(rest) == 0 {
			return nil
		}
		if rest[0] == '\n' {
			rest = rest[1:]
			break
		}
		if rest[0] == '\r' && len(rest) > 1 && rest[1] == '\n' {
			rest = rest[2:]
			break
		}
		nl = bytes.IndexByte(rest, '\n')
		if nl < 0 {
			return nil
		}
		line := rest[:nl]
		rest = rest[nl+1:]
		if len(bytes.TrimSpace(line)) == 0 {
			break
		}
	}
	need := ((binLimit + 2) / 3) * 4
	if need < 4 {
		need = 4
	}
	// binLimit is the decode ceiling, often the 32 MiB input cap. The
	// collector only has to hold the base64 that is actually present.
	if len(data) > 4 && need > len(data) {
		need = len(data)
	}
	buf := make([]byte, 0, need)
	lineStart := true
	for i := 0; i < len(rest) && len(buf) < need; i++ {
		c := rest[i]
		switch c {
		case '\n':
			lineStart = true
			continue
		case '\r', ' ', '\t':
			continue
		}
		if lineStart && (c == '=' || c == '-') {
			break
		}
		lineStart = false
		if c == '=' || isBase64(c) {
			buf = append(buf, c)
			continue
		}
		break
	}
	if len(buf)%4 != 0 {
		buf = buf[:len(buf)-len(buf)%4]
	}
	if len(buf) < 4 {
		wipe(buf)
		return nil
	}
	out := make([]byte, base64.StdEncoding.DecodedLen(len(buf)))
	n, err := base64.StdEncoding.Decode(out, buf)
	wipe(buf)
	if err != nil || n == 0 {
		wipe(out)
		return nil
	}
	return out[:n]
}

func isBase64(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/'
}

// completePacketPrefix keeps only packets whose header and body are both
// inside raw and inside limit. A partial body length (224–254) or an
// indeterminate old-format length ends the prefix so a cut SEIPD is omitted.
func completePacketPrefix(raw []byte, limit int) []byte {
	if len(raw) == 0 || limit <= 0 {
		return nil
	}
	end := 0
	for end < len(raw) && end < limit {
		hdr, body, stop, ok := packetFrame(raw, end)
		if !ok || stop {
			break
		}
		if body < 0 || hdr > len(raw)-end-body {
			break
		}
		total := hdr + body
		if end+total > limit {
			break
		}
		end += total
	}
	if end == 0 {
		return nil
	}
	return raw[:end]
}

// EncryptedMessage reports whether data is framed as an OpenPGP encrypted
// message. A PGP MESSAGE armor header is accepted only when the dearmored
// prefix has the same shape. The check uses the bounded packet parser above.
// It does not decrypt, and a high bit alone is not ciphertext.
func EncryptedMessage(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	if armoredPrefix(data) {
		if !armoredEncryptedHeader(data) {
			return false
		}
		raw := dearmorPrefix(data, 64<<10)
		if len(raw) == 0 {
			return false
		}
		ok := encryptedPacketPrefix(raw)
		wipe(raw)
		return ok
	}
	return encryptedPacketPrefix(data)
}

func armoredEncryptedHeader(data []byte) bool {
	i := 0
	for i < len(data) && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r' || data[i] == '\n') {
		i++
		if i > 64 {
			return false
		}
	}
	const begin = "-----BEGIN PGP MESSAGE-----"
	return i+len(begin) <= len(data) && string(data[i:i+len(begin)]) == begin
}

// encryptedPacketPrefix requires a session-key packet (PKESK or SKESK) and
// then an encrypted-data packet, or a partial-length body after the session
// key. Marker packets may precede the session key. Other tags, including a
// JPEG, a public key, a literal, and a signature, are rejected.
func encryptedPacketPrefix(raw []byte) bool {
	const limit = 64 << 10
	sawSession := false
	end := 0
	for n := 0; n < maxMailRecipients+2 && end < len(raw) && end < limit; n++ {
		hdr, body, stop, ok := packetFrame(raw, end)
		if !ok {
			return false
		}
		tag := packetTag(raw[end])
		if stop {
			return sawSession && encryptedDataTag(tag)
		}
		if hdr <= 0 || end+hdr > len(raw) {
			return false
		}
		if !sawSession && tag == 10 {
			if !packetFits(raw, end, hdr, body, limit) {
				return false
			}
			end += hdr + body
			continue
		}
		if tag == 1 || tag == 3 {
			if end+hdr >= len(raw) {
				return false
			}
			ver := raw[end+hdr]
			if ver != 3 && ver != 4 && ver != 6 {
				return false
			}
			if !packetFits(raw, end, hdr, body, limit) {
				return false
			}
			sawSession = true
			end += hdr + body
			continue
		}
		if sawSession && encryptedDataTag(tag) {
			return true
		}
		return false
	}
	return false
}

func packetFits(raw []byte, end, hdr, body, limit int) bool {
	if body < 0 || hdr > len(raw)-end || body > len(raw)-end-hdr {
		return false
	}
	return end+hdr+body <= limit
}

func packetTag(b0 byte) int {
	if b0&0x40 != 0 {
		return int(b0 & 0x3f)
	}
	return int((b0 & 0x3c) >> 2)
}

func encryptedDataTag(tag int) bool {
	return tag == 9 || tag == 18 || tag == 20
}

func packetFrame(raw []byte, i int) (hdr, body int, stop, ok bool) {
	if i >= len(raw) {
		return 0, 0, false, false
	}
	b0 := raw[i]
	if b0&0x80 == 0 {
		return 0, 0, false, false
	}
	if b0&0x40 != 0 {
		if i+1 >= len(raw) {
			return 0, 0, false, false
		}
		l0 := int(raw[i+1])
		switch {
		case l0 < 192:
			return 2, l0, false, true
		case l0 < 224:
			if i+2 >= len(raw) {
				return 0, 0, false, false
			}
			return 3, ((l0 - 192) << 8) + int(raw[i+2]) + 192, false, true
		case l0 == 255:
			if i+6 > len(raw) {
				return 0, 0, false, false
			}
			return 6, int(binary.BigEndian.Uint32(raw[i+2 : i+6])), false, true
		default:
			// Partial body length. Do not include this packet.
			return 0, 0, true, true
		}
	}
	switch b0 & 0x03 {
	case 0:
		if i+1 >= len(raw) {
			return 0, 0, false, false
		}
		return 2, int(raw[i+1]), false, true
	case 1:
		if i+2 >= len(raw) {
			return 0, 0, false, false
		}
		return 3, int(raw[i+1])<<8 | int(raw[i+2]), false, true
	case 2:
		if i+5 > len(raw) {
			return 0, 0, false, false
		}
		return 5, int(binary.BigEndian.Uint32(raw[i+1 : i+5])), false, true
	default:
		// Indeterminate length consumes the rest. Stop before it.
		return 0, 0, true, true
	}
}
