package mailpgp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/mail"
	"os"
	"path/filepath"
	"strings"

	"github.com/r404r/RnpArmor/internal/rnp"
)

const (
	maxAttachedKeys     = 8
	maxKeyBlob          = 256 << 10
	maxAutocryptHeaders = 8

	KeySourceMIME       = "mime"
	KeySourceAttachment = "attachment"
	KeySourceAutocrypt  = "autocrypt"
	KeySourceFile       = "file"

	TrialReverify  = "reverify"
	TrialMissing   = "missing-key"
	TrialMismatch  = "mismatch"
	TrialBad       = "bad-signature"
	TrialUnchecked = "unchecked"
	// TrialSealed means the ciphertext could not be opened for a trial.
	// It is not a match and it does not select a key.
	TrialSealed    = "sealed"
	baselineAbsent = "absent"
)

// KeyClue is a filename, address, or header name. It is not evidence that a
// signature is valid or that a key is trusted.
type KeyClue struct {
	Source string `json:"source"`
	Text   string `json:"text"`
}

// KeyCandidate is one public key found on the current layer or in a chosen file.
// The same fingerprint is listed once. A different key with the same name stays.
type KeyCandidate struct {
	Source             string    `json:"source"`
	Clues              []KeyClue `json:"clues"`
	UIDs               []string  `json:"uids"`
	PrimaryFingerprint string    `json:"primary_fingerprint"`
	Subkeys            []string  `json:"subkeys"`
	// Packets is this public key only. A confirmation writes one selected key.
	Packets []byte `json:"packets,omitempty"`
}

// SigTrial is one signature on the current layer, checked against the
// candidate public keys only. PacketID is the signature packet's key id
// and is not a verification result.
type SigTrial struct {
	Index              int    `json:"index"`
	Outcome            string `json:"outcome"`
	SigningFingerprint string `json:"signing_fingerprint,omitempty"`
	PrimaryFingerprint string `json:"primary_fingerprint,omitempty"`
	PacketID           string `json:"packet_id,omitempty"`
	Candidate          int    `json:"candidate"`
}

// KeyAllow is one public key that trial-checked a signature on this layer.
// Fingerprint is the primary fingerprint. KeysSHA is that key's packet bytes.
type KeyAllow struct {
	Fingerprint string `json:"fingerprint"`
	KeysSHA     string `json:"keys_sha"`
}

// KeyBinding ties a preview to one opened mail, one layer, one workspace,
// and the keys that actually trial-checked a signature. KeysSHA is the
// digest of Allowed, not a blob of every candidate.
type KeyBinding struct {
	MailSHA   string     `json:"mail_sha"`
	LayerSHA  string     `json:"layer_sha"`
	Layer     []int      `json:"layer"`
	Workspace string     `json:"workspace"`
	DirDev    uint64     `json:"dir_dev"`
	DirIno    uint64     `json:"dir_ino"`
	Baseline  string     `json:"baseline"`
	KeysSHA   string     `json:"keys_sha"`
	Allowed   []KeyAllow `json:"allowed,omitempty"`
}

// KeyPreview describes keys and trial results. Packets are the public keys
// a later confirmation may write. PreviewMailKeys does not write them.
type KeyPreview struct {
	Candidates []KeyCandidate `json:"candidates"`
	Trials     []SigTrial     `json:"trials"`
	Binding    KeyBinding     `json:"binding"`
	Packets    []byte         `json:"packets"`
}

// Clear wipes the public key bytes held by a preview.
func (p *KeyPreview) Clear() {
	if p == nil {
		return
	}
	wipe(p.Packets)
	for i := range p.Candidates {
		wipe(p.Candidates[i].Packets)
	}
	*p = KeyPreview{}
}

// KeyInspect asks for a preview. Origin is "mail" or "file".
// File is used when it is set. Otherwise FilePath is read, with the key size cap.
type KeyInspect struct {
	Request
	Origin   string
	FilePath string
	File     []byte
	// Passphrase is asked only to decrypt this layer for a trial.
	// It is not stored and it is not sent as a worker field.
	Passphrase func(context.Context, Key) ([]byte, error)
}

// KeyApply writes the one public key named by Selected.
type KeyApply struct {
	Request
	Binding  KeyBinding
	Packets  []byte
	Selected string
	// Passphrase is asked only when a trial must decrypt this layer again.
	Passphrase func(context.Context, Key) ([]byte, error)
	// beforePublish runs after the new public ring bytes are known and
	// before they replace the file. A failure leaves the ring unchanged.
	beforePublish func(ringSHA string) error
}

// KeyApplyResult reports the public ring publish separately from a later check.
// Written is the atomic replace. Pending means the receipt was lost and the
// ring could not be read back. After is a post-publish note, not a failed write.
type KeyApplyResult struct {
	Written bool   `json:"written"`
	Pending bool   `json:"pending,omitempty"`
	RingSHA string `json:"ring_sha,omitempty"`
	After   string `json:"after,omitempty"`
}

type keyHit struct {
	clues []KeyClue
	view  rnp.PublicKeyView
}

// PreviewMailKeys finds public keys and tries the current layer's signatures
// against only those keys. An encrypted layer is decrypted with the workspace
// secret, then the original signature bytes are tried in an isolated session.
// It does not read a network and does not write.
func PreviewMailKeys(ctx context.Context, in KeyInspect) (KeyPreview, error) {
	if err := ctx.Err(); err != nil {
		return KeyPreview{}, err
	}
	abs, raw, err := boundMail(ctx, in.Request)
	if err != nil {
		return KeyPreview{}, err
	}
	defer wipe(raw)
	if in.SourceSHA == "" || shaHex(raw) != in.SourceSHA {
		return KeyPreview{}, ErrSourceChanged
	}
	doc, layerRaw, follow, err := currentLayer(raw, in.Path, in.Layer, in.limits, 0, false)
	if err != nil {
		return KeyPreview{}, err
	}
	if in.LayerSHA != "" && shaHex(layerRaw) != in.LayerSHA {
		return KeyPreview{}, ErrSourceChanged
	}
	lib, err := libraryPath(in.LibraryPath)
	if err != nil {
		return KeyPreview{}, err
	}
	cb, wipePass := rememberPass(Callbacks{Passphrase: in.Passphrase})
	defer wipePass()
	keyDoc, cipher, used, packetN, openErr := decryptForTrial(ctx, lib, in.Request, cb, doc, follow)
	defer wipe(cipher)
	var hits []keyHit
	if in.Origin == "file" {
		hits, err = keysFor(ctx, in, parsed{})
	} else if openErr == nil {
		hits, err = keysFor(ctx, in, keyDoc)
	}
	if err != nil {
		return KeyPreview{}, err
	}
	defer wipeHits(hits)
	if openErr != nil && !sealedTrial(openErr) {
		return KeyPreview{}, openErr
	}
	if sealedTrial(openErr) && in.Origin != "file" {
		return KeyPreview{}, fail(ErrDecrypt, "ciphertext could not be opened for a trial")
	}
	hits, err = dedupHits(hits)
	if err != nil {
		return KeyPreview{}, err
	}
	packets := joinPackets(hits)
	defer wipe(packets)
	cands := candidatesOf(hits)
	var trials []SigTrial
	if sealedTrial(openErr) {
		trials = []SigTrial{{Index: 0, Outcome: TrialSealed, Candidate: -1}}
	} else {
		trials, cands, err = trialPrepared(ctx, lib, in.Request, cb, keyDoc, cipher, packets, cands, used, packetN)
		if err != nil {
			return KeyPreview{}, err
		}
	}
	base, pub, err := pubBaseline(abs)
	wipe(pub)
	if err != nil {
		return KeyPreview{}, err
	}
	dev, ino, err := dirIdentity(abs)
	if err != nil {
		return KeyPreview{}, fail(ErrKeyring, "workspace directory changed")
	}
	allowed := allowedKeys(cands, trials)
	return KeyPreview{
		Candidates: cands,
		Trials:     trials,
		Packets:    append([]byte(nil), packets...),
		Binding: KeyBinding{
			MailSHA:   shaHex(raw),
			LayerSHA:  shaHex(layerRaw),
			Layer:     append([]int(nil), in.Layer...),
			Workspace: abs,
			DirDev:    dev,
			DirIno:    ino,
			Baseline:  base,
			KeysSHA:   allowDigest(allowed),
			Allowed:   allowed,
		},
	}, nil
}

// ApplyMailKeys writes one selected public key that trial-checked this layer.
// The secret ring is not opened for writing. A mismatch, a canceled caller,
// or a failed merge leaves both ring files unchanged.
func ApplyMailKeys(ctx context.Context, in KeyApply) (KeyApplyResult, error) {
	if err := ctx.Err(); err != nil {
		return KeyApplyResult{}, err
	}
	packets := append([]byte(nil), in.Packets...)
	defer wipe(packets)
	if err := ctx.Err(); err != nil {
		return KeyApplyResult{}, err
	}
	abs, raw, err := boundMail(ctx, in.Request)
	if err != nil {
		return KeyApplyResult{}, err
	}
	defer wipe(raw)
	if in.SourceSHA == "" || shaHex(raw) != in.SourceSHA {
		return KeyApplyResult{}, ErrSourceChanged
	}
	if err := sameBindingMail(in.Binding, abs, raw, in.Layer); err != nil {
		return KeyApplyResult{}, err
	}
	doc, layerRaw, follow, err := currentLayer(raw, in.Path, in.Layer, in.limits, 0, false)
	if err != nil {
		return KeyApplyResult{}, err
	}
	if shaHex(layerRaw) != in.Binding.LayerSHA || allowDigest(in.Binding.Allowed) != in.Binding.KeysSHA {
		return KeyApplyResult{}, ErrKeyStale
	}
	if in.LayerSHA != "" && in.LayerSHA != in.Binding.LayerSHA {
		return KeyApplyResult{}, ErrSourceChanged
	}
	if err := selectedPackets(in.Selected, packets, in.Binding.Allowed); err != nil {
		return KeyApplyResult{}, err
	}
	views, err := rnp.SplitPublicKeys(packets, maxAttachedKeys)
	if err != nil {
		return KeyApplyResult{}, keyMaterial(err)
	}
	if len(views) != 1 || normFP(views[0].Fingerprint) != normFP(in.Selected) {
		return KeyApplyResult{}, fail(ErrKeyMaterial, "confirmation is not the selected public key")
	}
	lib, err := libraryPath(in.LibraryPath)
	if err != nil {
		return KeyApplyResult{}, err
	}
	cb, wipePass := rememberPass(Callbacks{Passphrase: in.Passphrase})
	defer wipePass()
	if err := confirmTrial(ctx, lib, in.Request, cb, doc, packets, in.Selected, follow); err != nil {
		return KeyApplyResult{}, err
	}
	ringSHA, published, perr := publishPublic(ctx, lib, abs, in.Path, packets, views, in.Binding, in.beforePublish)
	if !published {
		return KeyApplyResult{}, perr
	}
	res := KeyApplyResult{Written: true, RingSHA: ringSHA}
	if perr != nil {
		res.After = string(publicCode(perr))
	}
	return res, nil
}

func boundMail(ctx context.Context, req Request) (string, []byte, error) {
	abs, err := filepath.Abs(strings.TrimSpace(req.Workspace))
	if err != nil || strings.TrimSpace(req.Workspace) == "" || !filepath.IsAbs(abs) {
		return "", nil, fail(ErrKeyring, "workspace path must be absolute")
	}
	info, err := os.Stat(abs)
	if err != nil || !info.IsDir() {
		return "", nil, fail(ErrKeyring, "workspace is not a key ring directory")
	}
	raw, err := readMailFile(ctx, req.Path)
	if err != nil {
		return "", nil, err
	}
	return abs, raw, nil
}

func keysFor(ctx context.Context, in KeyInspect, doc parsed) ([]keyHit, error) {
	switch in.Origin {
	case "mail", "":
		return mailKeys(doc)
	case "file":
		blob := in.File
		owned := false
		if len(blob) == 0 {
			read, err := readKeyFile(ctx, in.FilePath)
			if err != nil {
				return nil, err
			}
			blob, owned = read, true
		}
		if owned {
			defer wipe(blob)
		}
		if len(blob) > maxKeyBlob {
			return nil, fail(ErrKeyMaterial, "file is over the key cap")
		}
		views, err := rnp.SplitPublicKeys(blob, maxAttachedKeys)
		if err != nil {
			if errors.Is(err, rnp.ErrEmpty) {
				return nil, fail(ErrNoPublicKey, "file has no public key")
			}
			return nil, keyMaterial(err)
		}
		hits := make([]keyHit, len(views))
		for i, view := range views {
			hits[i] = keyHit{clues: []KeyClue{{Source: KeySourceFile, Text: filepath.Base(in.FilePath)}}, view: view}
		}
		return hits, nil
	default:
		return nil, fail(ErrMalformed, "key origin is unknown")
	}
}

func mailKeys(doc parsed) ([]keyHit, error) {
	var hits []keyHit
	auto, err := autocryptKeys(doc.headerBlock)
	if err != nil {
		return nil, err
	}
	for _, view := range auto {
		hits = append(hits, keyHit{clues: []KeyClue{{Source: KeySourceAutocrypt, Text: "Autocrypt"}}, view: view})
	}
	for _, at := range doc.attachments {
		found, ferr := attachmentKeys(at)
		if ferr != nil {
			return nil, ferr
		}
		hits = append(hits, found...)
	}
	if len(hits) > maxAttachedKeys {
		return nil, fail(ErrKeyMaterial, "too many public keys")
	}
	return hits, nil
}

func attachmentKeys(at Attachment) ([]keyHit, error) {
	if len(at.Bytes) == 0 {
		return nil, nil
	}
	declared := mediaOnly(at.MediaType) == "application/pgp-keys"
	if !declared && !looksLikePublicKey(at.Bytes) {
		return nil, nil
	}
	if len(at.Bytes) > maxKeyBlob {
		return nil, fail(ErrKeyMaterial, "attachment is over the key cap")
	}
	views, err := rnp.SplitPublicKeys(at.Bytes, maxAttachedKeys)
	if err != nil {
		if !declared && errors.Is(err, rnp.ErrEmpty) {
			return nil, nil
		}
		return nil, keyMaterial(err)
	}
	source := KeySourceAttachment
	if declared {
		source = KeySourceMIME
	}
	out := make([]keyHit, len(views))
	for i, view := range views {
		out[i] = keyHit{clues: []KeyClue{{Source: source, Text: at.Name}}, view: view}
	}
	return out, nil
}

func looksLikePublicKey(b []byte) bool {
	t := bytes.TrimSpace(b)
	if len(t) == 0 {
		return false
	}
	upper := bytes.ToUpper(t)
	if bytes.Contains(upper, []byte("BEGIN PGP PUBLIC KEY BLOCK")) ||
		bytes.Contains(upper, []byte("BEGIN PGP PRIVATE KEY BLOCK")) ||
		bytes.Contains(upper, []byte("BEGIN PGP SECRET KEY BLOCK")) {
		return true
	}
	if t[0]&0x80 == 0 {
		return false
	}
	tag := int((t[0] >> 2) & 0x0f)
	if t[0]&0x40 != 0 {
		tag = int(t[0] & 0x3f)
	}
	return tag == 5 || tag == 6 || tag == 7
}

func dedupHits(in []keyHit) ([]keyHit, error) {
	var out []keyHit
	index := map[string]int{}
	for _, hit := range in {
		fp := normFP(hit.view.Fingerprint)
		if fp == "" {
			return nil, fail(ErrKeyMaterial, "public key has no fingerprint")
		}
		if i, ok := index[fp]; ok {
			if !bytes.Equal(out[i].view.Packets, hit.view.Packets) {
				wipe(hit.view.Packets)
				return nil, fail(ErrKeyMaterial, "one fingerprint has two different keys")
			}
			out[i].clues = append(out[i].clues, hit.clues...)
			wipe(hit.view.Packets)
			continue
		}
		if len(out) >= maxAttachedKeys {
			return nil, fail(ErrKeyMaterial, "too many public keys")
		}
		index[fp] = len(out)
		out = append(out, hit)
	}
	return out, nil
}

func candidatesOf(hits []keyHit) []KeyCandidate {
	out := make([]KeyCandidate, len(hits))
	for i, hit := range hits {
		source := ""
		if len(hit.clues) > 0 {
			source = hit.clues[0].Source
		}
		out[i] = KeyCandidate{
			Source:             source,
			Clues:              append([]KeyClue(nil), hit.clues...),
			UIDs:               append([]string(nil), hit.view.UIDs...),
			PrimaryFingerprint: normFP(hit.view.Fingerprint),
			Subkeys:            append([]string(nil), hit.view.Subkeys...),
			Packets:            append([]byte(nil), hit.view.Packets...),
		}
	}
	return out
}

func joinPackets(hits []keyHit) []byte {
	var out []byte
	for _, hit := range hits {
		out = append(out, hit.view.Packets...)
	}
	return out
}

func wipeHits(hits []keyHit) {
	for i := range hits {
		wipe(hits[i].view.Packets)
	}
}

func autocryptKeys(header []byte) ([]rnp.PublicKeyView, error) {
	if len(header) == 0 {
		return nil, nil
	}
	if len(header) > maxTransportHeader {
		if bytes.Contains(bytes.ToLower(header), []byte("autocrypt:")) {
			return nil, fail(ErrKeyMaterial, "autocrypt header is over the cap")
		}
		return nil, nil
	}
	h, err := readMIMEHeader(header)
	if err != nil || len(h["Autocrypt"]) == 0 {
		return nil, nil
	}
	values := h["Autocrypt"]
	if len(values) > maxAutocryptHeaders {
		return nil, fail(ErrKeyMaterial, "too many autocrypt headers")
	}
	if len(h["From"]) != 1 {
		return nil, nil
	}
	field := decodeField(h["From"][0], "from")
	from := mailboxAddrs(field.Value)
	if field.Damaged || len(from) != 1 {
		return nil, nil
	}
	var raws [][]byte
	for _, value := range values {
		addr, raw, ok := parseAutocrypt(value)
		if !ok {
			continue
		}
		if addr != from[0] {
			continue
		}
		raws = append(raws, raw)
	}
	if len(raws) != 1 {
		for _, raw := range raws {
			wipe(raw)
		}
		return nil, nil
	}
	defer wipe(raws[0])
	views, err := rnp.SplitPublicKeys(raws[0], 1)
	if err != nil {
		return nil, keyMaterial(err)
	}
	if len(views) != 1 {
		return nil, fail(ErrKeyMaterial, "autocrypt keydata is not one public key")
	}
	return views, nil
}

func parseAutocrypt(value string) (string, []byte, bool) {
	seen := map[string]bool{}
	var addr, keydata string
	for _, part := range strings.Split(value, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			return "", nil, false
		}
		key := strings.ToLower(strings.TrimSpace(part[:eq]))
		val := strings.TrimSpace(part[eq+1:])
		if seen[key] {
			return "", nil, false
		}
		seen[key] = true
		switch key {
		case "addr":
			addr = val
		case "keydata":
			keydata = val
		case "prefer-encrypt":
			if val != "mutual" {
				return "", nil, false
			}
		default:
			return "", nil, false
		}
	}
	if addr == "" || keydata == "" || strings.ContainsAny(addr, " \t<>\"") {
		return "", nil, false
	}
	if _, err := mail.ParseAddress(addr); err != nil {
		return "", nil, false
	}
	compact := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		default:
			return r
		}
	}, keydata)
	raw, err := base64.StdEncoding.DecodeString(compact)
	if err != nil || len(raw) == 0 || len(raw) > maxKeyBlob {
		return "", nil, false
	}
	return strings.ToLower(addr), raw, true
}

func mailboxAddrs(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	list, err := mail.ParseAddressList(s)
	if err != nil || len(list) == 0 {
		if validSMTP(s) {
			return []string{strings.ToLower(s)}
		}
		return nil
	}
	var out []string
	for _, a := range list {
		if a == nil || !validSMTP(a.Address) {
			return nil
		}
		out = append(out, strings.ToLower(a.Address))
	}
	return out
}

func rememberPass(cb Callbacks) (Callbacks, func()) {
	var held []byte
	var have bool
	orig := cb.Passphrase
	cb.Passphrase = func(ctx context.Context, key Key) ([]byte, error) {
		if have {
			return append([]byte(nil), held...), nil
		}
		if orig == nil {
			return nil, ErrBadPassphrase
		}
		pass, err := orig(ctx, key)
		if err != nil {
			wipe(pass)
			return nil, err
		}
		held = append([]byte(nil), pass...)
		have = true
		return pass, nil
	}
	return cb, func() { wipe(held) }
}

func sealedTrial(err error) bool {
	return errors.Is(err, errSealed)
}

// retainTrialDoc copies the signature inputs and key material out of a
// decrypted buffer. The plaintext body itself is not kept.
func retainTrialDoc(doc parsed) parsed {
	out := doc
	out.signedEntity = append([]byte(nil), doc.signedEntity...)
	out.sig = append([]byte(nil), doc.sig...)
	out.inlineSign = append([]byte(nil), doc.inlineSign...)
	out.headerBlock = append([]byte(nil), doc.headerBlock...)
	out.attachments = copyAtts(doc.attachments)
	out.body = nil
	out.html = nil
	out.cipher = nil
	out.nested = nil
	return out
}

var errSealed = errors.New("sealed")

// decryptForTrial opens a ciphertext with the same decrypt path as Process.
// follow is the layer path this stored document did not consume. Formal open
// applies that path to the plaintext, and so does this trial. The returned
// document is that selected message. cipher is the encrypted bytes, and
// packetN is how many OpenPGP packet signatures the decrypt reported.
// Keys and MIME signatures come only from the selected message.
func decryptForTrial(ctx context.Context, lib string, req Request, cb Callbacks, doc parsed, follow []int) (parsed, []byte, string, int, error) {
	if doc.cipher == nil {
		return doc, nil, "", 0, nil
	}
	cipher := append([]byte(nil), doc.cipher...)
	dec, err := decryptBlob(ctx, req, cb, lib, cipher)
	plain := dec.plain
	dec.plain = nil
	used := ""
	if dec.used != nil {
		used = dec.used.PrimaryFingerprint
	}
	packetN := len(dec.sigs)
	if err != nil {
		wipe(plain)
		if errors.Is(err, context.Canceled) || errors.Is(err, ErrTooLarge) || errors.Is(err, ErrBadPassphrase) ||
			errors.Is(err, ErrKeyring) || errors.Is(err, ErrKeyringTooLarge) || errors.Is(err, ErrMissingSecret) {
			wipe(cipher)
			return parsed{}, nil, "", 0, err
		}
		return parsed{}, cipher, used, 0, errSealed
	}
	defer wipe(plain)
	if mailDocument(plain) {
		inner, _, _, ierr := currentLayer(plain, "", follow, req.limits, 0, false)
		if ierr != nil && follow != nil {
			// The path names a message inside this plaintext. A sibling is not evidence.
			wipe(cipher)
			return parsed{}, nil, "", 0, ierr
		}
		if ierr == nil && (inner.signedEntity != nil || inner.inlineSign != nil || len(inner.attachments) > 0 || len(inner.headerBlock) > 0) {
			// currentLayer's slices alias the plaintext. Copy them before wipe.
			return retainTrialDoc(inner), cipher, used, packetN, nil
		}
	}
	bare := doc
	bare.cipher = nil
	return bare, cipher, used, packetN, nil
}

// trialPrepared checks every real signature formal open shows for this layer.
// OpenPGP packet signatures come first, then MIME or inline signatures.
// A missing key on one signature does not cancel a different signature that verified.
func trialPrepared(ctx context.Context, lib string, req Request, cb Callbacks, doc parsed, cipher, packets []byte, cands []KeyCandidate, used string, packetN int) ([]SigTrial, []KeyCandidate, error) {
	var trials []SigTrial
	if packetN > 0 && len(cipher) > 0 {
		packet, next, err := trialCipherSignature(ctx, lib, req, cb, doc, cipher, packets, cands, used)
		if err != nil {
			return nil, nil, err
		}
		cands = next
		if len(packet) == 0 {
			packet = make([]SigTrial, packetN)
			for i := range packet {
				packet[i] = SigTrial{Index: i, Outcome: TrialSealed, Candidate: -1}
			}
		}
		trials = append(trials, packet...)
	}
	if doc.signedEntity != nil || doc.inlineSign != nil {
		mime, next, err := trialLayer(ctx, lib, doc, packets, cands)
		if err != nil {
			return nil, nil, err
		}
		cands = next
		base := len(trials)
		for i := range mime {
			mime[i].Index = base + i
		}
		trials = append(trials, mime...)
	}
	if len(trials) == 0 {
		if len(cipher) > 0 {
			got, next, err := trialCipherSignature(ctx, lib, req, cb, doc, cipher, packets, cands, used)
			if err != nil {
				return nil, nil, err
			}
			if len(got) > 0 {
				return got, next, nil
			}
			cands = next
		}
		return []SigTrial{{Index: 0, Outcome: TrialUnchecked, Candidate: -1}}, cands, nil
	}
	return dropUnmatched(trials), cands, nil
}

func trialCipherSignature(ctx context.Context, lib string, req Request, cb Callbacks, doc parsed, cipher, packets []byte, cands []KeyCandidate, used string) ([]SigTrial, []KeyCandidate, error) {
	cands, err := refreshImported(ctx, lib, packets, cands)
	if err != nil {
		return nil, nil, err
	}
	ring, secretUnreadable, err := openRing(ctx, lib, req.Workspace, true)
	if err != nil {
		return nil, nil, err
	}
	defer ring.Close()
	if secretUnreadable {
		return []SigTrial{{Index: 0, Outcome: TrialSealed, Candidate: -1}}, cands, nil
	}
	sec, fp, err := trialSecret(ctx, ring, req, used)
	if err != nil || len(sec) == 0 {
		wipe(sec)
		return []SigTrial{{Index: 0, Outcome: TrialSealed, Candidate: -1}}, cands, nil
	}
	defer wipe(sec)
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		return nil, nil, fail(ErrFileType, "library could not be opened")
	}
	defer sess.Close()
	if len(packets) > 0 {
		if err := sess.ImportPublicOnly(ctx, nil, packets); err != nil {
			return nil, nil, keyMaterial(err)
		}
	}
	if _, err := sess.ImportKeys(ctx, sec); err != nil {
		return []SigTrial{{Index: 0, Outcome: TrialSealed, Candidate: -1}}, cands, nil
	}
	if err := unlockTrial(ctx, sess, cb, fp); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, ErrBadPassphrase) {
			return nil, nil, err
		}
		return []SigTrial{{Index: 0, Outcome: TrialSealed, Candidate: -1}}, cands, nil
	}
	var outcome rnp.MailOutcome
	if normFP(req.SelectedFingerprint) != "" {
		outcome, err = sess.MailOpenAllowHidden(ctx, cipher)
	} else {
		outcome, err = sess.MailOpen(ctx, cipher)
	}
	if err != nil {
		outcome.Wipe()
		return []SigTrial{{Index: 0, Outcome: TrialSealed, Candidate: -1}}, cands, nil
	}
	defer outcome.Wipe()
	if !outcome.Encrypted || !outcome.Integrity || outcome.Exec != 0 {
		if badPassphraseText(outcome.ExecText) {
			return nil, nil, ErrBadPassphrase
		}
		return []SigTrial{{Index: 0, Outcome: TrialSealed, Candidate: -1}}, cands, nil
	}
	if len(outcome.Sigs) == 0 {
		return nil, cands, nil
	}
	from := mailboxAddrs(doc.header.From)
	trials := make([]SigTrial, len(outcome.Sigs))
	for i, ms := range outcome.Sigs {
		trials[i] = classifyTrial(i, signatureFrom(ms), cands, from)
	}
	return dropUnmatched(trials), cands, nil
}

func trialSecret(ctx context.Context, ring *rnp.Session, req Request, used string) ([]byte, string, error) {
	keys, err := listMailPrimaryKeys(ctx, ring)
	if err != nil {
		return nil, "", err
	}
	try := []string{normFP(used), normFP(req.SelectedFingerprint)}
	for _, key := range keys {
		if hasSecret(key) && len(try) == 2 && try[0] == "" && try[1] == "" {
			try = append(try, normFP(key.Fingerprint))
		}
	}
	seen := map[string]bool{}
	var only string
	secrets := 0
	for _, key := range keys {
		if !hasSecret(key) {
			continue
		}
		secrets++
		only = normFP(key.Fingerprint)
	}
	if secrets == 1 {
		try = append(try, only)
	}
	for _, fp := range try {
		if fp == "" || seen[fp] {
			continue
		}
		seen[fp] = true
		sec, serr := ring.MailSecretBytes(ctx, fp)
		if serr != nil || len(sec) == 0 {
			wipe(sec)
			continue
		}
		return sec, fp, nil
	}
	return nil, "", nil
}

func keyFromSummary(key rnp.KeySummary) Key {
	return Key{
		PrimaryFingerprint: normFP(key.Fingerprint),
		PrimaryKeyID:       strings.ToUpper(key.KeyID),
		UserID:             key.PrimaryUID,
		Protected:          key.IsProtected,
	}
}

func unlockTrial(ctx context.Context, sess *rnp.Session, cb Callbacks, primary string) error {
	keys, err := sess.ListKeys(ctx)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if !key.IsPrimary || normFP(key.Fingerprint) != normFP(primary) || !key.IsProtected {
			continue
		}
		if cb.Passphrase == nil {
			return ErrBadPassphrase
		}
		pass, perr := cb.Passphrase(ctx, keyFromSummary(key))
		if perr != nil {
			wipe(pass)
			if errors.Is(perr, context.Canceled) {
				return perr
			}
			return ErrBadPassphrase
		}
		if len(pass) == 0 {
			return ErrBadPassphrase
		}
		err = sess.SetPassphrase(pass)
		wipe(pass)
		if err != nil {
			return ErrBadPassphrase
		}
		return nil
	}
	return nil
}

func refreshImported(ctx context.Context, lib string, packets []byte, cands []KeyCandidate) ([]KeyCandidate, error) {
	if len(packets) == 0 {
		return cands, nil
	}
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		return nil, fail(ErrFileType, "library could not be opened")
	}
	defer sess.Close()
	if err := sess.ImportPublicOnly(ctx, nil, packets); err != nil {
		return nil, keyMaterial(err)
	}
	keys, err := sess.ListKeys(ctx)
	if err != nil {
		return nil, fail(ErrKeyring, "imported public keys cannot be listed")
	}
	return refreshCandidates(keys, cands), nil
}

func dropUnmatched(in []SigTrial) []SigTrial {
	if len(in) == 0 {
		return []SigTrial{{Index: 0, Outcome: TrialUnchecked, Candidate: -1}}
	}
	out := make([]SigTrial, len(in))
	for i, tr := range in {
		if tr.Outcome == TrialReverify && tr.Candidate < 0 {
			tr.Outcome = TrialUnchecked
		}
		out[i] = tr
	}
	return out
}

func allowedKeys(cands []KeyCandidate, trials []SigTrial) []KeyAllow {
	var out []KeyAllow
	for i, cand := range cands {
		if !keyUsable(trials, i) {
			continue
		}
		fp := normFP(cand.PrimaryFingerprint)
		if fp == "" || len(cand.Packets) == 0 {
			continue
		}
		out = append(out, KeyAllow{Fingerprint: fp, KeysSHA: shaHex(cand.Packets)})
	}
	return out
}

func keyUsable(trials []SigTrial, index int) bool {
	saw := false
	for _, tr := range trials {
		if tr.Candidate != index {
			continue
		}
		if tr.Outcome != TrialReverify {
			return false
		}
		saw = true
	}
	return saw
}

func allowDigest(allowed []KeyAllow) string {
	var b bytes.Buffer
	for _, item := range allowed {
		b.WriteString(normFP(item.Fingerprint))
		b.WriteByte('\n')
		b.WriteString(item.KeysSHA)
		b.WriteByte('\n')
	}
	return shaHex(b.Bytes())
}

func selectedPackets(fp string, packets []byte, allowed []KeyAllow) error {
	want := normFP(fp)
	sum := shaHex(packets)
	if want == "" || len(packets) == 0 {
		return fail(ErrKeyMaterial, "no public key was selected")
	}
	for _, item := range allowed {
		if normFP(item.Fingerprint) == want && item.KeysSHA == sum {
			return nil
		}
	}
	return fail(ErrKeyMaterial, "the selected public key did not trial-check this signature")
}

func confirmTrial(ctx context.Context, lib string, req Request, cb Callbacks, doc parsed, packets []byte, selected string, follow []int) error {
	keyDoc, cipher, used, packetN, openErr := decryptForTrial(ctx, lib, req, cb, doc, follow)
	defer wipe(cipher)
	if openErr != nil {
		if sealedTrial(openErr) {
			return fail(ErrDecrypt, "ciphertext could not be opened for a trial")
		}
		return openErr
	}
	views, err := rnp.SplitPublicKeys(packets, 1)
	if err != nil {
		return keyMaterial(err)
	}
	if len(views) != 1 {
		return fail(ErrKeyMaterial, "confirmation is not one public key")
	}
	defer wipe(views[0].Packets)
	cands := []KeyCandidate{{
		PrimaryFingerprint: normFP(views[0].Fingerprint),
		UIDs:               append([]string(nil), views[0].UIDs...),
		Subkeys:            append([]string(nil), views[0].Subkeys...),
		Packets:            append([]byte(nil), packets...),
	}}
	trials, cands, err := trialPrepared(ctx, lib, req, cb, keyDoc, cipher, packets, cands, used, packetN)
	for i := range cands {
		wipe(cands[i].Packets)
	}
	if err != nil {
		return err
	}
	if !keyUsable(trials, 0) || !sameFingerprint(cands[0], selected) {
		return fail(ErrKeyMaterial, "the selected public key did not trial-check this signature")
	}
	return nil
}

func sameFingerprint(c KeyCandidate, fp string) bool {
	want := normFP(fp)
	if want == "" {
		return false
	}
	if normFP(c.PrimaryFingerprint) == want {
		return true
	}
	for _, sub := range c.Subkeys {
		if normFP(sub) == want {
			return true
		}
	}
	return false
}

func trialLayer(ctx context.Context, lib string, doc parsed, packets []byte, cands []KeyCandidate) ([]SigTrial, []KeyCandidate, error) {
	if doc.cipher != nil || (doc.signedEntity == nil && doc.inlineSign == nil) {
		return []SigTrial{{Index: 0, Outcome: TrialUnchecked, Candidate: -1}}, cands, nil
	}
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		return nil, nil, fail(ErrFileType, "library could not be opened")
	}
	defer sess.Close()
	if len(packets) > 0 {
		if err := sess.ImportPublicOnly(ctx, nil, packets); err != nil {
			return nil, nil, keyMaterial(err)
		}
		keys, err := sess.ListKeys(ctx)
		if err != nil {
			return nil, nil, fail(ErrKeyring, "imported public keys cannot be listed")
		}
		cands = refreshCandidates(keys, cands)
	}
	var data, sig []byte
	if doc.inlineSign != nil {
		data = signatureMaterial(doc.inlineSign)
	} else {
		data = doc.signedEntity
		sig = signatureMaterial(doc.sig)
	}
	out, err := verifyOn(ctx, sess, data, sig)
	if err != nil {
		return nil, nil, err
	}
	wipe(out.plain)
	from := mailboxAddrs(doc.header.From)
	trials := make([]SigTrial, len(out.sigs))
	for i, sigv := range out.sigs {
		trials[i] = classifyTrial(i, sigv, cands, from)
	}
	return trials, cands, nil
}

func refreshCandidates(keys []rnp.KeySummary, cands []KeyCandidate) []KeyCandidate {
	out := append([]KeyCandidate(nil), cands...)
	for i := range out {
		for _, key := range keys {
			if !key.IsPrimary || !sameListedKey(out[i], key) {
				continue
			}
			out[i].PrimaryFingerprint = normFP(key.Fingerprint)
			if strings.TrimSpace(key.PrimaryUID) != "" {
				out[i].UIDs = []string{key.PrimaryUID}
			}
			subs := make([]string, 0, len(key.Subkeys))
			for _, sub := range key.Subkeys {
				if fp := normFP(sub.Fingerprint); fp != "" {
					subs = append(subs, fp)
				}
			}
			out[i].Subkeys = subs
			break
		}
	}
	return out
}

func sameListedKey(c KeyCandidate, key rnp.KeySummary) bool {
	want := map[string]bool{}
	if fp := normFP(c.PrimaryFingerprint); fp != "" {
		want[fp] = true
	}
	for _, sub := range c.Subkeys {
		if fp := normFP(sub); fp != "" {
			want[fp] = true
		}
	}
	if want[normFP(key.Fingerprint)] {
		return true
	}
	for _, sub := range key.Subkeys {
		if want[normFP(sub.Fingerprint)] {
			return true
		}
	}
	return false
}

func classifyTrial(i int, sig Signature, cands []KeyCandidate, from []string) SigTrial {
	tr := SigTrial{Index: i, PacketID: sig.Signer.PacketID, Candidate: -1}
	switch sig.Status {
	case SignatureValid:
		tr.Outcome = TrialReverify
		tr.SigningFingerprint = normFP(sig.Signer.Fingerprint)
		tr.PrimaryFingerprint = normFP(sig.Signer.PrimaryFingerprint)
		tr.Candidate = matchCandidate(cands, tr.PrimaryFingerprint, tr.SigningFingerprint)
	case SignatureInvalid:
		tr.Outcome = TrialBad
		tr.SigningFingerprint = normFP(sig.Signer.Fingerprint)
		tr.PrimaryFingerprint = normFP(sig.Signer.PrimaryFingerprint)
		tr.Candidate = matchCandidate(cands, tr.PrimaryFingerprint, tr.SigningFingerprint)
	case SignatureMissingKey:
		if emailClue(sig, cands, from) {
			tr.Outcome = TrialMismatch
		} else {
			tr.Outcome = TrialMissing
		}
	default:
		tr.Outcome = TrialUnchecked
		tr.SigningFingerprint = normFP(sig.Signer.Fingerprint)
		tr.PrimaryFingerprint = normFP(sig.Signer.PrimaryFingerprint)
	}
	return tr
}

func emailClue(sig Signature, cands []KeyCandidate, from []string) bool {
	want := map[string]bool{}
	for _, addr := range from {
		want[addr] = true
	}
	for _, addr := range mailboxAddrs(sig.Signer.UserID) {
		want[addr] = true
	}
	if len(want) == 0 {
		return false
	}
	for _, cand := range cands {
		for _, uid := range cand.UIDs {
			for _, addr := range mailboxAddrs(uid) {
				if want[addr] {
					return true
				}
			}
		}
	}
	return false
}

func matchCandidate(cands []KeyCandidate, primary, signing string) int {
	for i, cand := range cands {
		fp := normFP(cand.PrimaryFingerprint)
		if primary != "" && fp == primary || signing != "" && fp == signing {
			return i
		}
		for _, sub := range cand.Subkeys {
			if signing != "" && normFP(sub) == signing {
				return i
			}
		}
	}
	return -1
}

// currentLayer reads the stored message the same way Process does.
// The third result is a layer path this document did not consume.
// Formal open applies that path to plaintext decrypted from the document.
func currentLayer(raw []byte, path string, layer []int, limits *jobLimit, depth int, single bool) (parsed, []byte, []int, error) {
	if depth > maxMIMEDepth {
		return parsed{}, nil, nil, fail(ErrMalformed, "message nesting is too deep")
	}
	if limits == nil {
		limits = &jobLimit{}
	}
	ext := strings.ToLower(filepath.Ext(path))
	var doc parsed
	var err error
	tree := &mimeTree{job: limits}
	if ext == ".msg" || (ext == "" && len(raw) >= 8 && raw[0] == 0xD0 && raw[1] == 0xCF) {
		doc, err = parseMSG(raw, limits)
	} else if ext == ".eml" || ext == "" || ext == ".mime" {
		doc, err = parseEMLDepth(raw, 0, tree, true)
	} else {
		return parsed{}, nil, nil, fail(ErrFileType, "only EML and MSG are accepted")
	}
	if err != nil {
		return parsed{}, nil, nil, err
	}
	if doc.lossy != "" {
		return parsed{}, nil, nil, fail(ErrLossyMSG, doc.lossy)
	}
	if !single {
		layers, lerr := layersOf(doc, raw, limits)
		if lerr != nil {
			return parsed{}, nil, nil, lerr
		}
		if layer == nil && len(layers) > 1 {
			return parsed{}, nil, nil, ErrChooseLayer
		}
		if layer != nil && len(layers) > 0 {
			picked := -1
			for i, item := range layers {
				if samePath(item.path, layer) {
					picked = i
					break
				}
			}
			if picked < 0 {
				return parsed{}, nil, nil, fail(ErrMalformed, "the selected layer does not exist")
			}
			// This document contained the choice, so the path is not left for plaintext.
			return currentLayer(layers[picked].raw, "", nil, limits, depth+1, true)
		}
		if layer == nil && len(layers) == 1 && !bytes.Equal(layers[0].raw, raw) {
			return currentLayer(layers[0].raw, "", nil, limits, depth+1, true)
		}
	}
	return doc, raw, append([]int(nil), layer...), nil
}

func sameBindingMail(b KeyBinding, abs string, raw []byte, layer []int) error {
	if b.MailSHA == "" || b.LayerSHA == "" || b.KeysSHA == "" || b.Baseline == "" || b.Workspace == "" {
		return ErrKeyStale
	}
	if filepath.Clean(b.Workspace) != filepath.Clean(abs) || !samePath(b.Layer, layer) {
		return ErrKeyStale
	}
	if shaHex(raw) != b.MailSHA {
		return ErrKeyStale
	}
	dev, ino, err := dirIdentity(abs)
	if err != nil || dev != b.DirDev || ino != b.DirIno {
		return ErrKeyStale
	}
	return nil
}

// publishAfterCommit runs only after pubring.gpg has been replaced.
// A failure does not roll the public ring back and does not clear Written.
var publishAfterCommit = func(string) error { return nil }

func publishPublic(ctx context.Context, lib, dir, mailPath string, packets []byte, views []rnp.PublicKeyView, want KeyBinding, before func(string) error) (string, bool, error) {
	base, pub, err := pubBaseline(dir)
	if err != nil {
		wipe(pub)
		return "", false, err
	}
	defer wipe(pub)
	if base != want.Baseline {
		return "", false, ErrKeyStale
	}
	oldSet, err := primarySet(ctx, lib, pub)
	if err != nil {
		return "", false, err
	}
	var ringSHA string
	var published bool
	err = rnp.WithMergeLock(dir, func() error {
		raw, err := readMailFile(ctx, mailPath)
		if err != nil {
			return err
		}
		defer wipe(raw)
		if err := sameBindingMail(want, dir, raw, want.Layer); err != nil {
			return err
		}
		_, layerRaw, _, err := currentLayer(raw, mailPath, want.Layer, nil, 0, false)
		if err != nil {
			return err
		}
		if shaHex(layerRaw) != want.LayerSHA {
			return ErrKeyStale
		}
		baseNow, pubNow, err := pubBaseline(dir)
		if err != nil {
			wipe(pubNow)
			return err
		}
		defer wipe(pubNow)
		if baseNow != want.Baseline || !bytes.Equal(pub, pubNow) {
			return ErrKeyStale
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		merged, err := mergePublic(ctx, lib, pubNow, packets)
		if err != nil {
			wipe(merged)
			return err
		}
		defer wipe(merged)
		if err := mergedKeeps(ctx, lib, merged, oldSet, views); err != nil {
			return err
		}
		ringSHA = shaHex(merged)
		if before != nil {
			if err := before(ringSHA); err != nil {
				return err
			}
		}
		again, pubAgain, err := pubBaseline(dir)
		if err != nil {
			wipe(pubAgain)
			return err
		}
		defer wipe(pubAgain)
		if again != baseNow || !bytes.Equal(pubNow, pubAgain) {
			return ErrKeyStale
		}
		pubPath := filepath.Join(dir, "pubring.gpg")
		if baseNow == baselineAbsent {
			if err := rnp.CreateRegularFile(pubPath, merged, 0o600); err != nil {
				return err
			}
		} else if err := rnp.ReplaceRegularFile(pubPath, merged); err != nil {
			return err
		}
		published = true
		return publishAfterCommit(dir)
	})
	return ringSHA, published, err
}

func readKeyFile(ctx context.Context, path string) ([]byte, error) {
	if !filepath.IsAbs(strings.TrimSpace(path)) {
		return nil, fail(ErrFileType, "key file path must be absolute")
	}
	b, err := rnp.ReadRegularLimit(ctx, path, maxKeyBlob)
	if err != nil {
		if errors.Is(err, rnp.ErrTooLarge) {
			return nil, fail(ErrKeyMaterial, "file is over the key cap")
		}
		if errors.Is(err, rnp.ErrEmpty) {
			return nil, fail(ErrNoPublicKey, "file is empty")
		}
		return nil, fail(ErrKeyMaterial, "key file cannot be read")
	}
	return b, nil
}

func pubBaseline(dir string) (string, []byte, error) {
	path := filepath.Join(dir, "pubring.gpg")
	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return baselineAbsent, nil, nil
		}
		return "", nil, fail(ErrKeyring, "public key ring cannot be read")
	}
	b, err := rnp.ReadRegularLimited(path)
	if err != nil {
		if errors.Is(err, rnp.ErrTooLarge) {
			return "", nil, ErrKeyringTooLarge
		}
		if errors.Is(err, rnp.ErrEmpty) {
			return "", nil, fail(ErrKeyring, "public key ring is empty")
		}
		return "", nil, fail(ErrKeyring, "public key ring cannot be read")
	}
	return shaHex(b), b, nil
}

func mergePublic(ctx context.Context, lib string, existing, extra []byte) ([]byte, error) {
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		return nil, fail(ErrFileType, "library could not be opened")
	}
	defer sess.Close()
	if err := sess.ImportPublicOnly(ctx, existing, extra); err != nil {
		return nil, keyMaterial(err)
	}
	out, err := sess.ExportPublicPackets(ctx)
	if err != nil || len(out) == 0 || len(out) > rnp.MaxInput {
		wipe(out)
		return nil, fail(ErrKeyMaterial, "public key ring could not be exported")
	}
	return out, nil
}

func primarySet(ctx context.Context, lib string, ring []byte) (map[string]bool, error) {
	set := map[string]bool{}
	if len(ring) == 0 {
		return set, nil
	}
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		return nil, fail(ErrFileType, "library could not be opened")
	}
	defer sess.Close()
	if err := sess.ImportPublicOnly(ctx, ring, nil); err != nil {
		return nil, keyMaterial(err)
	}
	keys, err := sess.ListKeys(ctx)
	if err != nil {
		return nil, fail(ErrKeyring, "public key ring cannot be read")
	}
	for _, key := range keys {
		if key.IsPrimary {
			set[normFP(key.Fingerprint)] = true
		}
	}
	return set, nil
}

func mergedKeeps(ctx context.Context, lib string, merged []byte, old map[string]bool, views []rnp.PublicKeyView) error {
	got, err := primarySet(ctx, lib, merged)
	if err != nil {
		return err
	}
	for fp := range old {
		if fp != "" && !got[fp] {
			return fail(ErrKeyMaterial, "an existing public key would be dropped")
		}
	}
	for _, view := range views {
		if !got[normFP(view.Fingerprint)] {
			return fail(ErrKeyMaterial, "the public key was not stored")
		}
	}
	return nil
}

func keyMaterial(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, rnp.ErrEmpty):
		return fail(ErrNoPublicKey, "no public key")
	case errors.Is(err, rnp.ErrCertSecret):
		return fail(ErrKeyMaterial, "secret key")
	case errors.Is(err, rnp.ErrTooLarge):
		return fail(ErrKeyMaterial, "too large")
	default:
		if _, ok := err.(*failure); ok {
			return err
		}
		return fail(ErrKeyMaterial, "damaged key")
	}
}

func shaHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
