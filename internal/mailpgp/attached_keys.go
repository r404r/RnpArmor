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

// KeyBinding ties a preview to one mail file, one layer, one workspace, and
// the exact public-key bytes. A later file, layer, directory, or keyring
// makes ApplyMailKeys refuse to write.
type KeyBinding struct {
	MailSHA   string `json:"mail_sha"`
	LayerSHA  string `json:"layer_sha"`
	Layer     []int  `json:"layer"`
	Workspace string `json:"workspace"`
	DirDev    uint64 `json:"dir_dev"`
	DirIno    uint64 `json:"dir_ino"`
	Baseline  string `json:"baseline"`
	KeysSHA   string `json:"keys_sha"`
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
	*p = KeyPreview{}
}

// KeyInspect asks for a preview. Origin is "mail" or "file".
// File is used when it is set. Otherwise FilePath is read, with the key size cap.
type KeyInspect struct {
	Request
	Origin   string
	FilePath string
	File     []byte
}

// KeyApply writes Packets only when Binding still matches.
type KeyApply struct {
	Request
	Binding KeyBinding
	Packets []byte
}

// KeyApplyResult reports whether the public keyring was replaced.
// Written is not a signature result. The caller checks the mail again.
type KeyApplyResult struct {
	Written bool `json:"written"`
}

type keyHit struct {
	clues []KeyClue
	view  rnp.PublicKeyView
}

// PreviewMailKeys finds public keys and tries the current layer's signatures
// against only those keys. It does not read a network and does not write.
func PreviewMailKeys(ctx context.Context, in KeyInspect) (KeyPreview, error) {
	if err := ctx.Err(); err != nil {
		return KeyPreview{}, err
	}
	abs, raw, err := boundMail(ctx, in.Request)
	if err != nil {
		return KeyPreview{}, err
	}
	defer wipe(raw)
	doc, layerRaw, err := currentLayer(raw, in.Path, in.Layer, in.limits, 0, false)
	if err != nil {
		return KeyPreview{}, err
	}
	hits, err := keysFor(ctx, in, doc)
	if err != nil {
		return KeyPreview{}, err
	}
	defer wipeHits(hits)
	hits, err = dedupHits(hits)
	if err != nil {
		return KeyPreview{}, err
	}
	packets := joinPackets(hits)
	defer wipe(packets)
	cands := candidatesOf(hits)
	lib, err := libraryPath(in.LibraryPath)
	if err != nil {
		return KeyPreview{}, err
	}
	trials, cands, err := trialLayer(ctx, lib, doc, packets, cands)
	if err != nil {
		return KeyPreview{}, err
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
			KeysSHA:   shaHex(packets),
		},
	}, nil
}

// ApplyMailKeys writes the previewed public keys into the current workspace
// public ring. The secret ring is not opened for writing. A mismatch, a
// canceled caller, or a failed merge leaves both ring files unchanged.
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
	if err := sameBindingMail(in.Binding, abs, raw, in.Layer); err != nil {
		return KeyApplyResult{}, err
	}
	doc, layerRaw, err := currentLayer(raw, in.Path, in.Layer, in.limits, 0, false)
	if err != nil {
		return KeyApplyResult{}, err
	}
	_ = doc
	if shaHex(layerRaw) != in.Binding.LayerSHA || shaHex(packets) != in.Binding.KeysSHA {
		return KeyApplyResult{}, ErrKeyStale
	}
	views, err := rnp.SplitPublicKeys(packets, maxAttachedKeys)
	if err != nil {
		return KeyApplyResult{}, keyMaterial(err)
	}
	if len(views) == 0 {
		return KeyApplyResult{}, fail(ErrNoPublicKey, "preview has no public key")
	}
	lib, err := libraryPath(in.LibraryPath)
	if err != nil {
		return KeyApplyResult{}, err
	}
	if err := publishPublic(ctx, lib, abs, in.Path, packets, views, in.Binding); err != nil {
		return KeyApplyResult{}, err
	}
	return KeyApplyResult{Written: true}, nil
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

func currentLayer(raw []byte, path string, layer []int, limits *jobLimit, depth int, single bool) (parsed, []byte, error) {
	if depth > maxMIMEDepth {
		return parsed{}, nil, fail(ErrMalformed, "message nesting is too deep")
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
		return parsed{}, nil, fail(ErrFileType, "only EML and MSG are accepted")
	}
	if err != nil {
		return parsed{}, nil, err
	}
	if doc.lossy != "" {
		return parsed{}, nil, fail(ErrLossyMSG, doc.lossy)
	}
	if !single {
		layers, lerr := layersOf(doc, raw, limits)
		if lerr != nil {
			return parsed{}, nil, lerr
		}
		if layer == nil && len(layers) > 1 {
			return parsed{}, nil, ErrChooseLayer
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
				return parsed{}, nil, fail(ErrMalformed, "the selected layer does not exist")
			}
			return currentLayer(layers[picked].raw, "", nil, limits, depth+1, true)
		}
		if layer == nil && len(layers) == 1 && !bytes.Equal(layers[0].raw, raw) {
			return currentLayer(layers[0].raw, "", nil, limits, depth+1, true)
		}
	}
	return doc, raw, nil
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

func publishPublic(ctx context.Context, lib, dir, mailPath string, packets []byte, views []rnp.PublicKeyView, want KeyBinding) error {
	secBefore, err := secretStamp(dir)
	if err != nil {
		return err
	}
	base, pub, err := pubBaseline(dir)
	if err != nil {
		wipe(pub)
		return err
	}
	defer wipe(pub)
	if base != want.Baseline {
		return ErrKeyStale
	}
	oldSet, err := primarySet(ctx, lib, pub)
	if err != nil {
		return err
	}
	return rnp.WithMergeLock(dir, func() error {
		raw, err := readMailFile(ctx, mailPath)
		if err != nil {
			return err
		}
		defer wipe(raw)
		if err := sameBindingMail(want, dir, raw, want.Layer); err != nil {
			return err
		}
		_, layerRaw, err := currentLayer(raw, mailPath, want.Layer, nil, 0, false)
		if err != nil {
			return err
		}
		if shaHex(layerRaw) != want.LayerSHA {
			return ErrKeyStale
		}
		secNow, err := secretStamp(dir)
		if err != nil || secNow != secBefore {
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
		secMid, err := secretStamp(dir)
		if err != nil || secMid != secBefore {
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
		secAfter, err := secretStamp(dir)
		if err != nil || secAfter != secBefore {
			return fail(ErrKeyring, "secret key ring changed")
		}
		return nil
	})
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

func secretStamp(dir string) (string, error) {
	path := filepath.Join(dir, "secring.gpg")
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return baselineAbsent, nil
		}
		return "", fail(ErrKeyring, "secret key ring cannot be read")
	}
	if !info.Mode().IsRegular() {
		return "", fail(ErrKeyring, "secret key ring is not a regular file")
	}
	if info.Size() > rnp.MaxInput {
		return "", ErrKeyringTooLarge
	}
	b, err := rnp.ReadRegularLimited(path)
	if err != nil {
		if errors.Is(err, rnp.ErrTooLarge) {
			return "", ErrKeyringTooLarge
		}
		return "", fail(ErrKeyring, "secret key ring cannot be read")
	}
	defer wipe(b)
	return shaHex(b), nil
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
