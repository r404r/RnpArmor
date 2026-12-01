package mailpgp

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/r404r/RnpArmor/internal/rnp"
)

const maxMailBytes = rnp.MailMaxBytes

// Process reads one EML or MSG and runs the mail OpenPGP path.
// Passphrases are taken only through Callbacks, kept in the librnp slot,
// and never written to disk or logs. Result may be returned together with
// ErrMissingSecret or ErrChooseLayer.
func Process(ctx context.Context, req Request, cb Callbacks) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	raw, err := readMailFile(ctx, req.Path)
	if err != nil {
		return Result{}, err
	}
	defer wipe(raw)
	sum := shaHex(raw)
	if req.SourceSHA != "" && req.SourceSHA != sum {
		return Result{}, ErrSourceChanged
	}
	lib, err := libraryPath(req.LibraryPath)
	if err != nil {
		return Result{}, err
	}
	res, err := processRaw(ctx, raw, req, cb, lib, 0, false, true)
	res.SourceSHA = sum
	if req.LayerSHA != "" && res.LayerSHA != "" && res.LayerSHA != req.LayerSHA {
		res.Clear()
		return Result{}, ErrSourceChanged
	}
	return res, err
}

func processRaw(ctx context.Context, raw []byte, req Request, cb Callbacks, lib string, depth int, single bool, stamp bool) (Result, error) {
	if depth > maxMIMEDepth {
		return Result{}, fail(ErrMalformed, "message nesting is too deep")
	}
	if req.limits == nil {
		req.limits = &jobLimit{}
	}
	stage(cb, StageParse)
	ext := strings.ToLower(filepath.Ext(req.Path))
	var doc parsed
	var err error
	tree := &mimeTree{job: req.limits}
	if ext == ".msg" || (ext == "" && len(raw) >= 8 && raw[0] == 0xD0 && raw[1] == 0xCF) {
		doc, err = parseMSG(raw, req.limits)
	} else if ext == ".eml" || ext == "" || ext == ".mime" {
		doc, err = parseEMLDepth(raw, 0, tree, true)
	} else {
		return Result{}, fail(ErrFileType, "only EML and MSG are accepted")
	}
	if err != nil {
		return Result{}, err
	}
	if doc.lossy != "" {
		return Result{}, fail(ErrLossyMSG, doc.lossy)
	}
	if !single {
		layers, lerr := layersOf(doc, raw, req.limits)
		if lerr != nil {
			return Result{}, lerr
		}
		if req.Layer == nil && len(layers) > 1 {
			res := Result{Header: doc.header, Layers: make([]Layer, len(layers))}
			for i, layer := range layers {
				res.Layers[i] = Layer{Path: append([]int(nil), layer.path...), Subject: layer.subject, Protection: layer.prot}
			}
			return res, ErrChooseLayer
		}
		if req.Layer != nil && len(layers) > 0 {
			picked := -1
			for i, layer := range layers {
				if samePath(layer.path, req.Layer) {
					picked = i
					break
				}
			}
			if picked < 0 {
				return Result{}, fail(ErrMalformed, "the selected layer does not exist")
			}
			next := req
			next.Layer = nil
			next.Path = ""
			return processRaw(ctx, layers[picked].raw, next, cb, lib, depth+1, true, stamp)
		}
		if req.Layer == nil && len(layers) == 1 && !bytes.Equal(layers[0].raw, raw) {
			next := req
			next.Layer = nil
			next.Path = ""
			return processRaw(ctx, layers[0].raw, next, cb, lib, depth+1, true, stamp)
		}
	}
	res, err := finishDoc(ctx, doc, req, cb, lib, depth)
	// The stamp is the stored layer, not plaintext opened from its ciphertext.
	if stamp {
		res.LayerSHA = shaHex(raw)
	}
	return res, err
}

type layerBlob struct {
	path    []int
	raw     []byte
	subject string
	prot    Protection
}

func layersOf(doc parsed, raw []byte, job *jobLimit) ([]layerBlob, error) {
	var out []layerBlob
	if doc.cipher != nil || doc.signedEntity != nil || doc.inlineSign != nil {
		prot := ProtectionPlain
		switch {
		case doc.cipher != nil && (doc.signedEntity != nil || doc.inlineSign != nil):
			prot = ProtectionEncryptedSigned
		case doc.cipher != nil:
			prot = ProtectionEncrypted
		default:
			prot = ProtectionSigned
		}
		out = append(out, layerBlob{path: []int{0}, raw: raw, subject: doc.header.Subject, prot: prot})
	}
	for i, n := range doc.nested {
		inner, err := parseEMLDepth(n.raw, 0, &mimeTree{job: job}, true)
		if err != nil {
			if errors.Is(err, ErrTooLarge) {
				return nil, err
			}
			continue
		}
		if inner.lossy != "" || inner.cipher != nil || inner.signedEntity != nil || inner.inlineSign != nil || len(inner.attachments) > 0 {
			prot := ProtectionPlain
			switch {
			case inner.cipher != nil:
				prot = ProtectionEncrypted
			case inner.lossy != "" || inner.signedEntity != nil || inner.inlineSign != nil:
				prot = ProtectionSigned
			}
			subj := n.subject
			if subj == "" {
				subj = inner.header.Subject
			}
			base := 0
			if len(out) > 0 && len(out[0].path) == 1 && out[0].path[0] == 0 && out[0].raw != nil && bytes.Equal(out[0].raw, raw) {
				base = 1
			}
			out = append(out, layerBlob{path: []int{base + i}, raw: n.raw, subject: subj, prot: prot})
		}
	}
	// An ordinary outer message and a protected attachment are different layers.
	// An uncovered attachment counts even when the outer has no text of its own.
	if uncoveredOuter(doc) && len(out) > 0 && !protectedCoverage(doc) {
		for i := range out {
			if len(out[i].path) == 1 {
				out[i].path = []int{out[i].path[0] + 1}
			}
		}
		out = append([]layerBlob{{
			path: []int{0}, raw: raw, subject: doc.header.Subject, prot: ProtectionPlain,
		}}, out...)
	}
	if len(out) == 1 && out[0].path != nil && len(doc.nested) == 0 {
		return nil, nil
	}
	return out, nil
}

func samePath(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func finishDoc(ctx context.Context, doc parsed, req Request, cb Callbacks, lib string, depth int) (Result, error) {
	res := Result{Header: doc.header}
	if doc.inlineSign != nil {
		stage(cb, StageVerify)
		out, err := verifyBlob(ctx, req, cb, lib, signatureMaterial(doc.inlineSign), nil)
		if err != nil {
			return Result{}, err
		}
		res.Protection = ProtectionSigned
		res.Signatures = out.sigs
		res.PlainText = append([]byte(nil), validText(out.plain)...)
		wipe(out.plain)
		out.plain = nil
		// HTML beside a clearsign is not inside the signed text.
		return res, nil
	}
	if doc.signedEntity != nil && doc.cipher == nil {
		stage(cb, StageVerify)
		out, err := verifyBlob(ctx, req, cb, lib, doc.signedEntity, signatureMaterial(doc.sig))
		if err != nil {
			return Result{}, err
		}
		res.Protection = ProtectionSigned
		res.Signatures = out.sigs
		res.PlainText = append([]byte(nil), validText(doc.body)...)
		res.HTML = append([]byte(nil), doc.html...)
		res.Attachments = copyAtts(doc.attachments)
		if len(res.PlainText) == 0 && len(out.plain) > 0 {
			res.PlainText = append([]byte(nil), validText(out.plain)...)
		}
		wipe(out.plain)
		out.plain = nil
		return res, nil
	}
	if doc.cipher != nil {
		stage(cb, StageMatch)
		dec, err := decryptBlob(ctx, req, cb, lib, doc.cipher)
		if err != nil {
			res.Recipients = dec.recipients
			res.Candidates = dec.candidates
			res.Clear()
			res.Recipients = dec.recipients
			res.Candidates = dec.candidates
			res.Header = doc.header
			return res, err
		}
		if mailDocument(dec.plain) {
			// The ciphertext was one layer. Choices inside the plaintext,
			// including a selected path, belong to that document.
			next := req
			next.Path = ""
			next.limits = req.limits
			inner, ierr := processRaw(ctx, dec.plain, next, cb, lib, depth+1, false, false)
			wipe(dec.plain)
			dec.plain = nil
			if ierr != nil && !errors.Is(ierr, ErrChooseLayer) {
				inner.Clear()
				return Result{}, ierr
			}
			fillHeader(&inner.Header, doc.header)
			inner.Recipients = dec.recipients
			inner.UsedKey = dec.used
			inner.Candidates = append([]Key(nil), dec.candidates...)
			if len(dec.sigs) > 0 {
				inner.Signatures = append(append([]Signature{}, dec.sigs...), inner.Signatures...)
			}
			inner.Protection = withEncryption(inner.Protection, inner.Signatures)
			if len(doc.attachments) > 0 {
				inner.Attachments = append(inner.Attachments, copyAtts(doc.attachments)...)
			}
			if errors.Is(ierr, ErrChooseLayer) {
				return inner, ErrChooseLayer
			}
			return inner, nil
		}
		res.Recipients = dec.recipients
		res.UsedKey = dec.used
		res.Candidates = append([]Key(nil), dec.candidates...)
		res.Signatures = dec.sigs
		res.PlainText = append([]byte(nil), validText(dec.plain)...)
		wipe(dec.plain)
		dec.plain = nil
		res.Attachments = copyAtts(doc.attachments)
		res.Protection = withEncryption(ProtectionPlain, res.Signatures)
		stage(cb, StageAttachments)
		return res, nil
	}
	res.Protection = ProtectionPlain
	res.PlainText = append([]byte(nil), validText(doc.body)...)
	res.HTML = append([]byte(nil), doc.html...)
	res.Attachments = copyAtts(doc.attachments)
	stage(cb, StageAttachments)
	return res, nil
}

func fillHeader(dst *Header, src Header) {
	if dst == nil {
		return
	}
	fillOne := func(dstV *string, dstF *HeaderField, srcV string, srcF HeaderField) {
		if strings.TrimSpace(*dstV) != "" || strings.TrimSpace(srcV) == "" {
			return
		}
		*dstV = srcV
		*dstF = HeaderField{Value: srcV, Origin: HeaderOriginOuter, Damaged: srcF.Damaged}
	}
	fillOne(&dst.From, &dst.Fields.From, src.From, src.Fields.From)
	fillOne(&dst.To, &dst.Fields.To, src.To, src.Fields.To)
	fillOne(&dst.Date, &dst.Fields.Date, src.Date, src.Fields.Date)
	fillOne(&dst.Subject, &dst.Fields.Subject, src.Subject, src.Fields.Subject)
}

func mailDocument(plain []byte) bool {
	trim := bytes.TrimSpace(plain)
	if len(trim) == 0 {
		return false
	}
	return looksLikeArmor(trim) || declaredMIME(trim)
}

func withEncryption(p Protection, sigs []Signature) Protection {
	switch p {
	case ProtectionSigned, ProtectionEncryptedSigned:
		return ProtectionEncryptedSigned
	case ProtectionEncrypted:
		if len(sigs) > 0 {
			return ProtectionEncryptedSigned
		}
		return ProtectionEncrypted
	default:
		if len(sigs) > 0 {
			return ProtectionEncryptedSigned
		}
		return ProtectionEncrypted
	}
}

type verified struct {
	sigs  []Signature
	plain []byte
}

type decrypted struct {
	plain      []byte
	sigs       []Signature
	recipients []Key
	candidates []Key
	used       *Key
}

func verifyBlob(ctx context.Context, req Request, cb Callbacks, lib string, data, sig []byte) (verified, error) {
	ring, _, err := openRing(ctx, lib, req.Workspace, false)
	if err != nil {
		return verified{}, err
	}
	defer ring.Close()
	return verifyOn(ctx, ring, data, sig)
}

func verifyOn(ctx context.Context, ring *rnp.Session, data, sig []byte) (verified, error) {
	var out verified
	var outcome rnp.MailOutcome
	var err error
	if len(sig) > 0 {
		outcome, err = ring.MailVerifyDetached(ctx, data, sig)
	} else {
		outcome, err = ring.MailOpen(ctx, data)
	}
	if err != nil {
		return out, fail(ErrMalformed, "OpenPGP signature could not be read")
	}
	defer outcome.Wipe()
	keys, _ := listMailPrimaryKeys(ctx, ring)
	for _, ms := range outcome.Sigs {
		sigv := signatureFrom(ms)
		fillKey(&sigv.Signer, keys)
		out.sigs = append(out.sigs, sigv)
	}
	if len(out.sigs) == 0 {
		out.sigs = []Signature{{Status: SignatureUnchecked}}
	}
	out.plain = append([]byte(nil), outcome.Plain...)
	outcome.Wipe()
	return out, nil
}

func decryptBlob(ctx context.Context, req Request, cb Callbacks, lib string, data []byte) (decrypted, error) {
	var out decrypted
	ring, secretUnreadable, err := openRing(ctx, lib, req.Workspace, true)
	if err != nil {
		return out, err
	}
	defer ring.Close()
	if secretUnreadable {
		return out, fail(ErrKeyring, "secret key ring cannot be read")
	}
	keys, err := listMailPrimaryKeys(ctx, ring)
	if err != nil {
		return out, err
	}
	recips, rerr := ring.MailPacketRecipients(ctx, data)
	if errors.Is(rerr, rnp.ErrTooLarge) || rnp.RecipientListOverflow(recips) {
		return out, ErrTooLarge
	}
	out.recipients = enrichRecipients(recips, keys)
	cands := matchSecrets(keys, recips)
	if len(cands) == 0 {
		// A public-only open still reports recipient handles when the dump missed them.
		pub, perr := ring.MailPublicBytes(ctx)
		if perr == nil && len(pub) > 0 {
			probe, oerr := rnp.OpenOptionalPass(lib, nil)
			if oerr == nil {
				_, _ = probe.ImportKeys(ctx, pub)
				oc, _ := probe.MailOpen(ctx, data)
				if rnp.RecipientListOverflow(oc.Recipients) {
					oc.Wipe()
					probe.Close()
					wipe(pub)
					return out, ErrTooLarge
				}
				if len(oc.Recipients) > 0 {
					recips = mergeRecips(recips, oc.Recipients)
					out.recipients = enrichRecipients(recips, keys)
					cands = matchSecrets(keys, recips)
				}
				oc.Wipe()
				probe.Close()
			}
			wipe(pub)
		}
	}
	if len(cands) > 0 {
		// Success lists the secrets that match this ciphertext, so a later
		// selection can switch among them without a fresh recipient scan.
		out.candidates = keysOf(cands)
	} else {
		out.candidates = candidateKeys(keys)
		if sel, ok := selectedSecret(keys, req.SelectedFingerprint); ok {
			cands = []candidate{sel}
		}
	}
	if len(cands) == 0 {
		return out, ErrMissingSecret
	}
	order := orderCandidates(cands, req)
	pub, err := ring.MailPublicBytes(ctx)
	if err != nil {
		return out, err
	}
	defer wipe(pub)
	var last rnp.MailOutcome
	triedMatch := false
	for _, cand := range order {
		if err := ctx.Err(); err != nil {
			last.Wipe()
			return out, err
		}
		sec, serr := ring.MailSecretBytes(ctx, cand.primaryFP)
		if serr != nil {
			continue
		}
		trial, oerr := rnp.OpenOptionalPass(lib, nil)
		if oerr != nil {
			wipe(sec)
			return out, oerr
		}
		if _, ierr := trial.ImportKeys(ctx, pub); ierr != nil {
			wipe(sec)
			trial.Close()
			return out, ierr
		}
		if _, ierr := trial.ImportKeys(ctx, sec); ierr != nil {
			wipe(sec)
			trial.Close()
			return out, ierr
		}
		wipe(sec)
		if cand.protected {
			if cb.Passphrase == nil {
				trial.Close()
				return out, ErrBadPassphrase
			}
			pass, perr := cb.Passphrase(ctx, cand.key)
			if perr != nil {
				trial.Close()
				wipe(pass)
				if errors.Is(perr, context.Canceled) {
					return out, perr
				}
				return out, ErrBadPassphrase
			}
			if len(pass) == 0 {
				trial.Close()
				return out, ErrBadPassphrase
			}
			serr = trial.SetPassphrase(pass)
			wipe(pass)
			if serr != nil {
				trial.Close()
				return out, ErrBadPassphrase
			}
		}
		stage(cb, StageDecrypt)
		var outcome rnp.MailOutcome
		var merr error
		if normFP(req.SelectedFingerprint) != "" {
			outcome, merr = trial.MailOpenAllowHidden(ctx, data)
		} else {
			outcome, merr = trial.MailOpen(ctx, data)
		}
		trial.Close()
		if merr != nil {
			outcome.Wipe()
			return out, fail(ErrMalformed, "OpenPGP message could not be read")
		}
		triedMatch = true
		// A ciphertext result is delivered only when librnp reports encryption,
		// integrity, and a successful exec. A bad signature inside authenticated
		// plaintext stays on the signature fields.
		if !outcome.Encrypted || !outcome.Integrity || outcome.Exec != 0 {
			if badPassphraseText(outcome.ExecText) {
				outcome.Wipe()
				return out, ErrBadPassphrase
			}
			last.Wipe()
			last = outcome
			continue
		}
		out.plain = outcome.Plain
		outcome.Plain = nil
		outcome.Wipe()
		if len(outcome.Recipients) > 0 {
			out.recipients = enrichRecipients(mergeRecips(recips, outcome.Recipients), keys)
		}
		out.sigs = sigsOf(outcome, keys)
		if outcome.Integrity && outcome.UsedKeyID != "" && !hiddenKeyID(outcome.UsedKeyID) {
			used := enrichOne(outcome.UsedKeyID, outcome.UsedAlg, keys)
			out.used = &used
		} else if outcome.Integrity && normFP(req.SelectedFingerprint) != "" && (outcome.UsedKeyID == "" || hiddenKeyID(outcome.UsedKeyID)) {
			// The packet did not name a subkey. Report only the primary of this isolated session.
			used := Key{
				PrimaryFingerprint: strings.ToUpper(cand.primaryFP),
				PrimaryKeyID:       strings.ToUpper(cand.key.PrimaryKeyID),
				UserID:             cand.key.UserID,
				Protected:          cand.protected,
			}
			out.used = &used
		}
		return out, nil
	}
	last.Wipe()
	if triedMatch {
		return out, ErrDecrypt
	}
	return out, ErrMissingSecret
}

func sigsOf(outcome rnp.MailOutcome, keys []rnp.KeySummary) []Signature {
	var sigs []Signature
	for _, ms := range outcome.Sigs {
		sigv := signatureFrom(ms)
		fillKey(&sigv.Signer, keys)
		sigs = append(sigs, sigv)
	}
	return sigs
}

type candidate struct {
	primaryFP string
	protected bool
	key       Key
	match     bool
}

func listMailPrimaryKeys(ctx context.Context, ring *rnp.Session) ([]rnp.KeySummary, error) {
	keys, err := ring.ListKeys(ctx)
	// Each primary summary already contains its subkeys. The flat entries
	// from the iterator must not become separate decryption choices or identities.
	return slices.DeleteFunc(keys, func(key rnp.KeySummary) bool { return key.IsSub }), err
}

func selectedSecret(keys []rnp.KeySummary, fp string) (candidate, bool) {
	want := normFP(fp)
	if want == "" {
		return candidate{}, false
	}
	for _, primary := range keys {
		if !hasSecret(primary) {
			continue
		}
		c := candidate{
			primaryFP: primary.Fingerprint,
			protected: primary.IsProtected,
			match:     true,
			key: Key{
				PacketID:           strings.ToUpper(primary.KeyID),
				Fingerprint:        strings.ToUpper(primary.Fingerprint),
				PrimaryFingerprint: strings.ToUpper(primary.Fingerprint),
				PrimaryKeyID:       strings.ToUpper(primary.KeyID),
				UserID:             primary.PrimaryUID,
				Protected:          primary.IsProtected,
			},
		}
		if normFP(primary.Fingerprint) == want || normFP(primary.KeyID) == want {
			return c, true
		}
		for _, sub := range primary.Subkeys {
			if normFP(sub.Fingerprint) == want || normFP(sub.KeyID) == want {
				c.key.PacketID = strings.ToUpper(sub.KeyID)
				c.key.Fingerprint = strings.ToUpper(sub.Fingerprint)
				if sub.IsProtected {
					c.protected = true
					c.key.Protected = true
				}
				return c, true
			}
		}
	}
	return candidate{}, false
}

func matchSecrets(keys []rnp.KeySummary, recips []rnp.MailRecipient) []candidate {
	ids := false
	for _, r := range recips {
		if r.KeyID != "" && !hiddenKeyID(r.KeyID) {
			ids = true
			break
		}
	}
	if !ids {
		// An all-zero or missing packet id is not evidence for every secret.
		return nil
	}
	var out []candidate
	for _, primary := range keys {
		if !hasSecret(primary) {
			continue
		}
		c := candidate{
			primaryFP: primary.Fingerprint,
			protected: primary.IsProtected,
			key: Key{
				PacketID:           strings.ToUpper(primary.KeyID),
				Fingerprint:        strings.ToUpper(primary.Fingerprint),
				PrimaryFingerprint: strings.ToUpper(primary.Fingerprint),
				PrimaryKeyID:       strings.ToUpper(primary.KeyID),
				UserID:             primary.PrimaryUID,
				Protected:          primary.IsProtected,
			},
		}
		matched := false
		if keyMatches(primary, recips) {
			matched = true
		}
		for _, sub := range primary.Subkeys {
			if keyMatches(sub, recips) {
				matched = true
				c.key.PacketID = strings.ToUpper(sub.KeyID)
				c.key.Fingerprint = strings.ToUpper(sub.Fingerprint)
				if sub.IsProtected {
					c.protected = true
				}
			}
		}
		if matched {
			c.match = true
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].primaryFP < out[j].primaryFP })
	return out
}

func hasSecret(k rnp.KeySummary) bool {
	if k.HasSecret {
		return true
	}
	for _, sub := range k.Subkeys {
		if sub.HasSecret {
			return true
		}
	}
	return false
}

func keyMatches(k rnp.KeySummary, recips []rnp.MailRecipient) bool {
	for _, r := range recips {
		if hiddenKeyID(r.KeyID) {
			return true
		}
		if sameID(k.KeyID, r.KeyID) {
			return true
		}
	}
	return false
}

func orderCandidates(cands []candidate, req Request) []candidate {
	selected := normFP(req.SelectedFingerprint)
	def := normFP(req.DefaultFingerprint)
	if selected != "" {
		var hit []candidate
		for _, c := range cands {
			if normFP(c.primaryFP) == selected || normFP(c.key.Fingerprint) == selected || normFP(c.key.PrimaryFingerprint) == selected || normFP(c.key.PacketID) == selected || normFP(c.key.PrimaryKeyID) == selected {
				hit = append(hit, c)
			}
		}
		return hit
	}
	if def == "" {
		return cands
	}
	var first, rest []candidate
	for _, c := range cands {
		if normFP(c.primaryFP) == def || normFP(c.key.Fingerprint) == def {
			first = append(first, c)
		} else {
			rest = append(rest, c)
		}
	}
	return append(first, rest...)
}

func keysOf(cands []candidate) []Key {
	out := make([]Key, 0, len(cands))
	for _, c := range cands {
		out = append(out, c.key)
	}
	return out
}

func candidateKeys(keys []rnp.KeySummary) []Key {
	var out []Key
	for _, primary := range keys {
		if !hasSecret(primary) {
			continue
		}
		out = append(out, Key{
			PacketID:           strings.ToUpper(primary.KeyID),
			Fingerprint:        strings.ToUpper(primary.Fingerprint),
			PrimaryFingerprint: strings.ToUpper(primary.Fingerprint),
			PrimaryKeyID:       strings.ToUpper(primary.KeyID),
			UserID:             primary.PrimaryUID,
			Protected:          primary.IsProtected,
		})
	}
	return out
}

func enrichRecipients(recips []rnp.MailRecipient, keys []rnp.KeySummary) []Key {
	var out []Key
	seen := map[string]bool{}
	for _, r := range recips {
		id := strings.ToUpper(strings.TrimSpace(r.KeyID))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, enrichOne(id, r.Alg, keys))
	}
	return out
}

func mergeRecips(a, b []rnp.MailRecipient) []rnp.MailRecipient {
	return append(append([]rnp.MailRecipient{}, a...), b...)
}

func enrichOne(id, alg string, keys []rnp.KeySummary) Key {
	k := Key{PacketID: strings.ToUpper(id)}
	if hiddenKeyID(id) {
		return k
	}
	for _, primary := range keys {
		if sameID(primary.KeyID, id) {
			k.Fingerprint = strings.ToUpper(primary.Fingerprint)
			k.PrimaryFingerprint = k.Fingerprint
			k.PrimaryKeyID = strings.ToUpper(primary.KeyID)
			k.UserID = primary.PrimaryUID
			k.Protected = primary.IsProtected
			return k
		}
		for _, sub := range primary.Subkeys {
			if sameID(sub.KeyID, id) {
				k.PacketID = strings.ToUpper(sub.KeyID)
				k.Fingerprint = strings.ToUpper(sub.Fingerprint)
				k.PrimaryFingerprint = strings.ToUpper(primary.Fingerprint)
				k.PrimaryKeyID = strings.ToUpper(primary.KeyID)
				k.UserID = primary.PrimaryUID
				k.Protected = sub.IsProtected || primary.IsProtected
				return k
			}
		}
	}
	_ = alg
	return k
}

func fillKey(k *Key, keys []rnp.KeySummary) {
	if k.PrimaryFingerprint != "" && k.Fingerprint != "" {
		return
	}
	for _, primary := range keys {
		if sameID(primary.Fingerprint, k.Fingerprint) || sameID(primary.KeyID, k.PacketID) {
			if k.Fingerprint == "" {
				k.Fingerprint = strings.ToUpper(primary.Fingerprint)
			}
			k.PrimaryFingerprint = strings.ToUpper(primary.Fingerprint)
			k.PrimaryKeyID = strings.ToUpper(primary.KeyID)
			if k.UserID == "" {
				k.UserID = primary.PrimaryUID
			}
			return
		}
		for _, sub := range primary.Subkeys {
			if sameID(sub.Fingerprint, k.Fingerprint) || sameID(sub.KeyID, k.PacketID) {
				if k.Fingerprint == "" {
					k.Fingerprint = strings.ToUpper(sub.Fingerprint)
				}
				k.PrimaryFingerprint = strings.ToUpper(primary.Fingerprint)
				k.PrimaryKeyID = strings.ToUpper(primary.KeyID)
				if k.UserID == "" {
					k.UserID = primary.PrimaryUID
				}
				return
			}
		}
	}
}

func openRing(ctx context.Context, lib, workspace string, needSecret bool) (*rnp.Session, bool, error) {
	s, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		return nil, false, fail(ErrFileType, "library could not be opened")
	}
	if strings.TrimSpace(workspace) == "" {
		return s, false, nil
	}
	if !filepath.IsAbs(workspace) {
		s.Close()
		return nil, false, fail(ErrFileType, "workspace path must be absolute")
	}
	secretUnreadable, err := loadMailRings(ctx, s, workspace, needSecret)
	if err != nil {
		s.Close()
		return nil, false, err
	}
	return s, secretUnreadable, nil
}

// loadMailRings reads pubring.gpg and, when a secret is required, secring.gpg.
// Each file keeps the 32 MiB regular-file cap. A directory with neither file
// is an empty ring. A ring file that exists but cannot be read is ErrKeyring,
// except a bad secret ring beside a readable public ring: verification does
// not read that secret ring, and decryption reports it. A ring over the cap
// is ErrKeyringTooLarge. Verification ignores an oversized secret ring once
// the public ring imported.
func loadMailRings(ctx context.Context, s *rnp.Session, dir string, needSecret bool) (bool, error) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return false, fail(ErrKeyring, "workspace is not a key ring directory")
	}
	pubPath := filepath.Join(dir, "pubring.gpg")
	secPath := filepath.Join(dir, "secring.gpg")
	_, pubErr := os.Lstat(pubPath)
	_, secErr := os.Lstat(secPath)
	if pubErr != nil && !os.IsNotExist(pubErr) {
		return false, fail(ErrKeyring, "public key ring cannot be read")
	}
	if secErr != nil && !os.IsNotExist(secErr) {
		return false, fail(ErrKeyring, "secret key ring cannot be read")
	}
	pubExists := pubErr == nil
	secExists := secErr == nil
	if !pubExists && !secExists {
		return false, nil
	}
	pubOK := false
	if pubExists {
		b, rerr := rnp.ReadRegularLimited(pubPath)
		if rerr != nil {
			if errors.Is(rerr, rnp.ErrTooLarge) {
				return false, ErrKeyringTooLarge
			}
			return false, fail(ErrKeyring, "public key ring cannot be read")
		}
		if _, ierr := s.ImportKeys(ctx, b); ierr != nil {
			wipe(b)
			return false, fail(ErrKeyring, "public key ring cannot be read")
		}
		wipe(b)
		pubOK = true
	}
	if !secExists {
		return false, nil
	}
	if pubOK && !needSecret {
		return false, nil
	}
	b, rerr := rnp.ReadRegularLimited(secPath)
	if rerr != nil || len(b) == 0 {
		wipe(b)
		if errors.Is(rerr, rnp.ErrTooLarge) {
			return false, ErrKeyringTooLarge
		}
		if pubOK {
			return true, nil
		}
		return false, fail(ErrKeyring, "secret key ring cannot be read")
	}
	if _, ierr := s.ImportKeys(ctx, b); ierr != nil {
		wipe(b)
		if pubOK {
			return true, nil
		}
		return false, fail(ErrKeyring, "secret key ring cannot be read")
	}
	wipe(b)
	return false, nil
}

func libraryPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return rnp.DefaultLibrary()
	}
	if !filepath.IsAbs(p) {
		return "", fail(ErrFileType, "library path must be absolute")
	}
	return p, nil
}

func readMailFile(ctx context.Context, path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fail(ErrFileType, "message path is empty")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b, err := rnp.ReadRegularLimit(ctx, path, int64(maxMailBytes))
	if err != nil {
		if errors.Is(err, rnp.ErrEmpty) {
			return nil, fail(ErrMalformed, "message file is empty")
		}
		if errors.Is(err, rnp.ErrTooLarge) {
			return nil, ErrTooLarge
		}
		if errors.Is(err, rnp.ErrCertRing) || errors.Is(err, rnp.ErrRelative) {
			return nil, fail(ErrFileType, "message path is not a regular file")
		}
		return nil, err
	}
	return b, nil
}

func copyAtts(in []Attachment) []Attachment {
	if len(in) == 0 {
		return nil
	}
	out := make([]Attachment, len(in))
	for i, at := range in {
		// Name stays as parsed. The UI save path applies its own rules.
		out[i] = Attachment{
			Name:      at.Name,
			MediaType: at.MediaType,
			Bytes:     append([]byte(nil), at.Bytes...),
		}
	}
	return out
}

// signatureMaterial keeps a binary detached signature byte for byte.
// Armor may lose surrounding whitespace. A binary trailing space is data.
func signatureMaterial(b []byte) []byte {
	if looksLikeArmor(b) {
		return bytes.TrimSpace(b)
	}
	return b
}

func stage(cb Callbacks, st Stage) {
	if cb.Progress != nil {
		cb.Progress(Progress{Stage: st})
	}
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
