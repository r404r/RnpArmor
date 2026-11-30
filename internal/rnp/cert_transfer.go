package rnp

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// A received certification file must be one complete public-key transfer.
// Partial lengths, trailing bytes, a second block, and any secret packet
// are refused before librnp merges the key. Signature identity is the
// signature packet body, so two signatures that share a time and an issuer
// stay distinct.

const (
	pktSig          = 2
	pktPublicKey    = 6
	pktUserID       = 13
	pktPublicSubkey = 14
	pktSecretKey    = 5
	pktSecretSub    = 7

	CertCheckVerified = "verified"
	CertCheckMissing  = "missing"
	CertCheckInvalid  = "invalid"
)

type packetView struct {
	tag  int
	body []byte
}

type transferSig struct {
	id      string
	parent  string
	uid     string
	subKey  string
	issuer  string
	self    bool
	sigType byte
}

type publicTransfer struct {
	fingerprint string
	keyID       string
	uids        []string
	subKeys     []string
	sigs        []transferSig
}

func parsePublicTransfer(in []byte) (publicTransfer, error) {
	if len(in) == 0 {
		return publicTransfer{}, ErrEmpty
	}
	if len(in) > MaxInput {
		return publicTransfer{}, ErrTooLarge
	}
	raw, err := onePublicBlob(in)
	if err != nil {
		return publicTransfer{}, fmt.Errorf("armor: %w", err)
	}
	packets, err := splitPackets(raw)
	if err != nil {
		return publicTransfer{}, fmt.Errorf("packets: %w", err)
	}
	xfer, err := assembleTransfer(packets)
	if err != nil {
		return publicTransfer{}, fmt.Errorf("assemble: %w", err)
	}
	return xfer, nil
}

// TransferHasSigIDs reports whether data is one public key that contains
// every signature body in ids. It does not trust a time or an issuer match.
func TransferHasSigIDs(data []byte, ids []string) error {
	if len(ids) == 0 {
		return ErrCertOpaque
	}
	xfer, err := parsePublicTransfer(data)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, sig := range xfer.sigs {
		have[sig.id] = true
	}
	for _, id := range ids {
		if id == "" || !have[id] {
			return ErrCertOpaque
		}
	}
	return nil
}

func onePublicBlob(in []byte) ([]byte, error) {
	if bytes.Contains(in, []byte("BEGIN PGP PRIVATE KEY BLOCK")) || bytes.Contains(in, []byte("BEGIN PGP SECRET KEY BLOCK")) {
		return nil, ErrCertSecret
	}
	begins := bytes.Count(in, []byte("-----BEGIN "))
	if begins == 0 {
		return append([]byte(nil), in...), nil
	}
	if begins != 1 || bytes.Count(in, []byte("-----END ")) != 1 {
		return nil, ErrCertPrimary
	}
	const header = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
	const footer = "-----END PGP PUBLIC KEY BLOCK-----"
	if !bytes.Contains(in, []byte(header)) || !bytes.Contains(in, []byte(footer)) {
		return nil, ErrCertOpaque
	}
	text := strings.ReplaceAll(string(in), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	start := strings.Index(text, header)
	if start != 0 {
		return nil, fmt.Errorf("%w: armor prefix", ErrCertOpaque)
	}
	rest := text[len(header):]
	if !strings.HasPrefix(rest, "\n") {
		return nil, fmt.Errorf("%w: armor header line", ErrCertOpaque)
	}
	rest = rest[1:]
	end := strings.Index(rest, footer)
	if end < 0 {
		return nil, fmt.Errorf("%w: armor footer", ErrCertOpaque)
	}
	after := rest[end+len(footer):]
	if after != "" && after != "\n" {
		return nil, fmt.Errorf("%w: armor trailing", ErrCertOpaque)
	}
	body := rest[:end]
	if strings.HasSuffix(body, "\n") {
		body = body[:len(body)-1]
	}
	lines := strings.Split(body, "\n")
	i := 0
	if i < len(lines) && strings.Contains(lines[i], ":") {
		for i < len(lines) && strings.Contains(lines[i], ":") {
			i++
		}
		if i >= len(lines) || lines[i] != "" {
			return nil, fmt.Errorf("%w: armor headers", ErrCertOpaque)
		}
		i++
	} else if i < len(lines) && lines[i] == "" {
		i++
	}
	var b64 []string
	var crcLine string
	for _, line := range lines[i:] {
		if line == "" {
			return nil, fmt.Errorf("%w: armor blank", ErrCertOpaque)
		}
		if strings.HasPrefix(line, "=") {
			if crcLine != "" {
				return nil, fmt.Errorf("%w: armor crc", ErrCertOpaque)
			}
			crcLine = line
			continue
		}
		if crcLine != "" {
			return nil, fmt.Errorf("%w: armor after crc", ErrCertOpaque)
		}
		b64 = append(b64, line)
	}
	if len(b64) == 0 {
		return nil, fmt.Errorf("%w: armor empty", ErrCertOpaque)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(b64, ""))
	if err != nil {
		return nil, fmt.Errorf("%w: armor base64", ErrCertOpaque)
	}
	if crcLine != "" {
		sum, decErr := base64.StdEncoding.DecodeString(crcLine[1:])
		if decErr != nil || len(sum) != 3 {
			return nil, fmt.Errorf("%w: armor checksum decode %d", ErrCertOpaque, len(crcLine))
		}
		got := uint32(sum[0])<<16 | uint32(sum[1])<<8 | uint32(sum[2])
		if crc24(raw) != got {
			return nil, fmt.Errorf("%w: armor checksum mismatch", ErrCertOpaque)
		}
	}
	return raw, nil
}

func crc24(data []byte) uint32 {
	crc := uint32(0xB704CE)
	for _, b := range data {
		crc ^= uint32(b) << 16
		for i := 0; i < 8; i++ {
			crc <<= 1
			if crc&0x1000000 != 0 {
				crc ^= 0x1864CFB
			}
		}
		crc &= 0xFFFFFF
	}
	return crc
}

func splitPackets(b []byte) ([]packetView, error) {
	var out []packetView
	i := 0
	for i < len(b) {
		if b[i]&0x80 == 0 {
			return nil, ErrCertOpaque
		}
		var tag, body, next int
		var ok bool
		if b[i]&0x40 != 0 {
			tag = int(b[i] & 0x3f)
			body, next, ok = packetNewLength(b, i+1)
		} else {
			tag = int((b[i] >> 2) & 0x0f)
			body, next, ok = packetOldLengthStrict(b, i+1, b[i]&0x03)
		}
		if !ok || body < 0 || next > len(b) || body > len(b)-next {
			return nil, ErrCertOpaque
		}
		if tag == pktSecretKey || tag == pktSecretSub {
			return nil, ErrCertSecret
		}
		switch tag {
		case pktSig, pktPublicKey, pktUserID, pktPublicSubkey:
		default:
			return nil, fmt.Errorf("%w: tag %d", ErrCertOpaque, tag)
		}
		out = append(out, packetView{tag: tag, body: append([]byte(nil), b[next:next+body]...)})
		i = next + body
	}
	if len(out) == 0 {
		return nil, ErrCertOpaque
	}
	return out, nil
}

func packetOldLengthStrict(b []byte, i int, lt byte) (int, int, bool) {
	if lt == 3 {
		return 0, i, false
	}
	return packetOldLength(b, i, lt)
}

func assembleTransfer(packets []packetView) (publicTransfer, error) {
	var xfer publicTransfer
	var parent, uid, sub string
	primaries := 0
	for _, pkt := range packets {
		switch pkt.tag {
		case pktPublicKey:
			primaries++
			if primaries != 1 {
				return publicTransfer{}, ErrCertPrimary
			}
			fp, id, err := v4KeyID(pkt.body)
			if err != nil {
				return publicTransfer{}, err
			}
			xfer.fingerprint = fp
			xfer.keyID = id
			parent = "direct"
			uid = ""
			sub = ""
		case pktUserID:
			if primaries != 1 {
				return publicTransfer{}, ErrCertOpaque
			}
			uid = string(pkt.body)
			xfer.uids = append(xfer.uids, uid)
			parent = "uid"
			sub = ""
		case pktPublicSubkey:
			if primaries != 1 {
				return publicTransfer{}, ErrCertOpaque
			}
			fp, _, err := v4KeyID(pkt.body)
			if err != nil {
				return publicTransfer{}, err
			}
			sub = fp
			xfer.subKeys = append(xfer.subKeys, fp)
			parent = "sub"
			uid = ""
		case pktSig:
			if parent == "" {
				return publicTransfer{}, ErrCertOpaque
			}
			sig, err := signatureIdentity(pkt.body, xfer.keyID, parent, uid, sub)
			if err != nil {
				return publicTransfer{}, err
			}
			xfer.sigs = append(xfer.sigs, sig)
		default:
			return publicTransfer{}, ErrCertOpaque
		}
	}
	if primaries != 1 {
		return publicTransfer{}, ErrCertPrimary
	}
	return xfer, nil
}

func v4KeyID(body []byte) (string, string, error) {
	if len(body) < 6 || body[0] != 4 {
		ver := 0
		if len(body) > 0 {
			ver = int(body[0])
		}
		return "", "", fmt.Errorf("%w: key version %d", ErrCertOpaque, ver)
	}
	h := sha1.New()
	var lenb [2]byte
	n := len(body)
	lenb[0] = byte(n >> 8)
	lenb[1] = byte(n)
	h.Write([]byte{0x99})
	h.Write(lenb[:])
	h.Write(body)
	sum := h.Sum(nil)
	fp := strings.ToUpper(hex.EncodeToString(sum))
	if len(fp) < 16 {
		return "", "", ErrCertOpaque
	}
	return fp, fp[len(fp)-16:], nil
}

// packetIdents names each packet by tag, parent, and the SHA-256 of its
// exact body. Parents are primary, uid:<text>, sub:<fingerprint>, and for
// a signature direct, uid:<text>, or sub:<fingerprint>.
func packetIdents(in []byte) ([]string, error) {
	raw, err := onePublicBlob(in)
	if err != nil {
		return nil, err
	}
	packets, err := splitPackets(raw)
	if err != nil {
		return nil, err
	}
	var parent, uid, sub string
	out := make([]string, 0, len(packets))
	for _, pkt := range packets {
		var label string
		switch pkt.tag {
		case pktPublicKey:
			if _, _, err := v4KeyID(pkt.body); err != nil {
				return nil, err
			}
			label = "primary"
			parent = "direct"
			uid, sub = "", ""
		case pktUserID:
			uid = string(pkt.body)
			label = "uid:" + uid
			parent = "uid"
			sub = ""
		case pktPublicSubkey:
			fp, _, err := v4KeyID(pkt.body)
			if err != nil {
				return nil, err
			}
			sub = fp
			label = "sub:" + fp
			parent = "sub"
			uid = ""
		case pktSig:
			switch parent {
			case "direct":
				label = "direct"
			case "uid":
				label = "uid:" + uid
			case "sub":
				label = "sub:" + sub
			default:
				return nil, ErrCertOpaque
			}
		default:
			return nil, ErrCertOpaque
		}
		sum := sha256.Sum256(pkt.body)
		out = append(out, fmt.Sprintf("%d|%s|%x", pkt.tag, label, sum[:]))
	}
	return out, nil
}

func samePacketSet(expected, got []byte) error {
	if len(expected) == 0 {
		return ErrCertOpaque
	}
	left, err := packetIdents(expected)
	if err != nil {
		return err
	}
	right, err := packetIdents(got)
	if err != nil {
		return err
	}
	if len(left) != len(right) {
		return ErrCertOpaque
	}
	have := map[string]int{}
	for _, id := range left {
		have[id]++
	}
	for _, id := range right {
		if have[id] == 0 {
			return ErrCertOpaque
		}
		have[id]--
	}
	return nil
}

func signatureIdentity(body []byte, primaryID, parent, uid, sub string) (transferSig, error) {
	if len(body) < 10 || body[0] != 4 {
		ver := 0
		if len(body) > 0 {
			ver = int(body[0])
		}
		return transferSig{}, fmt.Errorf("%w: signature version %d", ErrCertOpaque, ver)
	}
	hashedLen := int(body[4])<<8 | int(body[5])
	if hashedLen < 0 || 6+hashedLen > len(body)-2 {
		return transferSig{}, ErrCertOpaque
	}
	unhashedAt := 6 + hashedLen
	unhashedLen := int(body[unhashedAt])<<8 | int(body[unhashedAt+1])
	unhashed := unhashedAt + 2
	if unhashedLen < 0 || unhashed+unhashedLen > len(body)-2 {
		return transferSig{}, ErrCertOpaque
	}
	issuer, err := signatureIssuer(body[6:6+hashedLen], body[unhashed:unhashed+unhashedLen])
	if err != nil {
		return transferSig{}, err
	}
	sum := sha256.Sum256(body)
	self := issuer != "" && (issuer == primaryID || strings.HasSuffix(primaryID, issuer))
	return transferSig{
		id:      hex.EncodeToString(sum[:]),
		parent:  parent,
		uid:     uid,
		subKey:  sub,
		issuer:  issuer,
		self:    self,
		sigType: body[1],
	}, nil
}

func signatureIssuer(hashed, unhashed []byte) (string, error) {
	id, fp, err := issuerSubpackets(hashed)
	if err != nil {
		return "", err
	}
	id2, fp2, err := issuerSubpackets(unhashed)
	if err != nil {
		return "", err
	}
	if fp == "" {
		fp = fp2
	}
	if id == "" {
		id = id2
	}
	if fp != "" {
		fp = strings.ToUpper(strings.TrimSpace(fp))
		if len(fp) < 16 {
			return "", ErrCertOpaque
		}
		return fp[len(fp)-16:], nil
	}
	if id == "" {
		return "", ErrCertOpaque
	}
	return strings.ToUpper(id), nil
}

func issuerSubpackets(b []byte) (keyID, fingerprint string, err error) {
	i := 0
	for i < len(b) {
		if i >= len(b) {
			return "", "", ErrCertOpaque
		}
		first := int(b[i])
		var n, start int
		switch {
		case first < 192:
			n = first
			start = i + 1
		case first < 255:
			if i+1 >= len(b) {
				return "", "", ErrCertOpaque
			}
			n = ((first - 192) << 8) + int(b[i+1]) + 192
			start = i + 2
		default:
			if i+5 > len(b) {
				return "", "", ErrCertOpaque
			}
			n = int(b[i+1])<<24 | int(b[i+2])<<16 | int(b[i+3])<<8 | int(b[i+4])
			start = i + 5
		}
		if n < 1 || start > len(b) || n > len(b)-start {
			return "", "", ErrCertOpaque
		}
		typ := b[start]
		data := b[start+1 : start+n]
		switch typ {
		case 16:
			if len(data) != 8 {
				return "", "", ErrCertOpaque
			}
			keyID = strings.ToUpper(hex.EncodeToString(data))
		case 33:
			if len(data) < 2 {
				return "", "", ErrCertOpaque
			}
			fingerprint = strings.ToUpper(hex.EncodeToString(data[1:]))
		}
		i = start + n
	}
	return keyID, fingerprint, nil
}

func addedCertificationIDs(before, after []byte, signerFP string, uids []string) ([]string, error) {
	oldXfer, err := parsePublicTransfer(before)
	if err != nil {
		return nil, err
	}
	newXfer, err := parsePublicTransfer(after)
	if err != nil {
		return nil, err
	}
	third, _, _, _, err := novelSigs(oldXfer, newXfer)
	if err != nil {
		return nil, err
	}
	want := map[string]int{}
	for _, uid := range uids {
		if uid != "" {
			want[uid]++
		}
	}
	signer := normFP(signerFP)
	var ids []string
	seen := map[string]int{}
	for _, sig := range third {
		if seen[sig.uid] >= want[sig.uid] || !suffixMatch(sig.issuer, signer) {
			continue
		}
		ids = append(ids, sig.id)
		seen[sig.uid]++
	}
	if len(ids) != len(want) {
		return nil, fmt.Errorf("%w: certification identity", ErrCertOpaque)
	}
	return ids, nil
}

func suffixMatch(keyID, fingerprint string) bool {
	keyID = normFP(keyID)
	fingerprint = normFP(fingerprint)
	if keyID == "" || fingerprint == "" {
		return false
	}
	if keyID == fingerprint {
		return true
	}
	return len(keyID) == 16 && strings.HasSuffix(fingerprint, keyID)
}

func novelSigs(local, file publicTransfer) (third, selfs, directs, subs []transferSig, err error) {
	have := map[string]int{}
	for _, sig := range local.sigs {
		have[sig.id]++
	}
	for _, sig := range file.sigs {
		if have[sig.id] > 0 {
			have[sig.id]--
			continue
		}
		switch {
		case sig.parent == "uid" && !sig.self:
			third = append(third, sig)
		case sig.parent == "uid" && sig.self:
			selfs = append(selfs, sig)
		case sig.parent == "direct":
			directs = append(directs, sig)
		case sig.parent == "sub":
			subs = append(subs, sig)
		default:
			return nil, nil, nil, nil, ErrCertOpaque
		}
	}
	return third, selfs, directs, subs, nil
}

func accountPackets(local, file publicTransfer, certs []IncomingCert, changes []CertChange) ([]IncomingCert, error) {
	third, selfs, directs, subs, err := novelSigs(local, file)
	if err != nil {
		return nil, err
	}
	if len(third) == 0 {
		return nil, ErrCertNone
	}
	if len(third) != len(certs) {
		return nil, ErrCertOpaque
	}
	byUID := map[string][]int{}
	for i, cert := range certs {
		byUID[cert.UserID] = append(byUID[cert.UserID], i)
	}
	used := make([]bool, len(certs))
	for _, sig := range third {
		slots := byUID[sig.uid]
		picked := -1
		for _, idx := range slots {
			if !used[idx] {
				picked = idx
				break
			}
		}
		if picked < 0 {
			return nil, ErrCertOpaque
		}
		used[picked] = true
		certs[picked].PacketID = sig.id
	}
	for _, ok := range used {
		if !ok {
			return nil, ErrCertOpaque
		}
	}
	newUID := map[string]int{}
	newSub := map[string]int{}
	revokedFP := map[string]int{}
	keyChanges := 0
	subChanges := map[string]int{}
	for _, ch := range changes {
		switch ch.Kind {
		case CertChangeUID:
			newUID[ch.UserID]++
		case CertChangeSubkey:
			newSub[normFP(ch.Fingerprint)]++
		case CertChangeRevoked:
			revokedFP[normFP(ch.Fingerprint)]++
			if fpEqual(ch.Fingerprint, file.fingerprint) {
				keyChanges++
			} else {
				subChanges[normFP(ch.Fingerprint)]++
			}
		case CertChangeExpiry, CertChangeUnrevoked:
			if fpEqual(ch.Fingerprint, file.fingerprint) {
				keyChanges++
			} else {
				subChanges[normFP(ch.Fingerprint)]++
			}
		default:
			return nil, ErrCertOpaque
		}
	}
	for _, sig := range selfs {
		if newUID[sig.uid] == 0 {
			return nil, ErrCertOpaque
		}
	}
	fileUID := map[string]int{}
	for _, uid := range file.uids {
		fileUID[uid]++
	}
	localUID := map[string]int{}
	for _, uid := range local.uids {
		localUID[uid]++
	}
	for uid, n := range fileUID {
		extra := n - localUID[uid]
		if extra < 0 {
			extra = 0
		}
		if extra != newUID[uid] {
			return nil, ErrCertOpaque
		}
	}
	for uid, n := range newUID {
		if fileUID[uid]-localUID[uid] != n {
			return nil, ErrCertOpaque
		}
	}
	if len(directs) != keyChanges {
		return nil, ErrCertOpaque
	}
	subNovel := map[string]int{}
	for _, sig := range subs {
		fp := normFP(sig.subKey)
		if newSub[fp] > 0 {
			switch sig.sigType {
			case 0x18, 0x19:
			case 0x20, 0x28:
				if revokedFP[fp] == 0 {
					return nil, ErrCertOpaque
				}
			default:
				return nil, ErrCertOpaque
			}
			continue
		}
		subNovel[fp]++
	}
	for fp, n := range subNovel {
		if subChanges[fp] != n {
			return nil, ErrCertOpaque
		}
	}
	for fp := range newSub {
		if !containsFP(file.subKeys, fp) || containsFP(local.subKeys, fp) {
			return nil, ErrCertOpaque
		}
	}
	for _, id := range certs {
		if id.PacketID == "" {
			return nil, ErrCertOpaque
		}
	}
	return certs, nil
}

func containsFP(list []string, fp string) bool {
	for _, item := range list {
		if fpEqual(item, fp) {
			return true
		}
	}
	return false
}

func otherKeysUnchanged(local, merged map[string]publicTransfer, target string) error {
	if len(local) != len(merged) {
		return ErrCertPrimary
	}
	for fp, before := range local {
		after, ok := merged[fp]
		if !ok {
			return ErrCertPrimary
		}
		if fpEqual(fp, target) {
			continue
		}
		if len(before.sigs) != len(after.sigs) || len(before.uids) != len(after.uids) || len(before.subKeys) != len(after.subKeys) {
			return ErrCertOpaque
		}
		have := map[string]int{}
		for _, sig := range before.sigs {
			have[sig.id]++
		}
		for _, sig := range after.sigs {
			if have[sig.id] == 0 {
				return ErrCertOpaque
			}
			have[sig.id]--
		}
	}
	return nil
}
