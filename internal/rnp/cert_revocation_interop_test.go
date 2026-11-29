package rnp

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"testing"
)

type fixtureSignature struct {
	uid, issuer, kind string
	created           uint32
}

// Exercise the UID signature ABI directly. The application's view may filter
// these records, or apply policy to a cryptographically valid certification.
func TestGnuPGCertificationRevocation(t *testing.T) {
	const (
		target = "C01321F255168CA7444437D9FE8575F898CC49ED"
		a      = "6F4B3644472FB199911A7F0990C09E37AD3924A4"
		b      = "3AAA20CDC9F1ADFF5AA3DA0EF8A62F3121F6AFB4"
		one    = "Target One <one@example.invalid>"
		two    = "Target Two <two@example.invalid>"
		self   = "certification (positive)"
		cert   = "certification (generic)"
		rev    = "certification revocation"
	)
	want := map[fixtureSignature]int{
		{one, target, self, 1735689600}: 1,
		{two, target, self, 1735689660}: 1,
		{one, a, cert, 1735689720}:      1,
		{two, a, cert, 1735689720}:      1,
		{one, b, cert, 1735689780}:      1,
		{two, b, cert, 1735689780}:      1,
		{one, a, rev, 1735689840}:       1,
	}
	ctx := context.Background()
	s := openSession(t, newPass(t))
	importPublic := func(filename string) {
		t.Helper()
		packet, err := os.ReadFile(filepath.Join("testdata", "cert-revocation", filename))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ImportKeys(ctx, packet); err != nil {
			t.Fatal(err)
		}
	}
	check := func(s *Session, stage string, haveIssuers bool) {
		t.Helper()
		got := make(map[fixtureSignature]int)
		err := s.Do(ctx, func(context.Context) error {
			key, err := s.locateKeyHandle("fingerprint", target)
			if err != nil {
				return err
			}
			defer bound.keyDestroy(key)
			var keyRevoked bool
			if err := bound.check("key_is_revoked", bound.keyRevoked(key, &keyRevoked)); err != nil {
				return err
			}
			if keyRevoked {
				return fmt.Errorf("target primary key marked revoked")
			}
			uids, handles, err := userIDHandles(key)
			defer destroyUIDs(handles)
			if err != nil {
				return err
			}
			for text, uid := range uids {
				var n uintptr
				if err := bound.check("uid_signature_count", bound.uidSigCount(uid, &n)); err != nil {
					return err
				}
				for i := uintptr(0); i < n; i++ {
					var sig uintptr
					if err := bound.check("uid_signature_at", bound.uidSigAt(uid, i, &sig)); err != nil {
						return err
					}
					record, err := inspectFixtureSignature(sig, text, target, haveIssuers)
					bound.sigDestroy(sig)
					if err != nil {
						return err
					}
					got[record]++
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("%s: %v", stage, err)
		}
		if !maps.Equal(got, want) {
			t.Fatalf("%s: got %v, want %v", stage, got, want)
		}
		t.Logf("%s: %d signatures matched by UID, issuer, type and time", stage, len(got))
	}
	importPublic("target.asc")
	check(s, "target only", false)
	importPublic("issuers.asc")
	check(s, "after issuer import", true)
	importPublic("target.asc")
	check(s, "repeat import", true)

	// GnuPG added a same-second certification, a later certification,
	// and finally a second withdrawal by A for the same UID.
	want[fixtureSignature{one, a, cert, 1735689840}] = 1
	want[fixtureSignature{one, a, cert, 1735689900}] = 1
	want[fixtureSignature{one, a, rev, 1735689960}] = 1
	importPublic("later.asc")
	check(s, "later signatures", true)
	importPublic("target.asc")
	check(s, "stale import", true)
	exported, err := s.ExportKey(ctx, target, false)
	if err != nil {
		t.Fatal(err)
	}
	fresh := openSession(t, newPass(t))
	if _, err := fresh.ImportKeys(ctx, []byte(exported)); err != nil {
		t.Fatal(err)
	}
	check(fresh, "export into empty keyring", false)
}

func inspectFixtureSignature(sig uintptr, uid, target string, haveIssuers bool) (fixtureSignature, error) {
	rec := fixtureSignature{uid: uid}
	var p uintptr
	if err := bound.check("signature_type", bound.sigType(sig, &p)); err != nil {
		return rec, err
	}
	rec.kind = takeAllocatedCString(p)
	if err := bound.check("signature_issuer", bound.sigFprint(sig, &p)); err != nil {
		return rec, err
	}
	rec.issuer = takeAllocatedCString(p)
	if err := bound.check("signature_created", bound.sigCreated(sig, &rec.created)); err != nil {
		return rec, err
	}
	var signer uintptr
	if err := bound.check("signature_signer", bound.sigSigner(sig, &signer)); err != nil {
		return rec, err
	}
	var resolved string
	if signer != 0 {
		defer bound.keyDestroy(signer)
		fp, err := keyFingerprint(signer)
		if err != nil {
			return rec, err
		}
		resolved = fp
	}
	var wantCode uint32
	wantSigner := rec.issuer
	if !haveIssuers && rec.issuer != target {
		wantCode = 0x12000005 // RNP_ERROR_KEY_NOT_FOUND (rnp_err.h)
		wantSigner = ""
	}
	code := bound.sigValid(sig, signatureRevalidate)
	if code != wantCode || resolved != wantSigner {
		return rec, fmt.Errorf("%+v: validation %#x, resolved %q; want %#x, %q", rec, code, resolved, wantCode, wantSigner)
	}
	return rec, nil
}
