package main

import (
	"slices"
	"testing"

	"github.com/egoist/mygo/ui"
	"github.com/r404r/RnpArmor/internal/rnp"
)

func TestKeyAlgorithmDisplayInListAndDetail(t *testing.T) {
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		s := secretKeyTableFixture(lang)
		modern, rsa, p384 := s.keys[0], s.keys[4], s.keys[5]
		p384.Algorithm = "ECDSA"
		s.keys[5] = p384
		s.keyDisplay = map[string]rnp.KeyDisplayDetails{
			modern.Fingerprint:            {Curve: "Ed25519", Bits: 255, EncryptionCurve: "Curve25519"},
			modern.Subkeys[0].Fingerprint: {Curve: "Curve25519", Bits: 255},
			rsa.Fingerprint:               {Bits: 3072},
			p384.Fingerprint:              {Curve: "NIST P-384", Bits: 384, EncryptionCurve: "NIST P-384"},
			p384.Subkeys[1].Fingerprint:   {Curve: "NIST P-384", Bits: 384},
		}
		for _, tc := range []struct {
			key                                  rnp.KeySummary
			filter                               int
			primaryText, subkeyText, combination string
			subkeyIndex                          int
		}{
			{modern, keyFilterMine, "EdDSA · Ed25519 · 255", "ECDH · Curve25519 · 255", "Ed25519 + Curve25519", 0},
			{rsa, keyFilterPublic, "RSA · 3072", "", "", 0},
			{p384, keyFilterPublic, "ECDSA · NIST P-384 · 384", "ECDH · NIST P-384 · 384", "NIST P-384 + NIST P-384", 1},
		} {
			s.keyFilter, s.selected = tc.filter, tc.key.Fingerprint
			tt := ui.NewTester(s.view, 1380, 800)
			labels := tt.Texts()
			want := []string{tc.primaryText, s.tr("col.algorithm") + ": " + tc.primaryText}
			if tc.combination == "" {
				if tt.HasText(s.tr("label.key_combination") + ":") {
					t.Fatalf("%v: a key without curves showed a combination", lang)
				}
			} else {
				sub := tc.key.Subkeys[tc.subkeyIndex]
				want = append(want, tc.subkeyText, tc.subkeyText+"   "+sub.KeyID,
					s.tr("label.key_combination")+": "+tc.combination)
			}
			for _, label := range want {
				if !slices.Contains(labels, label) {
					t.Errorf("%v: missing label %q", lang, label)
				}
			}
		}
	}
}

func TestKeyAlgorithmWrapPreservesDefaultSplit(t *testing.T) {
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		t.Run(string(lang), func(t *testing.T) {
			s := secretKeyTableFixture(lang)
			s.keySplitPct = 0
			s.keyFilter = keyFilterAll
			modern := s.keys[0]
			s.selected = modern.Fingerprint
			s.keyDisplay = map[string]rnp.KeyDisplayDetails{
				modern.Fingerprint:            {Curve: "Ed25519", Bits: 255, EncryptionCurve: "Curve25519"},
				modern.Subkeys[0].Fingerprint: {Curve: "Curve25519", Bits: 255},
			}
			tt := ui.NewTester(s.view, 1120, 780)
			nameWidth, right, split := keyTableEdge(t, tt, s)
			if gap := split - right; gap < 6 || gap > 8 {
				t.Fatalf("status column ends at %.1f, divider at %.1f, name width %.1f", right, split, nameWidth)
			}
			left, top := keyTableImageOrigin(t, tt, s)
			rowMid := top + int(s.keyTable.RowHeight)/2
			frame, blue := tt.Image(), rgbaKeyColor(keyRowSelection)
			if frame.RGBAAt(left+1, rowMid) != blue || frame.RGBAAt(int(right)-2, rowMid) != blue {
				t.Fatal("selected row lost a side of its outline")
			}
			label, ok := tt.Find("ECDH · Curve25519 · 255")
			status, _ := tt.Find(s.tr("col.status"))
			badge, _ := tt.Find(s.tr("badge.secret"))
			if !ok || label.X+label.W > status.X || label.H > s.keyTable.RowHeight {
				t.Fatalf("subkey algorithm label %+v does not fit before status %+v", label, status)
			}
			if badge.H <= 0 || label.H <= badge.H+1 {
				t.Fatalf("algorithm text stayed on one line: label %+v badge %+v", label, badge)
			}
			typeHead := requireKeyScrollBounds(t, tt, ui.RoleColumnHeader, s.tr("col.type"))
			table := requireKeyScrollBounds(t, tt, ui.RoleTable, "")
			tt.Scroll(ui.Point{X: table.X + 100, Y: table.Y + 70}, 1000, 0)
			if after := requireKeyScrollBounds(t, tt, ui.RoleColumnHeader, s.tr("col.type")); after != typeHead {
				t.Fatalf("default split has extra horizontal scroll: %+v → %+v", typeHead, after)
			}
		})
	}
}
