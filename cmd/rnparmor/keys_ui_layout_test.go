package main

import (
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

// The English key-detail actions were clipped at the window's right edge
// on a 1120×769 keys view. Wrap keeps each button inside the detail card.
func TestKeyDetailActionButtonsStayInsideCard(t *testing.T) {
	secret := sampleDetailKey(true)
	public := sampleDetailKey(false)
	cases := []struct {
		name   string
		lang   Lang
		key    rnp.KeySummary
		width  int
		height int
		labels []string
	}{
		{
			name:   "en-secret-1120",
			lang:   LangEN,
			key:    secret,
			width:  1120,
			height: 769,
			labels: []string{
				"Copy Public Key",
				"Export Public (.asc)...",
				"Publish Public Key",
				"Export Secret (.asc)...",
				"Copy Secret",
				"Revocation Cert...",
			},
		},
		{
			name:   "en-secret-narrow",
			lang:   LangEN,
			key:    secret,
			width:  800,
			height: 769,
			labels: []string{"Publish Public Key", "Revocation Cert..."},
		},
		{
			name:   "zh-public-1120",
			lang:   LangZH,
			key:    public,
			width:  1120,
			height: 769,
			labels: []string{"复制公钥", "导出公钥 (.asc)...", "发布公钥", "为这个用户名签名", "记录已核对", "清除已核对"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &uiState{
				langIdx:     LangIndex(tc.lang),
				keys:        []rnp.KeySummary{tc.key},
				selected:    tc.key.Fingerprint,
				keySplitPct: 58,
				workspace:   t.TempDir(),
			}
			tt := ui.NewTester(func() { s.view() }, float32(tc.width), float32(tc.height))
			// The keys page sits in a column padded 14 DIPs on each side.
			right := float32(tc.width) - 14
			for _, label := range tc.labels {
				info, ok := tt.AccessByRole(ui.RoleButton, label)
				if !ok {
					t.Fatalf("%s: button %q missing; texts=%v", tc.name, label, tt.Texts())
				}
				b := info.Bounds
				if b.W < 24 || b.H < 16 {
					t.Fatalf("%s: %q has no real box %+v", tc.name, label, b)
				}
				if b.X < 14 || b.X+b.W > right+0.5 {
					t.Fatalf("%s: %q extends outside the detail card: %+v right=%.1f", tc.name, label, b, right)
				}
			}
		})
	}
}

func sampleDetailKey(secret bool) rnp.KeySummary {
	fp := strings.Repeat("ab", 20)
	sub := strings.Repeat("cd", 20)
	return rnp.KeySummary{
		Fingerprint: fp,
		KeyID:       fp[len(fp)-16:],
		PrimaryUID:  "Alice Chen <alice@example.com>",
		Algorithm:   "Ed25519",
		CreatedUnix: 1700000000,
		HasSecret:   secret,
		IsProtected: secret,
		IsPrimary:   true,
		CanCertify:  true,
		CanSign:     true,
		Subkeys: []rnp.KeySummary{{
			Fingerprint: sub,
			KeyID:       sub[len(sub)-16:],
			Algorithm:   "Cv25519",
			CreatedUnix: 1700000000,
			HasSecret:   secret,
			IsProtected: secret,
			IsSub:       true,
			CanEncrypt:  true,
		}},
	}
}
