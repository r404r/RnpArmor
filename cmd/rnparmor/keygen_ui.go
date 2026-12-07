package main

import (
	"strconv"
	"strings"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

const (
	presetModern   = "modern"
	presetRSA4096  = "rsa4096"
	presetRSA3072  = "rsa3072"
	presetNISTP256 = "nist_p256"
	presetCustom   = "custom"
)

func presetIDs() []string {
	return []string{presetModern, presetRSA4096, presetRSA3072, presetNISTP256, presetCustom}
}

func presetLabelKey(id string) string {
	switch id {
	case presetRSA4096:
		return "preset.rsa4096"
	case presetRSA3072:
		return "preset.rsa3072"
	case presetNISTP256:
		return "preset.nist_p256"
	case presetCustom:
		return "preset.custom"
	default:
		return "preset.modern"
	}
}

func presetDescKey(id string) string {
	return presetLabelKey(id) + ".desc"
}

func primaryAlgTipKey(alg string) string {
	switch strings.ToUpper(strings.TrimSpace(alg)) {
	case "RSA":
		return "tip.primary.rsa"
	case "ECDSA":
		return "tip.primary.ecdsa"
	case "DSA":
		return "tip.primary.dsa"
	default:
		return "tip.primary.eddsa"
	}
}

func subkeyAlgTipKey(alg string) string {
	switch strings.ToUpper(strings.TrimSpace(alg)) {
	case "RSA":
		return "tip.subkey.rsa"
	case "ELGAMAL":
		return "tip.subkey.elgamal"
	default:
		return "tip.subkey.ecdh"
	}
}

func newKeyWindowSize() (width, height int) { return 560, 640 }

// applyKeyPreset fills the algorithm fields for a named profile.
// Identity fields on base are kept. custom only corrects an invalid curve or size.
func applyKeyPreset(id string, base rnp.KeyGenRequest) rnp.KeyGenRequest {
	if id == presetCustom {
		return syncSubkeyAlgParams(syncPrimaryAlgParams(base))
	}
	req := base
	switch id {
	case presetRSA4096:
		req.PrimaryAlg, req.PrimaryCurve, req.PrimaryBits = "RSA", "", 4096
		req.SubkeyAlg, req.SubkeyCurve, req.SubkeyBits = "RSA", "", 4096
	case presetRSA3072:
		req.PrimaryAlg, req.PrimaryCurve, req.PrimaryBits = "RSA", "", 3072
		req.SubkeyAlg, req.SubkeyCurve, req.SubkeyBits = "RSA", "", 3072
	case presetNISTP256:
		req.PrimaryAlg, req.PrimaryCurve, req.PrimaryBits = "ECDSA", "NIST P-256", 0
		req.SubkeyAlg, req.SubkeyCurve, req.SubkeyBits = "ECDH", "NIST P-256", 0
	default:
		req.PrimaryAlg, req.PrimaryCurve, req.PrimaryBits = "EDDSA", "Ed25519", 0
		req.SubkeyAlg, req.SubkeyCurve, req.SubkeyBits = "ECDH", "Curve25519", 0
	}
	req.HashAlg = "SHA256"
	req.SymmCipher = "AES256"
	return req
}

func presetForRequest(req rnp.KeyGenRequest) string {
	for _, id := range []string{presetModern, presetRSA4096, presetRSA3072, presetNISTP256} {
		if keygenSpecEqual(req, applyKeyPreset(id, req)) {
			return id
		}
	}
	return presetCustom
}

// notePresetDrift switches a named preset to custom when the request no
// longer matches it. The bool asks the advanced section to open.
func notePresetDrift(preset string, req rnp.KeyGenRequest) (string, bool) {
	if preset == presetCustom {
		return presetCustom, false
	}
	if strings.TrimSpace(preset) == "" {
		preset = presetModern
	}
	if keygenSpecEqual(req, applyKeyPreset(preset, req)) {
		return preset, false
	}
	return presetCustom, true
}

func keygenSpecEqual(a, b rnp.KeyGenRequest) bool {
	return a.PrimaryAlg == b.PrimaryAlg &&
		a.PrimaryBits == b.PrimaryBits &&
		a.PrimaryCurve == b.PrimaryCurve &&
		a.SubkeyAlg == b.SubkeyAlg &&
		a.SubkeyBits == b.SubkeyBits &&
		a.SubkeyCurve == b.SubkeyCurve &&
		a.HashAlg == b.HashAlg &&
		a.SymmCipher == b.SymmCipher
}

// syncPrimaryAlgParams drops a curve or size the new algorithm cannot use.
func syncPrimaryAlgParams(req rnp.KeyGenRequest) rnp.KeyGenRequest {
	switch strings.ToUpper(strings.TrimSpace(req.PrimaryAlg)) {
	case "RSA":
		req.PrimaryAlg = "RSA"
		req.PrimaryCurve = ""
		if !bitsAllowed(req.PrimaryBits, 2048, 3072, 4096) {
			req.PrimaryBits = 4096
		}
	case "DSA":
		req.PrimaryAlg = "DSA"
		req.PrimaryCurve = ""
		if !bitsAllowed(req.PrimaryBits, 2048, 3072) {
			req.PrimaryBits = 3072
		}
	case "ECDSA":
		req.PrimaryAlg = "ECDSA"
		req.PrimaryBits = 0
		if !oneOf(req.PrimaryCurve, "NIST P-256", "NIST P-384", "NIST P-521") {
			req.PrimaryCurve = "NIST P-256"
		}
	default:
		req.PrimaryAlg = "EDDSA"
		req.PrimaryCurve = "Ed25519"
		req.PrimaryBits = 0
	}
	return req
}

// syncSubkeyAlgParams drops a curve or size the encryption subkey cannot use.
func syncSubkeyAlgParams(req rnp.KeyGenRequest) rnp.KeyGenRequest {
	switch strings.ToUpper(strings.TrimSpace(req.SubkeyAlg)) {
	case "RSA":
		req.SubkeyAlg = "RSA"
		req.SubkeyCurve = ""
		if !bitsAllowed(req.SubkeyBits, 2048, 3072, 4096) {
			req.SubkeyBits = 4096
		}
	case "ELGAMAL":
		req.SubkeyAlg = "ELGAMAL"
		req.SubkeyCurve = ""
		if !bitsAllowed(req.SubkeyBits, 2048, 3072, 4096) {
			req.SubkeyBits = 3072
		}
	default:
		req.SubkeyAlg = "ECDH"
		req.SubkeyBits = 0
		if !oneOf(req.SubkeyCurve, "Curve25519", "NIST P-256", "NIST P-384", "NIST P-521") {
			req.SubkeyCurve = "Curve25519"
		}
	}
	return req
}

func bitsAllowed(v int, allowed ...int) bool {
	for _, n := range allowed {
		if v == n {
			return true
		}
	}
	return false
}

func oneOf(v string, allowed ...string) bool {
	for _, s := range allowed {
		if v == s {
			return true
		}
	}
	return false
}

func presetIDForLabel(label string, labels, ids []string) string {
	for i, l := range labels {
		if l == label && i < len(ids) {
			return ids[i]
		}
	}
	return ""
}

// takeNewKeyPassphrase keeps a typed passphrase for this generate only.
// It does not become the passphrase for the next operation. Both fields
// empty still means an unprotected secret.
func (s *uiState) takeNewKeyPassphrase() {
	s.pendingOpPass = s.newKeyPass
	s.newKeyPass = ""
	s.newKeyPass2 = ""
}

// submitNewKey validates, then either shows the mismatch and stops or
// starts generation. A mismatch never adopts the passphrase or calls run.
func (s *uiState) submitNewKey() bool {
	s.newKeyChecked = true
	req, errKey := validateNewKey(s.newKeyName, s.newKeyEmail, s.newKeyPass, s.newKeyPass2, s.newKeyExpiry, s.keyReq)
	if errKey != "" {
		s.newKeyErr = s.tr(errKey)
		return false
	}
	s.newKeyErr = ""
	s.newKeyChecked = false
	s.takeNewKeyPassphrase()
	s.newKeyShowPass = false
	s.newKeyShowPass2 = false
	s.keyReq = req
	s.run("action.generate_key", s.generateKey)
	return true
}

func (s *uiState) syncNewKeyPassError() {
	if s.newKeyPass == s.newKeyPass2 && s.newKeyErr == s.tr("err.pass_mismatch") {
		s.newKeyErr = ""
	}
}

func (s *uiState) passMismatchVisible() bool {
	if s.newKeyPass == s.newKeyPass2 {
		return false
	}
	return s.newKeyPass2 != "" || s.newKeyChecked
}

func (s *uiState) passphraseRow(value *string, shown *bool, placeholder string) {
	s.passphraseField(value, shown, placeholder, nil, "")
}

func (s *uiState) passphraseField(value *string, shown *bool, placeholder string, focus *string, focusValue string) {
	sig := s.bindStr(value)
	var showSig *ui.Signal[bool]
	if shown != nil {
		showSig = s.bindBool(shown)
	}
	ui.Row().Style(style.Gap(6), style.Align(style.Center)).Children(func() {
		input := ui.TextInput(sig).Placeholder(placeholder)
		input.Password(func() bool {
			if showSig == nil {
				return true
			}
			return !showSig.Get()
		})
		input.Style(style.Grow(1))
		if focus != nil {
			s.armFocus(input.Element, s.bindStr(focus), focusValue, nil)
		}
		if showSig != nil {
			rnpPassEye(showSig, s.tr("tip.show_passphrase"), s.tr("tip.hide_passphrase"))
		}
	})
}

func (s *uiState) viewNewKey() {
	prepareSurface()

	if strings.TrimSpace(s.newKeyPreset) == "" {
		s.newKeyPreset = presetForRequest(s.keyReq)
	}
	if next, open := notePresetDrift(s.newKeyPreset, s.keyReq); next != s.newKeyPreset {
		s.newKeyPreset = next
		if open {
			s.newKeyAdvanced = true
		}
	}
	choices := []string{s.tr("exp.never"), s.tr("exp.1y"), s.tr("exp.2y"), s.tr("exp.5y")}
	if s.newKeyExpiry < 0 || s.newKeyExpiry >= len(choices) {
		s.newKeyExpiry = 0
	}
	curExp := choices[s.newKeyExpiry]
	ids := presetIDs()
	labels := make([]string, len(ids))
	for i, id := range ids {
		labels[i] = s.tr(presetLabelKey(id))
	}
	curPreset := labels[0]
	for i, id := range ids {
		if id == s.newKeyPreset && i < len(labels) {
			curPreset = labels[i]
		}
	}
	s.syncNewKeyPassError()

	ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill), style.Padding(12)).Children(func() {
		rnpCard().Style(style.Width(style.Fill), style.Height(style.Fill)).Children(func() {
			ui.ScrollView().Style(style.Width(style.Fill), style.Height(style.Fill)).Children(func() {
				ui.Column().Style(style.Padding(16), style.Gap(8)).Children(func() {
					ui.Text(s.tr("title.new_key")).Style(style.FontSize(18), style.FontWeight(style.Bold))
					ui.Form(func() {
						ui.Field(s.tr("label.name"), func() {
							ui.TextInput(s.bindStr(&s.newKeyName)).Placeholder(s.tr("placeholder.name"))
						})
						ui.Field(s.tr("label.email"), func() {
							ui.TextInput(s.bindStr(&s.newKeyEmail)).Placeholder(s.tr("placeholder.email"))
						})
						passSig := s.bindStr(&s.newKeyPass)
						pass2Sig := s.bindStr(&s.newKeyPass2)
						ui.Field(s.tr("label.passphrase"), func() {
							s.passphraseRow(&s.newKeyPass, &s.newKeyShowPass, s.tr("placeholder.new_pass"))
						})
						ui.Field(s.tr("label.confirm_pass"), func() {
							s.passphraseRow(&s.newKeyPass2, &s.newKeyShowPass2, s.tr("placeholder.confirm_pass"))
						}).Description(func() string {
							if passSig.Get() == "" && pass2Sig.Get() == "" {
								return s.tr("desc.pass_unprotected")
							}
							return s.tr("desc.pass_protected")
						}).Error(func() string {
							p1, p2 := passSig.Get(), pass2Sig.Get()
							if p1 == p2 || (p2 == "" && !s.newKeyChecked) {
								return ""
							}
							return s.tr("err.pass_mismatch")
						})
						ui.Field(s.tr("label.expiration"), func() {
							expSig := ui.NewSignal(curExp)
							ui.Select(expSig, choices).OnChange(func() {
								for i, label := range choices {
									if expSig.Peek() == label {
										s.newKeyExpiry = i
									}
								}
							})
						})
						presetSig := ui.NewSignal(curPreset)
						ui.Field(s.tr("label.alg_preset"), func() {
							ui.Select(presetSig, labels).Tooltip(s.tr("tip.preset.roles")).OnChange(func() {
								id := presetIDForLabel(presetSig.Peek(), labels, ids)
								if id == "" || id == s.newKeyPreset {
									return
								}
								s.newKeyPreset = id
								if id == presetCustom {
									s.newKeyAdvanced = true
								} else {
									s.keyReq = applyKeyPreset(id, s.keyReq)
								}
								s.bumpUI()
							})
						}).Description(func() string { return s.tr(presetDescKey(s.newKeyPreset)) })
					})
					ui.Collapsible(s.tr("label.advanced"), s.bindBool(&s.newKeyAdvanced), func() {
						ui.Field(s.tr("label.primary"), func() {
							s.primaryAlgControls()
						}).Description(s.tr(primaryAlgTipKey(s.keyReq.PrimaryAlg)))
						ui.Field(s.tr("label.enc_subkey"), func() {
							s.subkeyAlgControls()
						}).Description(s.tr(subkeyAlgTipKey(s.keyReq.SubkeyAlg)))
						ui.Field(s.tr("label.crypto"), func() {
							s.cryptoControls()
						}).Description(s.tr("tip.crypto.desc"))
					})
					ui.Show(func() bool { return s.newKeyErr != "" }, func() {
						ui.Column().Style(style.Padding(8, 10), style.Radius(8), style.BorderWidth(1), style.BorderColor(style.Palette.Danger), style.Background(style.Hex("#fef2f2"))).Children(func() {
							ui.Text(func() string { return s.newKeyErr }).Style(style.TextColor(style.Palette.Danger))
						})
					})
					ui.Row().Style(style.Gap(8)).Children(func() {
						rnpPrimaryButton(s.tr("btn.generate")).OnClick(func() {
							s.submitNewKey()
						})
						rnpButton(s.tr("btn.close")).OnClick(func() {
							s.closeNewKeyWindow()
						})
					})
				})
			})
		})
	})
}

func (s *uiState) primaryAlgControls() {
	algs := []string{"EDDSA", "RSA", "ECDSA", "DSA"}
	alg := s.bindStr(&s.keyReq.PrimaryAlg)
	ui.Row().Style(style.Gap(8)).Children(func() {
		ui.Select(alg, algs).Style(style.Width(140)).Tooltip(s.tr("tip.primary.role"))
		ui.DynamicOn(alg.Get, func(name string) {
			s.keyReq = syncPrimaryAlgParams(s.keyReq)
			switch name {
			case "RSA":
				bitsSelect(&s.keyReq.PrimaryBits, []int{2048, 3072, 4096})
			case "DSA":
				bitsSelect(&s.keyReq.PrimaryBits, []int{2048, 3072})
			case "ECDSA":
				ui.Select(s.bindStr(&s.keyReq.PrimaryCurve), []string{"NIST P-256", "NIST P-384", "NIST P-521"}).Style(style.Width(160))
			default:
				ui.TextInput(ui.NewSignal("Ed25519")).ReadOnly(true).Style(style.Width(140))
			}
		})
	})
}

func (s *uiState) subkeyAlgControls() {
	algs := []string{"ECDH", "RSA", "ELGAMAL"}
	alg := s.bindStr(&s.keyReq.SubkeyAlg)
	ui.Row().Style(style.Gap(8)).Children(func() {
		ui.Select(alg, algs).Style(style.Width(140)).Tooltip(s.tr("tip.subkey.role"))
		ui.DynamicOn(alg.Get, func(name string) {
			s.keyReq = syncSubkeyAlgParams(s.keyReq)
			switch name {
			case "RSA":
				bitsSelect(&s.keyReq.SubkeyBits, []int{2048, 3072, 4096})
			case "ELGAMAL":
				bitsSelect(&s.keyReq.SubkeyBits, []int{2048, 3072, 4096})
			default:
				ui.Select(s.bindStr(&s.keyReq.SubkeyCurve), []string{"Curve25519", "NIST P-256", "NIST P-384", "NIST P-521"}).Style(style.Width(160))
			}
		})
	})
}

func (s *uiState) cryptoControls() {
	hashes := []string{"SHA256", "SHA384", "SHA512", "SHA3-256"}
	ciphers := []string{"AES256", "AES192", "AES128", "Camellia256"}
	if !oneOf(s.keyReq.HashAlg, hashes...) {
		s.keyReq.HashAlg = "SHA256"
	}
	if !oneOf(s.keyReq.SymmCipher, ciphers...) {
		s.keyReq.SymmCipher = "AES256"
	}
	ui.Row().Style(style.Gap(8)).Children(func() {
		ui.Select(s.bindStr(&s.keyReq.HashAlg), hashes).Style(style.Width(160)).Tooltip(s.tr("tip.crypto.role"))
		ui.Select(s.bindStr(&s.keyReq.SymmCipher), ciphers).Style(style.Width(160)).Tooltip(s.tr("tip.crypto.role"))
	})
}

func bitsSelect(dst *int, allowed []int) {
	if dst == nil || len(allowed) == 0 {
		return
	}
	labels := make([]string, len(allowed))
	for i, n := range allowed {
		labels[i] = strconv.Itoa(n)
	}
	cur := strconv.Itoa(*dst)
	if !oneOf(cur, labels...) {
		cur = labels[0]
		*dst = allowed[0]
	}
	sig := ui.NewSignal(cur)
	ui.Select(sig, labels).Style(style.Width(120)).OnChange(func() {
		n, err := strconv.Atoi(sig.Peek())
		if err == nil && bitsAllowed(n, allowed...) {
			*dst = n
		}
	})
}
