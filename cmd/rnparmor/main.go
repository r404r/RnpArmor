package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/assets/icons"
	"github.com/r404r/RnpArmor/internal/mailpgp"
	"github.com/r404r/RnpArmor/internal/rnp"
)

// appVersion is injected at build time by -ldflags
// (for example: -X main.appVersion=v1.2.3). Default is dev.
var appVersion = "dev"

type uiState struct {
	mu sync.Mutex
	// sigs, uiRev, tabSig and langSig keep the retained view in step with
	// the fields handlers still read. See ui_bind.go.
	sigs    signalCache
	uiRev   *ui.Signal[int]
	tabSig  *ui.Signal[int]
	langSig *ui.Signal[int]
	// keySortSig and keyRowSig are the Keys table sort and selected row.
	keySortSig *ui.Signal[ui.SortOrder]
	keyRowSig  *ui.Signal[string]
	// passRev ticks when a wipe-buffer passphrase changes, so a button
	// can follow whether that buffer is empty without copying the secret.
	passRev *ui.Signal[int]
	// inView is true while mountView is building the retained view.
	// Structural updates from that build must not bump it again.
	inView bool
	// studioShown is the decrypt form last built. A frame that sees a
	// different snapshot builds the form again.
	studioShown string
	// uiDepth counts headless frames on the call stack. uiLater holds
	// file-classification results that arrived during one of those frames.
	uiDepth int
	uiLater []func()

	libPath        string
	version        string
	lastErr        string
	busy           bool
	statusKey      string
	statusDone     bool
	workspace      string
	passphrase     string
	showUnlockPass bool

	keys           []rnp.KeySummary
	keyDisplay     map[string]rnp.KeyDisplayDetails
	selected       string
	selectedSubkey string
	collapsedKeys  map[string]bool
	// foldSig rebuilds the key list after a disclosure toggle. keyFoldFocus
	// is the fingerprint whose new disclosure button takes the keyboard
	// once, then it is cleared so a later sort or search does not steal it.
	foldSig      *ui.Signal[int]
	keyFoldFocus string
	keyJSON      string
	features     string
	packetOut    string

	keyReq rnp.KeyGenRequest

	textInput          string
	textOutput         string
	textDetached       string
	textSigner         string
	textVerifyInput    string
	textVerifyDetached string
	textMode           string

	encRecipients   string
	recipientPick   string
	encPassword     string
	showTextEncPass bool
	showFileEncPass bool
	encCipher       string
	encCompress     string
	encSign         bool

	mail          mailWorkbench
	mailDefaultFP string
	mailDispatch  func(func())
	// Mail receives keys only from a successful refresh of the current
	// workspace generation. Other tabs may keep their last key list.
	mailKeys []rnp.KeySummary

	fileSrc      string
	fileDst      string
	fileSig      string
	fileDetached bool

	textOp       int
	textSplitPct float32
	// studioFocus names the segmented control to focus after its own
	// change rebuilds the page. The rebuild otherwise drops the keyboard
	// before the next arrow, Home, or End.
	studioFocus        int
	textEncMode        int
	textEncModeTouched bool
	textEncHybrid      bool
	textAdvOpen        bool
	encPassword2       string
	showTextEncPass2   bool
	textDecryptInput   string
	textDecryptPass    mailPassphraseInput
	showTextDecPass    bool
	textDec            decryptPane
	textSignPass       string
	showTextSignPass   bool
	textFormErr        string

	fileOp             int
	fileSplitPct       float32
	fileEncMode        int
	fileEncModeTouched bool
	fileEncHybrid      bool
	fileAdvOpen        bool
	fileEncPassword    string
	fileEncPassword2   string
	showFileEncPass2   bool
	fileDecryptPass    mailPassphraseInput
	showFileDecPass    bool
	fileDec            decryptPane
	fileSignPass       string
	showFileSignPass   bool
	fileOutput         string
	fileFormErr        string

	pendingEncSet        bool
	pendingEncRecipients string
	pendingEncPassword   string
	pendingOpPass        string
	opPassWin            *mygo.Window
	opPass               string
	opPassShow           bool
	opPassErr            string
	opPassFn             func(string)

	packetInput   string
	packetAsJSON  bool
	featureQuery  string
	sessionLoaded bool
	tab           int
	langIdx       int
	mainWin       *mygo.Window
	aboutWin      *mygo.Window

	keyFilter     int
	keyIDMode     int
	keySearch     string
	keySearchFold keySearchFold
	keySplitPct   float32
	keyTable      keyTableModel
	keySel        int
	keySort       ui.SortOrder
	shownSelected string
	shownSubkey   string
	shownSig      string
	keyJSONOpen   bool

	keyWindowMinHeight int
	keyToolbarCompact  bool
	// keysLive is the keys workspace measured this build. keysLiveOn is
	// false on the other workspaces, whose elements are gone.
	keysLive   keysLayout
	keysLiveOn bool
	prefsShown ui.Preferences
	prefsReady bool

	newKeyWin       *mygo.Window
	newKeyName      string
	newKeyEmail     string
	newKeyPass      string
	newKeyPass2     string
	newKeyShowPass  bool
	newKeyShowPass2 bool
	newKeyChecked   bool
	newKeyExpiry    int
	newKeyPreset    string
	newKeyAdvanced  bool
	newKeyErr       string

	importWin            *mygo.Window
	importText           string
	importErr            string
	importBytes          []byte
	importFiles          []importFile
	closeImportOnSuccess bool

	// Keyserver dialog state. ksToken is the keys.openpgp.org verify
	// token for this window only. It is not part of the config file.
	ksWin       *mygo.Window
	ksSearchWin *mygo.Window
	ksServer    int
	ksQuery     string
	ksHits      []ksHit
	ksEmails    []ksEmailStatus
	ksToken     string
	ksErr       string
	ksNote      string
	ksBusy      bool
	ksSearched  bool

	exportPath string
	exportKind string

	pendingCloseNew    bool
	pendingCloseImport bool

	addSubWin      *mygo.Window
	subUsage       string
	subAlg         string
	subCurve       string
	subBits        int
	subHash        string
	subCipher      string
	subExpiry      int
	subPass        string
	subShowPass    bool
	subErr         string
	subAdvanced    bool
	subReq         rnp.SubkeyGenRequest
	expiryWin      *mygo.Window
	expiryTarget   string
	expiryCreated  uint32
	expiryChoice   int
	expiryPass     string
	expiryShowPass bool
	expiryErr      string
	revokeWin      *mygo.Window
	revokeTarget   string
	revokeCode     string
	revokeReason   string
	revokePass     string
	revokeShowPass bool
	revokeErr      string
	targetFP       string
	expirySeconds  uint32

	pendingCloseAddSub bool
	pendingCloseExpiry bool
	pendingCloseRevoke bool

	certWin          *mygo.Window
	certTarget       string
	certUIDs         []string
	certPick         []bool
	certSigner       string
	certLevel        int
	certPass         string
	certShowPass     bool
	certErr          string
	certStep         int
	certChecked      bool
	certReq          rnp.CertifyRequest
	pendingCloseCert bool
	certDelivery     certDelivery
	certExportFP     string
	certExportWS     string
	certExportNote   string

	mergeWin          *mygo.Window
	pendingCloseMerge bool
	pendingOpenMerge  bool
	certFile          []byte
	certPreview       rnp.CertPreview
	certMergeErr      string
	certBoundGen      uint64
	certMerging       bool
	certMergeBlocked  bool
	// wsGen changes on every workspace path change, including a return to a
	// path that was current earlier. pickEpoch changes with it and with each
	// file choice. certWinEpoch changes when the certify window opens or closes.
	wsGen             uint64
	pickEpoch         uint64
	certWinEpoch      uint64
	decryptCancel     context.CancelFunc
	decryptLive       int
	decryptFocus      string
	showDecryptUnlock bool

	idWin     *mygo.Window
	idTarget  string
	idChoices []idChoice
	idPick    []bool
	idMode    int
	idStep    int
	idChecked bool
	idErr     string
	idBook    identityBook
	idDir     string
	idLoaded  bool
	idLoadErr error
	// idWorkspace is the folder bound when the check window opened.
	// Submit writes only there, and only while the live workspace still matches.
	idWorkspace string

	pendingToasts []ui.Toast
	toastSeq      uint64
	alertOpen     bool
	alertTitle    string
	alertMsg      string

	// Quit confirmation. These flags are touched on the UI thread, the
	// same way alertOpen is: menu clicks, OnBeforeQuit, and view.
	quitConfirmOpen bool
	quitConfirmed   bool
	mainClosed      bool
	// badgesSuspended hides certification badges. A workspace directory
	// change sets it immediately and drops the visible key list, so the
	// previous workspace's user IDs are not offered until this workspace's
	// refresh succeeds. A save whose key-list refresh failed sets the pause
	// without dropping a list that already belongs to the current workspace.
	// Badges return only when a refresh for the workspace that is still
	// current succeeds. A later unrelated failure does not clear it, and a
	// result from an earlier workspace does not either.
	badgesSuspended  bool
	demoSceneApplied bool
	demoOpenAbout    bool

	// Preference file. persistConfig is false for --smoke-test (it returns
	// first) and for screenshot scenes. savedLang is the file's lang string;
	// langDirty is set only when the user changes language, so a --lang flag
	// is not written back. keepWorkspace is set only for a path loaded from
	// the file or chosen in the folder dialog, never for a filesystem root.
	persistConfig  bool
	configPath     string
	savedLang      string
	langDirty      bool
	savedWorkspace string
	keepWorkspace  bool
}

func main() {
	if mailWorkerIntegrated(os.Args) {
		return
	}
	smoke := flag.Bool("smoke-test", false, "probe librnp and exit")
	smokeOut := flag.String("smoke-out", "", "write smoke-test output to file")
	langFlag := flag.String("lang", "", "ui language: en|zh|ja")
	flag.Parse()

	path, err := rnp.DefaultLibrary()
	if err != nil {
		fmt.Fprintln(os.Stderr, "status=error")
		fmt.Fprintln(os.Stderr, "step=resolve")
		fmt.Fprintln(os.Stderr, "error="+err.Error())
		os.Exit(1)
	}
	v, err := rnp.Probe(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "status=error")
		fmt.Fprintln(os.Stderr, "step=probe")
		fmt.Fprintln(os.Stderr, "library="+path)
		fmt.Fprintln(os.Stderr, "error="+err.Error())
		os.Exit(1)
	}
	if err := ValidateCatalog(); err != nil {
		fmt.Fprintln(os.Stderr, "status=error")
		fmt.Fprintln(os.Stderr, "step=i18n")
		fmt.Fprintln(os.Stderr, "error="+err.Error())
		os.Exit(1)
	}
	lang := ResolveLang(*langFlag)
	_, langFlagSet := parseLang(*langFlag)

	if *smoke {
		smokeText := buildSmokeOutput(appVersion, path, v)
		if err := writeSmokeOutput(*smokeOut, smokeText); err != nil {
			fmt.Fprintln(os.Stderr, "status=error")
			fmt.Fprintln(os.Stderr, "step=smoke-out")
			fmt.Fprintln(os.Stderr, "error="+err.Error())
			os.Exit(1)
		}
		fmt.Print(smokeText)
		os.Exit(0)
	}

	// Screenshot scenes must not read or write the user config file.
	persistConfig := demoScene() == ""
	var loaded userConfig
	configPath := ""
	if persistConfig {
		configPath = locateUserConfigPath()
		loaded = loadUserConfig(configPath)
	}
	workspace := mustWd()
	if persistConfig {
		workspace = preferSavedWorkspace(loaded.Workspace, workspace)
	}

	st := &uiState{
		libPath:         path,
		version:         v,
		statusKey:       "status.ready",
		statusDone:      false,
		workspace:       workspace,
		passphrase:      "",
		keySplitPct:     58,
		textSplitPct:    studioSplitDefault,
		fileSplitPct:    studioSplitDefault,
		encCipher:       "AES256",
		encCompress:     "zlib",
		textMode:        string(rnp.SignModeDetached),
		featureQuery:    "",
		packetAsJSON:    true,
		textInput:       "hello from RnpArmor",
		textVerifyInput: "",
		langIdx:         LangIndex(lang),
		keyReq: rnp.KeyGenRequest{
			UserID:       "User <user@example.com>",
			PrimaryAlg:   "EDDSA",
			PrimaryCurve: "Ed25519",
			SubkeyAlg:    "ECDH",
			SubkeyCurve:  "Curve25519",
			HashAlg:      "SHA256",
			SymmCipher:   "AES256",
		},
		persistConfig: persistConfig,
		configPath:    configPath,
	}
	if persistConfig {
		st.applyUserConfig(loaded, langFlagSet)
	}
	st.mail.processor = func(ctx context.Context, request mailpgp.Request, callbacks mailpgp.Callbacks) (mailpgp.Result, error) {
		exe, err := os.Executable()
		if err != nil {
			return mailpgp.Result{}, err
		}
		return mailpgp.RunWorker(ctx, exe, request, callbacks)
	}
	st.mail.keyPreview = func(ctx context.Context, in mailpgp.KeyInspect) (mailpgp.KeyPreview, error) {
		exe, err := os.Executable()
		if err != nil {
			return mailpgp.KeyPreview{}, err
		}
		in.Passphrase = st.mailPassphraseCallback()
		return mailpgp.RunKeyPreview(ctx, exe, in)
	}
	st.mail.keyApply = func(ctx context.Context, in mailpgp.KeyApply) (mailpgp.KeyApplyResult, error) {
		exe, err := os.Executable()
		if err != nil {
			return mailpgp.KeyApplyResult{}, err
		}
		in.Passphrase = st.mailPassphraseCallback()
		return mailpgp.RunKeyApply(ctx, exe, in)
	}

	mygo.App.WhenReady(func() {
		mygo.App.OnBeforeQuit(st.handleBeforeQuit)
		mygo.App.OnWillQuit(func(*mygo.QuitEvent) { st.resetMail() })
		mygo.App.OnQuitCanceled(st.handleQuitCanceled)
		if runtime.GOOS == "darwin" {
			if err := mygo.App.Dock.SetIcon(icons.AppIconPNG); err != nil {
				log.Printf("dock icon: %v", err)
			}
		}
		opts := mainWindowOptions(runtime.GOOS)
		opts.Content = ui.View(st.view)
		w := mygo.NewWindow(opts)
		if err := w.SetIcon(icons.AppIconPNG); err != nil {
			log.Printf("window icon: %v", err)
		}
		w.OnClosed(func() {
			st.mu.Lock()
			st.mainClosed = true
			cancel := st.decryptCancel
			st.decryptCancel = nil
			st.textDecryptPass.clear()
			st.fileDecryptPass.clear()
			st.textDec.unlockPass.clear()
			st.fileDec.unlockPass.clear()
			st.showDecryptUnlock = false
			st.mu.Unlock()
			if cancel != nil {
				cancel()
			}
			st.waitDecryptJobs()
			st.resetMail()
			st.closeAboutWindow()
			st.closeNewKeyWindow()
			st.closeImportWindow()
			st.closeAddSubWindow()
			st.closeExpiryWindow()
			st.closeRevokeWindow()
			st.closeKeyserverWindows()
			st.closeIdentityWindow()
			st.closeCertifyWindow()
			st.closeMergeWindow()
		})
		st.mainWin = w
		if st.mail.processor != nil {
			st.mail.platform = newMailPlatform(w)
		}
		st.applyMainMenu()
		st.autoLoadKeyring()
	})
	if err := mygo.App.Run(); err != nil {
		st.resetMail()
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
}

func mustWd() string {
	wd, err := os.Getwd()
	if err != nil {
		wd = ""
	}
	if !startupWorkspaceNeedsHome(wd) {
		return wd
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	return resolveStartupWorkspace(wd, home)
}

// resolveStartupWorkspace picks the portable keyring directory from the
// process working directory and the user home. Callers pass those strings
// in; this function does not read the process environment.
// A normal absolute path is kept. An empty path, ".", or a filesystem root
// (Unix "/" or a Windows volume root such as "C:\", "C:/", or "C:") uses
// home. If that fallback is needed and home is empty, the result is empty.
func resolveStartupWorkspace(wd, home string) string {
	if !startupWorkspaceNeedsHome(wd) {
		return wd
	}
	return home
}

func startupWorkspaceNeedsHome(wd string) bool {
	if wd == "" || wd == "." || wd == "/" {
		return true
	}
	return isWindowsVolumeRoot(wd)
}

// isWindowsVolumeRoot reports paths like "C:\", "C:/", and "C:" using
// characters only. filepath.VolumeName follows the host OS, so a Linux
// test would not see "C:\" as a Windows root.
func isWindowsVolumeRoot(wd string) bool {
	if len(wd) < 2 || wd[1] != ':' || !isASCIILetter(wd[0]) {
		return false
	}
	for i := 2; i < len(wd); i++ {
		if wd[i] != '/' && wd[i] != '\\' {
			return false
		}
	}
	return true
}

func isASCIILetter(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func buildSmokeOutput(appVer, libPath, version string) string {
	lines := []string{
		"status=ok",
		"app_version=" + appVer,
		"library=" + libPath,
		"version=" + version,
		"i18n=ok",
	}
	return strings.Join(lines, "\n") + "\n"
}

func writeSmokeOutput(path, text string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(text), 0o600)
}

func (s *uiState) lang() Lang { return LangByIndex(s.langIdx) }

func (s *uiState) tr(key string) string { return Tr(s.lang(), key) }

func (s *uiState) setLang(l Lang) {
	idx := LangIndex(l)
	if idx == s.langIdx {
		return
	}
	s.langIdx = idx
	if s.langSig != nil && s.langSig.Peek() != idx {
		s.langSig.Set(idx)
	}
	s.langDirty = true
	s.savePreferences()
	s.applyMainMenu()
	if s.mainWin != nil && !s.mainWin.IsDestroyed() {
		s.mainWin.SetTitle(s.tr("title.app"))
	}
	if s.aboutWin != nil && !s.aboutWin.IsDestroyed() {
		s.aboutWin.SetTitle(s.tr("title.about"))
	}
	if s.newKeyWin != nil && !s.newKeyWin.IsDestroyed() {
		s.newKeyWin.SetTitle(s.tr("title.new_key"))
	}
	if s.importWin != nil && !s.importWin.IsDestroyed() {
		s.importWin.SetTitle(s.tr("title.import_text"))
	}
	if s.addSubWin != nil && !s.addSubWin.IsDestroyed() {
		s.addSubWin.SetTitle(s.tr("title.add_subkey"))
	}
	if s.expiryWin != nil && !s.expiryWin.IsDestroyed() {
		s.expiryWin.SetTitle(s.tr("title.subkey_expiry"))
	}
	if s.revokeWin != nil && !s.revokeWin.IsDestroyed() {
		s.revokeWin.SetTitle(s.tr("title.subkey_revoke"))
	}
	if s.ksWin != nil && !s.ksWin.IsDestroyed() {
		s.ksWin.SetTitle(s.tr("title.publish_key"))
	}
	if s.ksSearchWin != nil && !s.ksSearchWin.IsDestroyed() {
		s.ksSearchWin.SetTitle(s.tr("title.search_keyserver"))
	}
	if s.idWin != nil && !s.idWin.IsDestroyed() {
		titleKey := "title.id_check"
		if s.idMode == idModeClear {
			titleKey = "title.id_clear"
		}
		s.idWin.SetTitle(s.tr(titleKey))
	}
	s.invalidateAll()
}

func (s *uiState) selectTab(i int) {
	changed := s.tab != i
	s.tab = i
	if changed {
		s.applyMainMenu()
	}
	// The tab strip stays mounted. tabSig alone swaps the page, so an
	// arrow key still finds the focused tab after this change.
	if s.tabSig != nil && s.tabSig.Peek() != i {
		s.tabSig.Set(i)
	}
	if s.mainWin != nil && !s.mainWin.IsDestroyed() {
		s.mainWin.Focus()
	}
}

func (s *uiState) closeMainWindow() {
	if s.mainWin != nil && !s.mainWin.IsDestroyed() {
		s.mainWin.Close()
	}
}

func (s *uiState) openAboutWindow() {
	if s.aboutWin != nil && !s.aboutWin.IsDestroyed() {
		s.aboutWin.Show()
		s.aboutWin.Focus()
		return
	}
	opts := mygo.WindowOptions{
		Title:           s.tr("title.about"),
		Width:           580,
		Height:          520,
		Modal:           false,
		DisableResize:   true,
		DisableMaximize: true,
		DisableMinimize: true,
		Content:         ui.View(s.viewAboutWindow),
	}
	if s.mainWin != nil && !s.mainWin.IsDestroyed() {
		opts.Parent = s.mainWin
	}
	w := mygo.NewWindow(opts)
	if err := w.SetIcon(icons.AppIconPNG); err != nil {
		log.Printf("about icon: %v", err)
	}
	if runtime.GOOS != "darwin" {
		w.SetMenu(nil)
	}
	w.OnClosed(func() {
		s.aboutWin = nil
		s.invalidateAll()
	})
	s.aboutWin = w
	s.invalidateAll()
}

func (s *uiState) closeAboutWindow() {
	if s.aboutWin != nil && !s.aboutWin.IsDestroyed() {
		s.aboutWin.Close()
	}
	s.invalidateAll()
}

func (s *uiState) invalidateAll() {
	// Invalidate only repaints. bumpUI reruns views that follow structRev.
	s.bumpUI()
	if s.mainWin != nil && !s.mainWin.IsDestroyed() {
		s.mainWin.Invalidate()
	}
	if s.aboutWin != nil && !s.aboutWin.IsDestroyed() {
		s.aboutWin.Invalidate()
	}
	if s.newKeyWin != nil && !s.newKeyWin.IsDestroyed() {
		s.newKeyWin.Invalidate()
	}
	if s.importWin != nil && !s.importWin.IsDestroyed() {
		s.importWin.Invalidate()
	}
	if s.addSubWin != nil && !s.addSubWin.IsDestroyed() {
		s.addSubWin.Invalidate()
	}
	if s.expiryWin != nil && !s.expiryWin.IsDestroyed() {
		s.expiryWin.Invalidate()
	}
	if s.revokeWin != nil && !s.revokeWin.IsDestroyed() {
		s.revokeWin.Invalidate()
	}
	if s.ksWin != nil && !s.ksWin.IsDestroyed() {
		s.ksWin.Invalidate()
	}
	if s.ksSearchWin != nil && !s.ksSearchWin.IsDestroyed() {
		s.ksSearchWin.Invalidate()
	}
	if s.idWin != nil && !s.idWin.IsDestroyed() {
		s.idWin.Invalidate()
	}
	if s.certWin != nil && !s.certWin.IsDestroyed() {
		s.certWin.Invalidate()
	}
	if s.mergeWin != nil && !s.mergeWin.IsDestroyed() {
		s.mergeWin.Invalidate()
	}
}

func (s *uiState) menuTemplate() []*mygo.MenuItem {
	wsItems := []struct {
		key string
		tab int
	}{
		{key: "menu.workspace.keys", tab: 0},
		{key: "menu.workspace.text", tab: 1},
		{key: "menu.workspace.file", tab: 2},
		{key: "menu.workspace.packet", tab: 3},
		{key: "menu.workspace.portable", tab: 4},
	}
	workspaceMenu := make([]*mygo.MenuItem, 0, len(wsItems))
	for _, item := range wsItems {
		tab := item.tab
		workspaceMenu = append(workspaceMenu, &mygo.MenuItem{
			Label:   s.tr(item.key),
			Type:    mygo.MenuItemRadio,
			Checked: s.tab == tab,
			Click: func(*mygo.MenuItem, *mygo.Window) {
				s.selectTab(tab)
			},
		})
	}

	currentLang := s.lang()
	langMenu := []*mygo.MenuItem{
		{Label: "English", Type: mygo.MenuItemRadio, Checked: currentLang == LangEN, Click: func(*mygo.MenuItem, *mygo.Window) { s.setLang(LangEN) }},
		{Label: "中文", Type: mygo.MenuItemRadio, Checked: currentLang == LangZH, Click: func(*mygo.MenuItem, *mygo.Window) { s.setLang(LangZH) }},
		{Label: "日本語", Type: mygo.MenuItemRadio, Checked: currentLang == LangJA, Click: func(*mygo.MenuItem, *mygo.Window) { s.setLang(LangJA) }},
	}

	return []*mygo.MenuItem{
		{
			Label: s.tr("menu.file"),
			Submenu: []*mygo.MenuItem{
				{Label: s.tr("btn.choose_folder"), Click: func(*mygo.MenuItem, *mygo.Window) { s.chooseWorkspace() }},
				{Label: s.tr("btn.open_session"), Click: func(*mygo.MenuItem, *mygo.Window) { s.run("action.open_session", s.openSession) }},
				{Label: s.tr("btn.load_keyring"), Click: func(*mygo.MenuItem, *mygo.Window) { s.run("action.load_keyring", s.loadKeyring) }},
				{Label: s.tr("btn.save_keyring"), Click: func(*mygo.MenuItem, *mygo.Window) { s.run("action.save_keyring", s.saveKeyring) }},
				mygo.Separator(),
				{Label: s.tr("menu.file.quit"), Click: func(*mygo.MenuItem, *mygo.Window) { s.requestQuit() }},
			},
		},
		{
			Label:   s.tr("menu.workspace"),
			Submenu: workspaceMenu,
		},
		{
			Label:   s.tr("menu.language"),
			Submenu: langMenu,
		},
		{
			Label: s.tr("menu.help"),
			Submenu: []*mygo.MenuItem{
				{Label: s.tr("menu.help.user_guide"), Click: func(*mygo.MenuItem, *mygo.Window) { s.openUserGuide("") }},
				{Label: s.tr("menu.help.about"), Click: func(*mygo.MenuItem, *mygo.Window) { s.openAboutWindow() }},
			},
		},
	}
}

func (s *uiState) applyMainMenu() {
	if useIntegratedMenuBar(runtime.GOOS) {
		return
	}
	if s.mainWin == nil || s.mainWin.IsDestroyed() {
		return
	}
	mygo.App.SetMenu(mygo.NewMenu(s.menuTemplateForOS(runtime.GOOS)))
}

// menuTemplateForOS returns the menu bar for goos. macOS gets the standard
// application menu first so Cmd+Q reaches AppKit terminate:. Other systems
// keep the four menus menuTemplate returns; their File → Quit item does
// not bind Cmd+Q.
func (s *uiState) menuTemplateForOS(goos string) []*mygo.MenuItem {
	menus := s.menuTemplate()
	if goos != "darwin" {
		return menus
	}
	app := []*mygo.MenuItem{s.darwinApplicationMenu()}
	return append(app, menus...)
}

// darwinApplicationMenu is the first macOS menu bar menu. About opens this
// app's window rather than RoleAbout, whose native selector is AppKit's
// standard about panel. The Quit item sets RoleQuit and Cmd+Q and leaves
// Click nil: menuItemClicked runs the role before Click, and on darwin the
// role is the terminate: selector, so a Click would quit twice.
func (s *uiState) darwinApplicationMenu() *mygo.MenuItem {
	return &mygo.MenuItem{
		Label: s.tr("title.app"),
		Submenu: []*mygo.MenuItem{
			{Label: s.tr("menu.help.about"), Click: func(*mygo.MenuItem, *mygo.Window) { s.openAboutWindow() }},
			mygo.Separator(),
			// roleSubmenu has no Services case, so the role alone has a nil
			// submenu and darwin never calls setServicesMenu. An empty
			// submenu is what makes AppKit fill Services.
			{Role: mygo.RoleServices, Submenu: []*mygo.MenuItem{}},
			mygo.Separator(),
			{Role: mygo.RoleHide},
			{Role: mygo.RoleHideOthers},
			{Role: mygo.RoleUnhide},
			mygo.Separator(),
			{Label: s.tr("menu.file.quit"), Role: mygo.RoleQuit, Accelerator: "Cmd+Q"},
		},
	}
}

// shouldInterceptQuit reports whether a quit on goos must stop for a
// confirmation dialog. Linux SIGTERM is an OnBeforeQuit that screenshot
// scripts cancel with kill, so only a live macOS main window is asked.
func (s *uiState) shouldInterceptQuit(goos string, sessionEnding bool) bool {
	if sessionEnding || s.quitConfirmed || s.mainClosed || goos != "darwin" {
		return false
	}
	if s.mainWin == nil || s.mainWin.IsDestroyed() {
		return false
	}
	return true
}

func (s *uiState) handleBeforeQuit(e *mygo.QuitEvent) {
	if e == nil || !s.shouldInterceptQuit(runtime.GOOS, e.SessionEnding) {
		s.savePreferences()
		return
	}
	e.PreventDefault()
	s.openQuitConfirm()
}

func (s *uiState) handleQuitCanceled() {
	s.quitConfirmed = false
}

func (s *uiState) openQuitConfirm() {
	s.quitConfirmOpen = true
	s.bumpUI()
	if s.mainWin != nil && !s.mainWin.IsDestroyed() {
		s.mainWin.Show()
		s.mainWin.Focus()
		s.mainWin.Invalidate()
	}
}

// requestQuit is File → Quit on every platform. The macOS application menu
// uses RoleQuit instead, which comes back through handleBeforeQuit.
func (s *uiState) requestQuit() {
	if s.mainWin != nil && !s.mainWin.IsDestroyed() && !s.mainClosed {
		s.openQuitConfirm()
		return
	}
	s.quitConfirmed = true
	mygo.App.Quit()
}

func (s *uiState) confirmQuit() {
	s.quitConfirmOpen = false
	s.quitConfirmed = true
	mygo.App.Quit()
}

func (s *uiState) quitConfirmMessage() string {
	s.mu.Lock()
	busy := s.busy
	s.mu.Unlock()
	if busy {
		return s.tr("dlg.quit_busy_msg")
	}
	return s.tr("dlg.quit_msg")
}

func (s *uiState) view() {
	s.installFrameSync()
	if c := ui.Current(); c != nil {
		s.prefsShown = c.Preferences()
		s.prefsReady = true
	}
	// Headless frames have no window queue. Count them so a classification
	// result waits until this frame returns instead of writing beside it.
	headless := s.mainWin == nil || s.mainWin.IsDestroyed()
	if headless {
		s.mu.Lock()
		s.uiDepth++
		s.mu.Unlock()
		defer s.flushHeadlessFrame()
	}
	s.mountView(func() {
		prepareSurface()
		s.flushPendingToasts()
		var statusBar ui.Element
		shell := ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill)).Children(func() {
			s.viewIntegratedMenuBar()
			ui.Column().Style(style.Padding(windowContentPadding), style.Gap(10), style.Grow(1), style.MinHeight(0)).Children(func() {
				if !useIntegratedMenuBar(runtime.GOOS) {
					ui.Text(s.tr("title.app")).Style(style.FontSize(24), style.FontWeight(style.Bold))
				}
				prevTab := s.tab
				s.viewWorkspaceTabs()
				if s.tab != prevTab {
					s.applyMainMenu()
				}
				// The page follows the tab signal alone. Rebuilding the
				// strip here would drop the focused tab before KeyRight.
				ui.DynamicOn(func() int { return s.tabSig.Get() }, func(tab int) {
					if tab != s.tab {
						s.tab = tab
						s.applyMainMenu()
					}
					s.keysLiveOn = false
					switch tab {
					case 0, 1, 2:
						ui.Column().Style(style.Grow(1), style.MinHeight(0)).Children(func() {
							switch tab {
							case 0:
								s.keysLive = s.viewKeys()
								s.keysLiveOn = true
							case 1:
								s.viewTextStudio()
							case 2:
								s.viewFileWorkbench()
							}
						})
					default:
						ui.ScrollView().Style(style.Grow(1), style.MinHeight(0)).Children(func() {
							if tab == 3 {
								s.viewPackets()
							} else {
								s.viewPortable()
							}
						})
					}
				})
			})
			statusBar = s.viewStatusBar()
		})
		s.updateKeysLayout(shell, s.keysLive, statusBar, windowContentPadding)
		s.viewToastViewport()
		ui.AlertDialog(s.bindBool(&s.quitConfirmOpen), s.tr("dlg.quit_title"), func() string { return s.quitConfirmMessage() },
			ui.AlertButton{Label: s.tr("btn.cancel")},
			ui.AlertButton{Label: s.tr("btn.quit"), Destructive: true, OnClick: s.confirmQuit},
		)
		ui.AlertDialog(s.bindBool(&s.alertOpen), func() string { return s.alertTitle }, func() string { return s.alertMsg },
			ui.AlertButton{Label: s.tr("btn.ok")},
		)
		s.viewDecryptDialogs()
		s.viewMailDialogs()
		if headless && headlessFrameHook != nil {
			headlessFrameHook()
		}
	})
}

func (s *uiState) statusLine() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.tr("state.idle")
	if s.busy {
		state = s.tr("state.busy")
	}
	if s.lastErr != "" {
		return state + " | " + s.lastErr
	}
	status := s.tr(s.statusKey)
	if status == s.statusKey {
		status = s.statusKey
	}
	if s.statusDone {
		status = status + " " + s.tr("state.done")
	}
	return state + " | " + status
}

func (s *uiState) viewPackets() {
	rnpCard().Style(style.Padding(14), style.Gap(8)).Children(func() {
		ui.Form(func() {
			ui.Field(s.tr("label.packet_input_file"), func() {
				s.filePathEditors(&s.packetInput, "dlg.browse_packet", "", "")
			})
			ui.Field(s.tr("label.as_json"), func() {
				ui.Switch(s.bindBool(&s.packetAsJSON), s.tr("toggle.json"))
			})
			ui.Field(s.tr("label.feature_query"), func() {
				ui.TextInput(s.bindStr(&s.featureQuery)).Placeholder(s.tr("placeholder.feature_query"))
			})
		})
		ui.Row().Style(style.Gap(8), style.Padding(8, 0, 8, 0)).Children(func() {
			rnpPrimaryButton(s.tr("btn.dump_packets")).OnClick(func() {
				s.run("action.dump_packets", s.dumpPackets)
			})
			rnpButton(s.tr("btn.query_features")).OnClick(func() {
				s.run("action.query_features", s.queryFeatures)
			})
		})
		ui.Text(s.tr("hint.packet_alg")).Style(style.FontSize(12))
		ui.Text(s.tr("label.packet_output")).Style(style.FontWeight(style.Bold))
		ui.TextArea(s.bindStr(&s.packetOut)).Style(style.Height(220))
		ui.Text(s.tr("label.features")).Style(style.FontWeight(style.Bold), style.Padding(8, 0, 0, 0))
		ui.TextArea(s.bindStr(&s.features)).Style(style.Height(220))
	})
}

func (s *uiState) viewPortable() {
	rnpCard().Style(style.Padding(14), style.Gap(8)).Children(func() {
		ui.Row().Style(style.Justify(style.End)).Children(func() {
			s.pageHelpButton("portable-keyring")
		})
		ui.Form(func() {
			ui.Field(s.tr("label.workspace"), func() { s.workspaceChooser() })
		})
		ui.Row().Style(style.Gap(8), style.Padding(8, 0, 8, 0)).Children(func() {
			rnpPrimaryButton(s.tr("btn.open_load")).OnClick(func() {
				s.run("action.open_load", s.openAndLoad)
			})
			rnpButton(s.tr("btn.save")).OnClick(func() {
				s.run("action.save", s.saveKeyring)
			})
			rnpButton(s.tr("btn.reload_keys")).OnClick(func() {
				s.run("action.list_keys", s.reloadKeys)
			})
		})
		ui.Text(s.tr("note.portable_files")).Style(style.TextColor(style.Palette.TextMuted))
		ui.Text(s.tr("note.portable_pass")).Style(style.TextColor(style.Palette.TextMuted))
	})
}

func (s *uiState) viewAboutWindow() {
	prepareSurface()

	absWS := s.workspace
	if strings.TrimSpace(absWS) != "" {
		if v, err := filepath.Abs(absWS); err == nil {
			absWS = v
		}
	}
	pubPath := filepath.Join(absWS, "pubring.gpg")
	secPath := filepath.Join(absWS, "secring.gpg")
	pubExists := fileExists(pubPath)
	secExists := fileExists(secPath)

	rnpStack := fmt.Sprintf("MyGo (https://github.com/egoist/mygo v1.0.0-beta.4) | purego v0.11.1 | Botan 3.10.0")
	rnpUpstream := fmt.Sprintf("https://github.com/rnpgp/rnp (librnp %s)", s.version)

	ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill), style.Padding(16)).Children(func() {
		rnpCard().Style(style.Width(style.Fill), style.Height(style.Fill), style.Padding(16), style.Gap(12)).Children(func() {
			ui.Row().Style(style.Gap(10), style.Align(style.Center)).Children(func() {
				ui.Text(s.tr("title.about")).Style(style.FontSize(22), style.FontWeight(style.Bold), style.Grow(1))
				rnpButton(s.tr("btn.close")).OnClick(func() {
					s.closeAboutWindow()
				})
			})
			ui.Text(s.tr("about.no_menu_hint")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
			ui.Divider()

			ui.ScrollView().Style(style.Width(style.Fill), style.Height(style.Fill)).Children(func() {
				ui.Column().Style(style.Gap(10)).Children(func() {
					s.aboutField(s.tr("about.app_version"), appVersion)
					s.aboutField(s.tr("about.author"), "r404r (https://github.com/r404r)")
					s.aboutField(s.tr("about.repo_url"), "https://github.com/r404r/RnpArmor")
					s.aboutField(s.tr("about.rnp_upstream"), rnpUpstream)
					s.aboutField(s.tr("about.local_lib_path"), s.libPath)
					s.aboutField(s.tr("about.keyring_dir"), absWS)
					s.aboutField(s.tr("about.pubring_exists"), s.yesNo(pubExists))
					s.aboutField(s.tr("about.secring_exists"), s.yesNo(secExists))
					s.aboutField(s.tr("about.runtime"), rnpStack)
					ui.Text(s.tr("about.explicit_keyring_note")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
				})
			})
		})
	})
}

func (s *uiState) aboutField(label, value string) {
	ui.Field(label, func() {
		ui.TextInput(ui.NewSignal(value)).ReadOnly(true)
	})
}

func (s *uiState) yesNo(v bool) string {
	if v {
		return s.tr("about.yes")
	}
	return s.tr("about.no")
}

type sessionAction func(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error)

type persistMode int

const (
	persistNone persistMode = iota
	persistUpdate
	persistDelete
)

// actionInput is a main-thread snapshot. The worker must not read uiState.
type actionInput struct {
	libPath            string
	passphrase         string
	workspace          string
	selected           string
	keyReq             rnp.KeyGenRequest
	textInput          string
	textOutput         string
	textSigner         string
	textVerifyInput    string
	textVerifyDetached string
	textMode           string
	encRecipients      string
	encPassword        string
	encCipher          string
	encCompress        string
	encSign            bool
	opPassphrase       string
	selectedProtected  bool
	textDecryptInput   string
	fileSrc            string
	fileDst            string
	fileSig            string
	fileDetached       bool
	packetInput        string
	packetAsJSON       bool
	featureQuery       string
	langIdx            int
	importData         []byte
	importFiles        []importFile
	exportPath         string
	exportKind         string
	subReq             rnp.SubkeyGenRequest
	targetFP           string
	expirySeconds      uint32
	revokeCode         string
	revokeReason       string
	ksServer           int
	certReq            rnp.CertifyRequest
	certExportFP       string
	certExportWS       string
	certSigIDs         []string
	certFile           []byte
	certPreview        rnp.CertPreview
	wsGen              uint64
	pickEpoch          uint64
	certWinEpoch       uint64
	// skipRingLoad keeps preview and merge off secring.gpg. skipKeyRefresh
	// keeps a preview from listing keys. keepWritten reports a later key-list
	// failure separately after the action's own write has succeeded.
	skipRingLoad   bool
	skipKeyRefresh bool
	keepWritten    bool
	// loadedPub and loadedSec are the ring digests this action read.
	// Empty means this action did not take a snapshot and must not save.
	loadedPub string
	loadedSec string
}

func (in actionInput) tr(key string) string {
	return Tr(LangByIndex(in.langIdx), key)
}

// actionResult carries UI writes. Pointer-free flags keep unset fields intact.
type actionResult struct {
	persist persistMode
	saved   bool

	hasKeyJSON            bool
	keyJSON               string
	hasTextOutput         bool
	textOutput            string
	hasTextVerifyInput    bool
	textVerifyInput       string
	hasTextVerifyDetached bool
	textVerifyDetached    string
	hasFeatures           bool
	features              string
	hasPacketOut          bool
	packetOut             string
	hasFileOutput         bool
	fileOutput            string
	hasSessionLoaded      bool
	sessionLoaded         bool
	hasForceSelect        bool
	forceSelect           string
	hasCopy               bool
	copyText              string
	copyConcealed         bool
	hasSelectSubkey       bool
	selectSubkey          string
	hasKeyserverArmor     bool
	keyserverArmor        string
	keyserverHost         string
	keyserverLocale       string
	hasCertPreview        bool
	certPreview           rnp.CertPreview
	reloadKeyring         bool
	certSigner            string
	certTarget            string
	certUIDs              []string
	certSigIDs            []string
	// certNoExport is set when a certification was saved but this page
	// cannot name it for export. The save itself still stands.
	certNoExport bool
	// importNote names key files that were skipped while others were saved.
	// It is empty when every selected file was imported or none were.
	importNote string
}

type actionOutcome struct {
	res           actionResult
	keys          []rnp.KeySummary
	keyDisplay    map[string]rnp.KeyDisplayDetails
	selected      string
	haveKeys      bool
	suspendBadges bool
	// workspace is the directory this action started for. A key list or a
	// badge pause applies only when it is still the current workspace.
	workspace    string
	wsGen        uint64
	pickEpoch    uint64
	certWinEpoch uint64
	err          error
	// listErr is a key-list refresh failure after the action's file was
	// already written. It is not an action failure.
	listErr error
}

func (s *uiState) snapshot() actionInput {
	in := actionInput{
		libPath:            s.libPath,
		workspace:          s.workspace,
		selected:           s.selected,
		keyReq:             s.keyReq,
		textInput:          s.textInput,
		textOutput:         s.textOutput,
		textSigner:         s.textSigner,
		textVerifyInput:    s.textVerifyInput,
		textVerifyDetached: s.textVerifyDetached,
		textMode:           s.textMode,
		encRecipients:      s.encRecipients,
		encPassword:        s.encPassword,
		encCipher:          s.encCipher,
		encCompress:        s.encCompress,
		encSign:            s.encSign,
		textDecryptInput:   s.textDecryptInput,
		fileSrc:            s.fileSrc,
		fileDst:            s.fileDst,
		fileSig:            s.fileSig,
		fileDetached:       s.fileDetached,
		packetInput:        s.packetInput,
		packetAsJSON:       s.packetAsJSON,
		featureQuery:       s.featureQuery,
		langIdx:            s.langIdx,
		importData:         s.importBytes,
		importFiles:        s.importFiles,
		exportPath:         s.exportPath,
		exportKind:         s.exportKind,
		subReq:             s.subReq,
		targetFP:           s.targetFP,
		expirySeconds:      s.expirySeconds,
		revokeCode:         s.revokeCode,
		revokeReason:       s.revokeReason,
		ksServer:           s.ksServer,
	}
	if s.pendingEncSet {
		in.encRecipients = s.pendingEncRecipients
		in.encPassword = s.pendingEncPassword
		s.pendingEncSet = false
		s.pendingEncRecipients = ""
		s.pendingEncPassword = ""
	}
	in.selectedProtected = s.selectedSecretProtected()
	in.opPassphrase = s.pendingOpPass
	s.pendingOpPass = ""
	in.certReq = s.certReq
	in.certReq.UserIDs = append([]string(nil), s.certReq.UserIDs...)
	in.certExportFP = s.certExportFP
	in.certExportWS = s.certExportWS
	s.certExportFP = ""
	s.certExportWS = ""
	in.certSigIDs = append([]string(nil), s.certDelivery.sigIDs...)
	in.wsGen = s.wsGen
	in.pickEpoch = s.pickEpoch
	in.certWinEpoch = s.certWinEpoch
	in.certFile = append([]byte(nil), s.certFile...)
	in.certPreview = s.certPreview
	in.certPreview.NewCerts = append([]rnp.IncomingCert(nil), s.certPreview.NewCerts...)
	in.certPreview.Changes = append([]rnp.CertChange(nil), s.certPreview.Changes...)
	s.importBytes = nil
	s.importFiles = nil
	s.exportPath = ""
	s.exportKind = ""
	return in
}

func invalidateWins(mainWin, aboutWin *mygo.Window) {
	if mainWin != nil && !mainWin.IsDestroyed() {
		mainWin.Invalidate()
	}
	if aboutWin != nil && !aboutWin.IsDestroyed() {
		aboutWin.Invalidate()
	}
}

func (s *uiState) run(title string, fn sessionAction) {
	s.startRun(title, fn, false)
}

func (s *uiState) runSilent(title string, fn sessionAction) {
	s.startRun(title, fn, true)
}

func (s *uiState) startRun(title string, fn sessionAction, silent bool) {
	s.mu.Lock()
	if s.busy {
		s.pendingEncSet = false
		s.pendingEncRecipients = ""
		s.pendingEncPassword = ""
		s.pendingOpPass = ""
		wipeBytes(s.importBytes)
		s.importBytes = nil
		wipeImportFiles(s.importFiles)
		s.importFiles = nil
		s.mu.Unlock()
		return
	}
	in := s.snapshot()
	switch title {
	case "action.preview_certs":
		in.skipRingLoad = true
		in.skipKeyRefresh = true
	case "action.merge_certs":
		in.skipRingLoad = true
	case "action.export_certified_public":
		in.keepWritten = true
	}
	boundGen := in.wsGen
	boundPick := in.pickEpoch
	boundEpoch := in.certWinEpoch
	mainWin := s.mainWin
	aboutWin := s.aboutWin
	headless := mainWin == nil || mainWin.IsDestroyed()
	s.busy = true
	s.statusKey = title
	s.statusDone = false
	s.lastErr = ""
	s.mu.Unlock()
	// Busy is visible before the worker starts. Invalidate only repaints;
	// bumpUI reruns the views that show the status.
	s.bumpUI()
	invalidateWins(mainWin, aboutWin)

	var done chan struct{}
	if headless {
		done = make(chan struct{})
	}
	go func() {
		if done != nil {
			defer close(done)
		}
		out := performAction(in, fn)
		out.wsGen = boundGen
		out.pickEpoch = boundPick
		out.certWinEpoch = boundEpoch
		if out.err == nil {
			if cerr := deliverClipboard(&out.res); cerr != nil {
				out.err = cerr
			}
		} else {
			out.res.hasCopy = false
			out.res.copyText = ""
		}
		s.applyUI(func() {
			s.applyResult(title, out)
			s.noteActionFeedback(title, out, silent)
			if out.err == nil && title == "action.load_keyring" {
				s.applyDemoScene()
			}
		})
	}()
	if done != nil {
		<-done
	}
}

func (s *uiState) endDecryptJob() {
	s.mu.Lock()
	if s.decryptLive > 0 {
		s.decryptLive--
	}
	s.mu.Unlock()
}

// waitDecryptJobs waits until an in-flight decrypt has finished its
// stage, without holding s.mu. The worker signals before it asks the
// UI thread to apply the result, so this wait does not deadlock close.
func (s *uiState) waitDecryptJobs() {
	for {
		s.mu.Lock()
		n := s.decryptLive
		s.mu.Unlock()
		if n == 0 {
			return
		}
		// A stuck library call holds quit. The stage must finish or be
		// removed before the process leaves this wait. Do not hold s.mu.
		time.Sleep(20 * time.Millisecond)
	}
}

// applyUI writes UI state on the main thread when a window exists.
// Headless tests run fn under s.mu and wait in run. Never call Update
// or Invalidate while holding s.mu: the UI thread also locks it.
func (s *uiState) applyUI(fn func()) {
	s.mu.Lock()
	win := s.mainWin
	useMain := win != nil && !win.IsDestroyed()
	s.mu.Unlock()
	if useMain {
		win.Update(func() {
			s.mu.Lock()
			fn()
			about := s.aboutWin
			newW := s.newKeyWin
			imp := s.importWin
			addW := s.addSubWin
			expW := s.expiryWin
			revW := s.revokeWin
			ksW := s.ksWin
			ksSearch := s.ksSearchWin
			certW := s.certWin
			mergeW := s.mergeWin
			closeNew := s.pendingCloseNew
			closeImp := s.pendingCloseImport
			closeAdd := s.pendingCloseAddSub
			closeExp := s.pendingCloseExpiry
			closeRev := s.pendingCloseRevoke
			closeCert := s.pendingCloseCert
			closeMerge := s.pendingCloseMerge
			openAbout := s.demoOpenAbout
			openMerge := s.pendingOpenMerge
			s.pendingCloseNew = false
			s.pendingCloseImport = false
			s.pendingCloseAddSub = false
			s.pendingCloseExpiry = false
			s.pendingCloseRevoke = false
			s.pendingCloseCert = false
			s.pendingCloseMerge = false
			s.pendingOpenMerge = false
			s.demoOpenAbout = false
			s.mu.Unlock()
			s.bumpUI()
			if about != nil && !about.IsDestroyed() {
				about.Invalidate()
			}
			if newW != nil && !newW.IsDestroyed() {
				newW.Invalidate()
			}
			if imp != nil && !imp.IsDestroyed() {
				imp.Invalidate()
			}
			if addW != nil && !addW.IsDestroyed() {
				addW.Invalidate()
			}
			if expW != nil && !expW.IsDestroyed() {
				expW.Invalidate()
			}
			if revW != nil && !revW.IsDestroyed() {
				revW.Invalidate()
			}
			if ksW != nil && !ksW.IsDestroyed() {
				ksW.Invalidate()
			}
			if ksSearch != nil && !ksSearch.IsDestroyed() {
				ksSearch.Invalidate()
			}
			if certW != nil && !certW.IsDestroyed() {
				certW.Invalidate()
			}
			if mergeW != nil && !mergeW.IsDestroyed() {
				mergeW.Invalidate()
			}
			if closeNew && newW != nil && !newW.IsDestroyed() {
				newW.Close()
			}
			if closeImp && imp != nil && !imp.IsDestroyed() {
				imp.Close()
			}
			if closeAdd && addW != nil && !addW.IsDestroyed() {
				addW.Close()
			}
			if closeExp && expW != nil && !expW.IsDestroyed() {
				expW.Close()
			}
			if closeRev && revW != nil && !revW.IsDestroyed() {
				revW.Close()
			}
			if closeCert && certW != nil && !certW.IsDestroyed() {
				certW.Close()
			}
			if closeMerge && mergeW != nil && !mergeW.IsDestroyed() {
				mergeW.Close()
			}
			if openAbout {
				s.openAboutWindow()
			}
			if openMerge {
				s.openMergeWindow()
			}
		})
		return
	}
	s.mu.Lock()
	fn()
	s.pendingCloseNew = false
	s.pendingCloseImport = false
	s.pendingCloseAddSub = false
	s.pendingCloseExpiry = false
	s.pendingCloseRevoke = false
	s.pendingCloseCert = false
	s.pendingCloseMerge = false
	s.pendingOpenMerge = false
	s.mu.Unlock()
}

func (s *uiState) applyResult(title string, out actionOutcome) {
	res := out.res
	if res.hasKeyJSON {
		s.keyJSON = res.keyJSON
	}
	if res.hasTextOutput {
		s.textOutput = res.textOutput
	}
	if res.hasTextVerifyInput {
		s.textVerifyInput = res.textVerifyInput
	}
	if res.hasTextVerifyDetached {
		s.textVerifyDetached = res.textVerifyDetached
	}
	if res.hasFeatures {
		s.features = res.features
	}
	if res.hasPacketOut {
		s.packetOut = res.packetOut
	}
	if res.hasFileOutput {
		s.fileOutput = res.fileOutput
	}
	if sameWorkspace(s.workspace, out.workspace) && out.haveKeys {
		s.badgesSuspended = false
		kept := s.selected
		s.keys = out.keys
		s.keyDisplay = out.keyDisplay
		if s.wsGen == out.wsGen {
			s.mailKeys = out.keys
		}
		if res.hasForceSelect {
			s.selected = res.forceSelect
		} else {
			stillThere := false
			for i := range out.keys {
				if kept != "" && out.keys[i].Fingerprint == kept {
					stillThere = true
					break
				}
			}
			if stillThere {
				s.selected = kept
			} else {
				s.selected = out.selected
			}
		}
		if res.hasSelectSubkey {
			s.selectedSubkey = res.selectSubkey
		} else if s.selectedSubkey != "" && !subkeyStillPresent(s.keys, s.selected, s.selectedSubkey) {
			s.selectedSubkey = ""
		}
	}
	if sameWorkspace(s.workspace, out.workspace) && out.suspendBadges {
		s.badgesSuspended = true
		if s.wsGen == out.wsGen {
			s.mailKeys = nil
		}
	}
	if res.hasSessionLoaded {
		s.sessionLoaded = res.sessionLoaded
	}
	s.busy = false
	s.statusKey = title
	if out.err != nil {
		s.lastErr = s.tr(title) + ": " + s.safeNotice(out.err.Error())
		s.statusDone = false
		s.closeImportOnSuccess = false
		if title == "action.generate_key" {
			s.newKeyErr = s.lastErr
		}
		if title == "action.import_keys" {
			s.importErr = s.lastErr
		}
		if title == "action.add_subkey" {
			s.subErr = s.lastErr
		}
		if title == "action.set_key_expiry" {
			s.expiryErr = s.lastErr
		}
		if title == "action.revoke_key" {
			s.revokeErr = s.lastErr
		}
		if title == "action.publish_key" {
			s.ksBusy = false
			s.ksErr = s.explainKS(out.err)
		}
		if title == "action.merge_certs" && res.saved && out.suspendBadges && s.mergeActionCurrent(out) {
			s.lastErr = ""
			s.statusDone = true
			s.certMerging = false
			s.certMergeBlocked = true
			s.certMergeErr = s.tr("hint.cert_merged_list")
			s.wipeCertBytes()
			return
		}
		if title == "action.certify_uids" && out.suspendBadges && res.persist == persistUpdate && s.certActionCurrent(out) {
			s.noteCertWritten(out.workspace, false, res.certSigner, res.certTarget, res.certUIDs, res.certSigIDs, false)
			s.certErr = ""
			s.lastErr = ""
			s.statusDone = true
			return
		}
		if title == "action.certify_uids" {
			if s.certActionCurrent(out) {
				s.certErr = s.lastErr
				s.clearCertDelivery()
			} else {
				s.lastErr = ""
			}
		}
		if title == "action.export_certified_public" {
			if s.certActionCurrent(out) {
				s.certErr = s.lastErr
			} else {
				s.lastErr = ""
			}
		}
		if title == "action.preview_certs" {
			s.wipeCertFile()
			if !s.previewActionCurrent(out) {
				s.lastErr = ""
			}
		}
		if title == "action.merge_certs" {
			s.certMerging = false
			if s.mergeActionCurrent(out) {
				s.certMergeBlocked = false
				s.certMergeErr = s.lastErr
			} else {
				s.lastErr = ""
			}
		}
		return
	}
	s.lastErr = ""
	s.statusDone = true
	if res.hasForceSelect && res.forceSelect != "" {
		s.pendingCloseNew = true
		s.newKeyErr = ""
	}
	if s.closeImportOnSuccess && title == "action.import_keys" {
		s.pendingCloseImport = true
		s.closeImportOnSuccess = false
		s.importText = ""
		s.importErr = ""
	}
	if title == "action.add_subkey" {
		s.pendingCloseAddSub = true
		s.resetAddSubPassUI()
	}
	if title == "action.set_key_expiry" {
		s.pendingCloseExpiry = true
		s.resetExpiryPassUI()
	}
	if title == "action.revoke_key" {
		s.pendingCloseRevoke = true
		s.resetRevokePassUI()
	}
	if title == "action.certify_uids" && s.certActionCurrent(out) {
		s.noteCertWritten(out.workspace, true, res.certSigner, res.certTarget, res.certUIDs, res.certSigIDs, res.certNoExport)
		s.resetCertPassUI()
		s.certPass = ""
		s.certChecked = false
	}
	if title == "action.export_certified_public" && s.certActionCurrent(out) {
		s.certExportNote = s.tr("hint.cert_exported")
		s.certErr = ""
		if out.listErr != nil {
			s.lastErr = s.tr("hint.cert_export_list")
			s.badgesSuspended = true
		}
	}
	if res.hasCertPreview {
		if s.previewActionCurrent(out) {
			s.certPreview = res.certPreview
			s.certBoundGen = s.wsGen
			s.certMergeErr = ""
			s.certMergeBlocked = false
			s.certMerging = false
			s.pendingOpenMerge = true
		} else {
			s.wipeCertFile()
		}
	}
	if title == "action.merge_certs" {
		s.certMerging = false
		if s.mergeActionCurrent(out) {
			s.pendingCloseMerge = true
			s.wipeCertFile()
		}
	}
	if title == "action.publish_key" && res.hasKeyserverArmor {
		armor := res.keyserverArmor
		host := res.keyserverHost
		locale := res.keyserverLocale
		res.keyserverArmor = ""
		s.uploadPublishedArmor(host, locale, armor)
	}
}

func subkeyStillPresent(keys []rnp.KeySummary, primary, sub string) bool {
	if sub == "" {
		return false
	}
	for _, k := range keys {
		if k.Fingerprint != primary {
			continue
		}
		for _, sk := range k.Subkeys {
			if sk.Fingerprint == sub {
				return true
			}
		}
	}
	return false
}

func performAction(in actionInput, fn sessionAction) actionOutcome {
	pass := []byte(effectiveSessionPassphrase(in))
	defer func() {
		for i := range pass {
			pass[i] = 0
		}
		wipeBytes(in.importData)
		wipeImportFiles(in.importFiles)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	ws := strings.TrimSpace(in.workspace)
	if ws != "" {
		if abs, aerr := normalizeWorkspace(ws); aerr == nil {
			ws = abs
		}
	}
	// Every exit, including Open and LoadFrom, carries the workspace and
	// generations captured for this call. startRun stamps the same values
	// again after the worker returns.
	stamp := func(out actionOutcome) actionOutcome {
		out.workspace = ws
		out.wsGen = in.wsGen
		out.pickEpoch = in.pickEpoch
		out.certWinEpoch = in.certWinEpoch
		return out
	}
	fail := func(res actionResult, err error) actionOutcome {
		return stamp(actionOutcome{res: res, selected: in.selected, err: err})
	}

	var (
		sess *rnp.Session
		err  error
	)
	if len(pass) == 0 {
		sess, err = rnp.OpenOptionalPass(in.libPath, nil)
	} else {
		sess, err = rnp.Open(in.libPath, pass)
	}
	if err != nil {
		return fail(actionResult{}, err)
	}
	defer sess.Close()

	// Load when either keyring file exists. A public-only directory has
	// pubring.gpg and no secring.gpg. An empty directory is not imported.
	// Preview and merge skip this load so a bad secring.gpg cannot block
	// a public-only review. The list refresh after a merge still loads it.
	if ws != "" && !in.skipRingLoad {
		if hasKeyringFiles(ws) {
			lerr := rnp.WithMergeLock(ws, func() error {
				pubSHA, secSHA, derr := rnp.WorkspaceRingDigest(ws)
				if derr != nil {
					return derr
				}
				if err := sess.LoadFrom(ctx, ws); err != nil {
					return err
				}
				in.loadedPub, in.loadedSec = pubSHA, secSHA
				return nil
			})
			if lerr != nil {
				return fail(actionResult{}, lerr)
			}
		} else {
			in.loadedPub, in.loadedSec = rnp.RingAbsent, rnp.RingAbsent
		}
	}

	// Session methods already call Do. sess.Go would lock Session.mu twice and deadlock.
	res, err := fn(sess, ctx, in)
	if err != nil {
		return fail(res, err)
	}
	if ws != "" && res.persist != persistNone {
		if perr := persistToWorkspace(sess, ctx, ws, res.persist == persistDelete, in.loadedPub, in.loadedSec); perr != nil {
			return fail(res, perr)
		}
		res.hasSessionLoaded = true
		res.sessionLoaded = true
	}
	if res.saved {
		res.hasSessionLoaded = true
		res.sessionLoaded = true
	}
	if in.skipKeyRefresh {
		return stamp(actionOutcome{res: res, selected: in.selected})
	}
	var out actionOutcome
	if keyRefreshHook != nil {
		keys, selected, kerr := keyRefreshHook(ctx)
		out = finishKeyRefresh(res, ws, keys, selected, in.selected, kerr)
	} else if res.reloadKeyring && strings.TrimSpace(ws) != "" {
		var fresh *rnp.Session
		var ferr error
		if len(pass) == 0 {
			fresh, ferr = rnp.OpenOptionalPass(in.libPath, nil)
		} else {
			fresh, ferr = rnp.Open(in.libPath, pass)
		}
		if ferr != nil {
			out = finishKeyRefresh(res, ws, nil, "", in.selected, ferr)
		} else if lerr := fresh.LoadFrom(ctx, ws); lerr != nil {
			fresh.Close()
			out = finishKeyRefresh(res, ws, nil, "", in.selected, lerr)
		} else {
			out = refreshKeyList(fresh, ctx, res, ws, in.selected)
			fresh.Close()
		}
	} else {
		out = refreshKeyList(sess, ctx, res, ws, in.selected)
	}
	if in.keepWritten && out.err != nil {
		out.listErr = out.err
		out.err = nil
		out.suspendBadges = true
	}
	return stamp(out)
}

// keyRefreshHook, when non-nil, replaces the key-list refresh. Production
// leaves it nil. A test sets it to fail the refresh after a write that
// already succeeded.
var keyRefreshHook func(ctx context.Context) ([]rnp.KeySummary, string, error)

// finishKeyRefresh keeps the caller's key list when the refresh fails.
// A failure after a successful workspace save pauses certification badges
// so a stale list cannot keep another workspace's badges. Any other failure
// leaves an existing pause as it is. A successful refresh clears it only
// when applyResult still sees this same workspace.
func finishKeyRefresh(res actionResult, ws string, keys []rnp.KeySummary, selected, fallback string, kerr error) actionOutcome {
	if kerr != nil {
		out := actionOutcome{res: res, selected: fallback, err: kerr, workspace: ws}
		if strings.TrimSpace(ws) != "" && (res.persist != persistNone || res.saved) {
			out.suspendBadges = true
		}
		return out
	}
	return actionOutcome{res: res, keys: keys, selected: selected, haveKeys: true, workspace: ws}
}

func sameWorkspace(current, result string) bool {
	return strings.TrimSpace(current) == strings.TrimSpace(result)
}

func (s *uiState) certActionCurrent(out actionOutcome) bool {
	return !s.mainClosed && s.wsGen == out.wsGen && s.certWinEpoch == out.certWinEpoch && sameWorkspace(s.workspace, out.workspace)
}

func (s *uiState) previewActionCurrent(out actionOutcome) bool {
	return !s.mainClosed && s.wsGen == out.wsGen && s.pickEpoch == out.pickEpoch && sameWorkspace(s.workspace, out.workspace)
}

func (s *uiState) mergeActionCurrent(out actionOutcome) bool {
	return !s.mainClosed && s.wsGen == out.wsGen && sameWorkspace(s.workspace, out.workspace)
}

// adoptWorkspace makes dir the current workspace. A busy UI rejects the
// change, so a dropped action cannot clear a pause or publish another
// directory. A real path change pauses certification badges before the
// refresh returns. The same path does not pause.
func (s *uiState) adoptWorkspace(dir string) bool {
	s.mu.Lock()
	dir = strings.TrimSpace(dir)
	if dir == "" || s.busy {
		s.mu.Unlock()
		return false
	}
	changed := s.workspace != dir
	if changed {
		s.workspace = dir
		s.keys = nil
		s.keyDisplay = nil
		s.mailKeys = nil
		s.badgesSuspended = true
		s.wsGen++
		s.pickEpoch++
		s.wipeCertFile()
		s.pendingCloseMerge = true
	}
	s.mu.Unlock()
	if changed {
		s.invalidateDecrypt(false)
		s.invalidateDecrypt(true)
		s.resetMail()
		// Close after releasing the lock. The window's OnClosed takes it too.
		s.dispatchPendingMergeClose()
	}
	return true
}

// dispatchPendingMergeClose closes the certification preview outside s.mu.
// The same flag is consumed by applyUI when a worker asked for the close.
func (s *uiState) dispatchPendingMergeClose() {
	s.mu.Lock()
	mergeW := s.mergeWin
	closeMerge := s.pendingCloseMerge
	if closeMerge {
		s.pendingCloseMerge = false
	}
	s.mu.Unlock()
	if closeMerge && mergeW != nil && !mergeW.IsDestroyed() {
		mergeW.Close()
	}
}

func (s *uiState) openSession(sess *rnp.Session, ctx context.Context, _ actionInput) (actionResult, error) {
	_, err := sess.Version(ctx)
	return actionResult{}, err
}

func (s *uiState) generateKey(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	sum, err := sess.GenerateKeyWithSpec(ctx, in.keyReq)
	if err != nil {
		return actionResult{}, err
	}
	res := actionResult{persist: persistUpdate}
	if sum.Fingerprint != "" {
		res.hasForceSelect = true
		res.forceSelect = sum.Fingerprint
	}
	return res, nil
}

func (s *uiState) reloadKeys(_ *rnp.Session, _ context.Context, _ actionInput) (actionResult, error) {
	// Key list refresh happens in performAction after a successful call.
	return actionResult{}, nil
}

func (s *uiState) saveKeyring(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	if strings.TrimSpace(in.workspace) == "" {
		return actionResult{}, fmt.Errorf("%s", in.tr("err.workspace_empty"))
	}
	if err := commitKeyring(sess, ctx, in.workspace, false, in.loadedPub, in.loadedSec); err != nil {
		return actionResult{}, err
	}
	return actionResult{saved: true}, nil
}

func (s *uiState) loadKeyring(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	ws, err := normalizeWorkspace(in.workspace)
	if err != nil {
		if strings.TrimSpace(in.workspace) == "" {
			return actionResult{}, fmt.Errorf("%s", in.tr("err.workspace_empty"))
		}
		return actionResult{}, err
	}
	if err := sess.LoadFrom(ctx, ws); err != nil {
		return actionResult{}, err
	}
	return fillDemoPackets(sess, ctx, ws), nil
}

func (s *uiState) openAndLoad(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	ws, err := normalizeWorkspace(in.workspace)
	if err != nil {
		if strings.TrimSpace(in.workspace) == "" {
			return actionResult{}, fmt.Errorf("%s", in.tr("err.workspace_empty"))
		}
		return actionResult{}, err
	}
	if err := sess.LoadFrom(ctx, ws); err != nil {
		return actionResult{}, err
	}
	return actionResult{hasSessionLoaded: true, sessionLoaded: true}, nil
}

func (s *uiState) loadKeyJSON(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	if strings.TrimSpace(in.selected) == "" {
		return actionResult{}, fmt.Errorf("%s", in.tr("err.no_key_selected"))
	}
	v, err := sess.KeyToJSON(ctx, in.selected)
	if err != nil {
		return actionResult{}, err
	}
	return actionResult{hasKeyJSON: true, keyJSON: v}, nil
}

func (s *uiState) exportPublic(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	return exportSelected(sess, ctx, in, false)
}

func (s *uiState) exportSecret(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	return exportSelected(sess, ctx, in, true)
}

func exportSelected(sess *rnp.Session, ctx context.Context, in actionInput, secret bool) (actionResult, error) {
	if strings.TrimSpace(in.selected) == "" {
		return actionResult{}, fmt.Errorf("%s", in.tr("err.no_key_selected"))
	}
	if secret {
		if err := blockedWithoutPass(in.selectedProtected, in.opPassphrase, in.tr("err.pass_empty")); err != nil {
			return actionResult{}, err
		}
	}
	v, err := sess.ExportKey(ctx, in.selected, secret)
	if err != nil {
		return actionResult{}, err
	}
	return actionResult{hasKeyJSON: true, keyJSON: v}, nil
}

func (s *uiState) deleteKey(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	if strings.TrimSpace(in.selected) == "" {
		return actionResult{}, fmt.Errorf("%s", in.tr("err.no_key_selected"))
	}
	if err := sess.DeleteKey(ctx, in.selected); err != nil {
		return actionResult{}, err
	}
	return actionResult{persist: persistDelete}, nil
}

func (s *uiState) encryptText(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	opts := rnp.EncryptOptions{
		RecipientFprints: recipientFingerprints(in),
		Password:         in.encPassword,
		SignerFprint:     pickSigner(in.encSign, in.textSigner, in.selected),
		Cipher:           in.encCipher,
		Compression:      in.encCompress,
		Armor:            true,
	}
	v, err := sess.EncryptText(ctx, in.textInput, opts)
	if err != nil {
		return actionResult{}, err
	}
	return actionResult{hasTextOutput: true, textOutput: v, hasTextVerifyInput: true, textVerifyInput: v}, nil
}

func (s *uiState) decryptText(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	body := resolveDecryptInput(in.textDecryptInput, in.textInput, in.textVerifyInput, in.textOutput)
	v, err := sess.DecryptText(ctx, body)
	if err != nil {
		return actionResult{}, err
	}
	return actionResult{hasTextOutput: true, textOutput: v.Plaintext}, nil
}

func (s *uiState) signText(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	signer := strings.TrimSpace(in.textSigner)
	if signer == "" {
		signer = strings.TrimSpace(in.selected)
	}
	v, err := sess.SignText(ctx, in.textInput, signer, rnp.SignMode(in.textMode), "SHA256")
	if err != nil {
		return actionResult{}, err
	}
	res := actionResult{hasTextOutput: true, textOutput: v, hasTextVerifyInput: true}
	if in.textMode == string(rnp.SignModeDetached) {
		res.textVerifyInput = in.textInput
		res.hasTextVerifyDetached = true
		res.textVerifyDetached = v
	} else {
		res.textVerifyInput = v
		res.hasTextVerifyDetached = true
		res.textVerifyDetached = ""
	}
	return res, nil
}

func (s *uiState) verifyText(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	msg, detached := resolveVerifyInput(in.textVerifyInput, in.textInput, in.textOutput, in.textVerifyDetached)
	v, err := sess.VerifyText(ctx, msg, detached)
	if err != nil {
		return actionResult{}, err
	}
	return actionResult{hasTextOutput: true, textOutput: formatVerify(in, v)}, nil
}

func (s *uiState) encryptFile(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	opts := rnp.EncryptOptions{
		RecipientFprints: recipientFingerprints(in),
		Password:         in.encPassword,
		SignerFprint:     pickSigner(in.encSign, in.textSigner, in.selected),
		Cipher:           in.encCipher,
		Compression:      in.encCompress,
		Armor:            strings.HasSuffix(strings.ToLower(in.fileDst), ".asc"),
	}
	if err := sess.EncryptFileWithOpts(ctx, in.fileSrc, in.fileDst, opts); err != nil {
		return actionResult{}, err
	}
	return actionResult{hasFileOutput: true, fileOutput: in.tr("status.file_done") + "\n" + in.fileDst}, nil
}

func (s *uiState) decryptFile(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	if err := sess.DecryptFile(ctx, in.fileSrc, in.fileDst); err != nil {
		return actionResult{}, err
	}
	return actionResult{hasFileOutput: true, fileOutput: in.tr("status.file_done") + "\n" + in.fileDst}, nil
}

func (s *uiState) signFile(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	signer := strings.TrimSpace(in.textSigner)
	if signer == "" {
		signer = strings.TrimSpace(in.selected)
	}
	mode := rnp.SignMode(in.textMode)
	if mode == "" {
		mode = rnp.SignModeDetached
	}
	if err := sess.SignFileWithOpts(ctx, in.fileSrc, in.fileSig, signer, mode, true, "SHA256"); err != nil {
		return actionResult{}, err
	}
	return actionResult{hasFileOutput: true, fileOutput: in.tr("status.file_done") + "\n" + in.fileSig}, nil
}

func (s *uiState) verifyFile(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	v, err := sess.VerifyFileWithOpts(ctx, in.fileSrc, in.fileSig, in.fileDetached)
	if err != nil {
		return actionResult{}, err
	}
	return actionResult{hasFileOutput: true, fileOutput: formatVerify(in, v)}, nil
}

func (s *uiState) dumpPackets(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	b, err := os.ReadFile(in.packetInput)
	if err != nil {
		return actionResult{}, err
	}
	v, err := sess.DumpPackets(ctx, b, in.packetAsJSON)
	if err != nil {
		return actionResult{}, err
	}
	return actionResult{hasPacketOut: true, packetOut: v}, nil
}

func (s *uiState) queryFeatures(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	v, err := sess.SupportedFeatures(ctx, in.featureQuery)
	if err != nil {
		return actionResult{}, err
	}
	return actionResult{hasFeatures: true, features: v}, nil
}

func formatVerify(in actionInput, v rnp.VerifyResult) string {
	mathBadge := in.tr("verify.math_invalid")
	if v.MathValid {
		mathBadge = in.tr("verify.math_valid")
	} else if v.Status == 0x12000005 {
		mathBadge = in.tr("verify.key_missing")
	}
	identityBadge := in.tr("verify.identity_unverified")
	if v.IdentityTrusted {
		identityBadge = in.tr("verify.identity_trusted")
	}
	return fmt.Sprintf("%s %s\n%s=%d\n%s=%s\n%s=%s\n%s=%s\n%s=%d\n%s=%d",
		mathBadge,
		identityBadge,
		in.tr("verify.status"), v.Status,
		in.tr("verify.keyid"), v.SignerKeyID,
		in.tr("verify.fingerprint"), v.SignerFingerprint,
		in.tr("verify.hash"), v.HashAlg,
		in.tr("verify.created"), v.CreatedUnix,
		in.tr("verify.expires"), v.ExpiresUnix,
	)
}

// recipientFingerprints is the explicit recipient list only.
// An empty list does not fall back to the selected key.
func recipientFingerprints(in actionInput) []string {
	return splitCSV(in.encRecipients)
}

// resolveDecryptInput picks the armored message the user can actually see.
// The decrypt box wins, then a pasted ciphertext in the shared input,
// then the hidden verify buffer.
func resolveDecryptInput(decryptBox, textInput, textVerifyInput, textOutput string) string {
	if strings.Contains(decryptBox, "-----BEGIN PGP MESSAGE-----") {
		return decryptBox
	}
	if strings.Contains(textInput, "-----BEGIN PGP MESSAGE-----") {
		return textInput
	}
	if strings.TrimSpace(textVerifyInput) != "" {
		return textVerifyInput
	}
	if strings.Contains(textOutput, "-----BEGIN PGP MESSAGE-----") {
		return textOutput
	}
	return textInput
}

// resolveVerifyInput returns the signed message and the detached signature.
// A non-empty detached signature keeps detached mode. Otherwise an armored
// blob in the visible input, the verify buffer, or the output is used.
func resolveVerifyInput(textInput, textVerifyInput, textOutput, detachedSig string) (string, string) {
	if strings.TrimSpace(detachedSig) != "" {
		// The visible original is this request. A blank field does not
		// reuse another buffer that happens to still hold old text.
		return textInput, detachedSig
	}
	if strings.Contains(textInput, "-----BEGIN PGP ") {
		return textInput, ""
	}
	if strings.TrimSpace(textVerifyInput) != "" {
		return textVerifyInput, ""
	}
	if strings.Contains(textOutput, "-----BEGIN PGP ") {
		return textOutput, ""
	}
	return textInput, ""
}

func splitCSV(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func pickSigner(on bool, explicit, selected string) string {
	if !on {
		return ""
	}
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit)
	}
	return strings.TrimSpace(selected)
}

func normalizeWorkspace(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", fmt.Errorf("workspace is empty")
	}
	if filepath.IsAbs(v) {
		return v, nil
	}
	abs, err := filepath.Abs(v)
	if err != nil {
		return "", err
	}
	return abs, nil
}

func hasKeyringFiles(dir string) bool {
	if dir == "" || !filepath.IsAbs(dir) {
		return false
	}
	if fileExists(filepath.Join(dir, "pubring.gpg")) {
		return true
	}
	return fileExists(filepath.Join(dir, "secring.gpg"))
}

func (s *uiState) autoLoadKeyring() {
	abs, err := normalizeWorkspace(s.workspace)
	if err != nil || !hasKeyringFiles(abs) {
		return
	}
	if !s.adoptWorkspace(abs) {
		return
	}
	s.runSilent("action.load_keyring", s.loadKeyring)
}

func fileExists(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}

func refreshKeyList(sess *rnp.Session, ctx context.Context, res actionResult, workspace, selected string) actionOutcome {
	keys, display, err := sess.ListKeysForDisplay(ctx)
	out := finishKeyRefresh(res, workspace, keys, selected, selected, err)
	if !out.haveKeys {
		return out
	}
	out.keyDisplay = display
	for _, key := range keys {
		if key.Fingerprint == selected {
			return out
		}
	}
	out.selected = defaultSelectedKey(keys)
	return out
}

// defaultSelectedKey prefers a primary secret key (CanCertify && HasSecret) so
// signing, exporting, and deleting default to the primary keypair rather than a
// subkey when librnp enumerates keys in arbitrary order.
func defaultSelectedKey(keys []rnp.KeySummary) string {
	for i := range keys {
		if keys[i].CanCertify && keys[i].HasSecret {
			return keys[i].Fingerprint
		}
	}
	for i := range keys {
		if keys[i].CanCertify {
			return keys[i].Fingerprint
		}
	}
	if len(keys) > 0 {
		return keys[0].Fingerprint
	}
	return ""
}

func persistToWorkspace(sess *rnp.Session, ctx context.Context, ws string, deleteEmpty bool, pubSHA, secSHA string) error {
	if strings.TrimSpace(ws) == "" {
		return nil
	}
	return commitKeyring(sess, ctx, ws, deleteEmpty, pubSHA, secSHA)
}

// commitKeyring publishes the session only when the workspace rings still
// match the digests read for this operation. The check and the write share
// the workspace lock. deleteEmpty removes both rings when the session is empty.
// An explicit save of an empty session returns ErrNoKey and leaves the files.
func commitKeyring(sess *rnp.Session, ctx context.Context, ws string, deleteEmpty bool, pubSHA, secSHA string) error {
	abs, err := normalizeWorkspace(ws)
	if err != nil {
		return err
	}
	return sess.PublishLoaded(ctx, abs, pubSHA, secSHA, deleteEmpty)
}

func removeKeyringFile(path string) error {
	err := os.Remove(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func init() {
	log.SetFlags(0)
}
