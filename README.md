# RnpArmor

English | [简体中文](README.zh-CN.md)

<p><img src="assets/icons/rnparmor-256.png" alt="RnpArmor icon" width="88" height="88" /></p>

RnpArmor is a MyGo-native OpenPGP GUI powered by `librnp v0.18.1`, delivering Windows 10/11 portable & installer builds (`rnparmor.exe` + `rnp.dll`), macOS Apple Silicon (`arm64`) `.app`/`.dmg` bundles, and Linux portable builds/tests.

The desktop UI uses MyGo `v1.0.0-beta.4` (`12323e4996822ab48ca39cf56a5913c7936841aa`). Cryptography stays on the pinned `librnp v0.18.1` and Botan `3.10.0`. On Linux a window needs GTK 4.14 or later. MyGo draws with Vulkan when a GPU driver is present, and on the CPU when it is not. This migration was executed on Linux arm64 (GTK 4.14.5). On 2026-12-07 the main window on this arm64 host, which has no `/dev/dri`, opened under openbox with `MYGO_GPU=0` at 1120×775 and mapped `libgtk-4`. That run used the CPU renderer. Linux amd64, Windows amd64, and macOS arm64 were cross-compiled and not run. Official builds copy that MyGo and apply `third_party/patches/mygo-v1.0.0-beta.4-*.patch` (`scripts/prepare-mygo.sh`, `scripts/prepare-mygo.ps1`). When the module cache does not already contain that version, those scripts download `github.com/egoist/mygo@v1.0.0-beta.4`, require commit `12323e4996822ab48ca39cf56a5913c7936841aa` and the `go.sum` checksum, and patch only the build-local copy. The v0.10.0 hover patches stay in the tree as history for that older MyGo and are not applied. The beta.4 patches keep the Linux window from panicking on the first layout, restore X11 Direct Save and Wayland KIO drag-out on GTK 4, and pass hover file names into the mail input on Linux, Windows, and macOS. A drop still checks the paths of that drop. Opening `libgtk-3.so.0` in this GTK 4 process is not part of the build. Real Thunar, Dolphin, Explorer, and Finder windows on the v0.1.4 / MyGo v0.10.0 line stay labeled as that version. On 2026-12-07 this arm64 X11 host, at f5eb574 and d2bca41, Thunar 4.18.8 received report.txt (34 bytes, SHA-256 5753715a4b0207be84507cc2e5cda5ae8916c0585e32f2303114ea5c1012d5f8); Escape during a drag left the cancel directory empty; a same-name drop left the preexisting 35-byte file (SHA-256 b3befd75f5ce88f4a586deff285ff14f4f4de788d6276d039e297837034164f8) unchanged. Wayland Dolphin was not run here because weston and dolphin are absent. Explorer and Finder were not run. Cross-compiled binaries were not used as drag-and-drop acceptance. Keys-page toolbar and detail buttons use padding 4×8, and the detail column gap is 2, so the last action stays inside the card under MyGo 1.0 metrics.

> Open **Help → User Guide** to read the guide in your default browser. The guide covers installation, checksum verification, all five workspaces, and troubleshooting. [English guide](docs/USER_GUIDE.md)
>
> License: **Apache License, Version 2.0** ([`LICENSE`](LICENSE)). Third-party notices and license texts are included in [`third_party/NOTICES.md`](third_party/NOTICES.md) and distributed bundles (`LICENSE` and `licenses/` on Windows and Linux; `RnpArmor.app/Contents/Resources/LICENSE` and `licenses/` on macOS).

After a user ID certification is saved, a page you can close exports that target's whole public key without replacing an existing file. The holder uses **Review received certifications** to preview the file and merge it into the matching key already in the workspace. That merge is the only place these preview rules apply, and it does not upload the key. See the [User Guide](docs/USER_GUIDE.md).

In **File Workbench → OpenPGP Mail**, open or drop one `.eml` or `.msg` file to decrypt and verify it offline with the current workspace keyring. The result separates decryption from signature verification, displays decoded mail headers, and identifies fields that were included in the signed data. When the signing public key is missing, preview a key carried by the message or open a local public key file. Confirm a matching key to save it in the current workspace and verify the message again. The beta.4 drag-out check covers the unit tests, the GDK format round-trip, the KIO bus, and the 2026-12-07 Thunar 4.18.8 drop recorded above. Dolphin, Explorer, Finder, and classic Outlook still have no live drag record on this beta. [Mail guide](docs/USER_GUIDE.md#openpgp-mail) · [Native delivery notes](docs/openpgp-mail-native-delivery.md)

## Screenshots

Linux runtime main-window screenshot (`1120×780`, integrated `File / Workspace / Language / Help` menu bar, light Fluent two-layer cards, pinned bottom status bar showing `librnp 0.18.1` and `3 keys · Ready`), seeded with a 3-key demo keyring (`Alice Chen` with 2 subkeys, `Carol Smith`, and `Bob Tanaka` public-only) via [`.github/workflows/linux-screenshot.yml`](.github/workflows/linux-screenshot.yml), `cmd/seeddemo` (screenshot-CI only, excluded from release builds), and [`scripts/capture-linux-screenshots.sh`](scripts/capture-linux-screenshots.sh):

![RnpArmor main window (English, Linux runtime)](docs/screenshots/rnparmor-linux-en.png)

<details>
<summary>Simplified Chinese UI screenshot</summary>

![RnpArmor main window (Simplified Chinese, Linux runtime)](docs/screenshots/rnparmor-linux-zh.png)

</details>

<details>
<summary>Japanese UI screenshot</summary>

![RnpArmor main window (Japanese, Linux runtime)](docs/screenshots/rnparmor-linux-ja.png)

</details>

<details>
<summary>Additional workspaces &amp; standalone About window screenshots (English)</summary>

**Text Studio** (`② Text Studio`, four task tabs and a split input/result layout):

![RnpArmor Text Studio (English, Linux runtime)](docs/screenshots/rnparmor-linux-text-en.png)

**File Workbench** (`③ File Workbench`, four file task tabs and a split task/summary layout; the screenshot predates the OpenPGP Mail tab):

![RnpArmor File Workbench (English, Linux runtime)](docs/screenshots/rnparmor-linux-file-en.png)

**Packet & Features** (`④ Packet & Features`, live JSON packet dump of `demo-signed.asc` alongside `librnp 0.18.1` supported feature matrix):

![RnpArmor Packet & Features (English, Linux runtime)](docs/screenshots/rnparmor-linux-packet-en.png)

**Standalone About Child Window** (`Help → About`, `580×520`, menu-less non-modal window showing `v0.0.7`, author, repository URL, `librnp 0.18.1`, and local library path):

![RnpArmor About window (English, Linux runtime)](docs/screenshots/rnparmor-linux-about-en.png)

</details>

## Highlights

1. **MyGo native GUI with light Fluent frosted-glass shell + 5 workspaces + 4-group menu bar + standalone About window**
   - **Light Fluent theme & two-layer depth (`cmd/rnparmor/style_ui.go`)**:
     - Light-only theme (`rnpLightTheme`) that continues to follow OS high-contrast mode, text scaling, and accent preferences.
     - Cool-gray canvas (`#edf1f7`, or native **Mica** translucency on Windows 11 with automatic cool-gray fallback on Windows 10/Linux) behind pure-white (`#ffffff`) rounded, bordered, shadowed cards (`rnpCard`) across all 5 workspaces and child windows.
     - Tactile raised secondary, primary, and danger buttons (`rnpButton` / `rnpPrimaryButton` / `rnpDangerButton`) with subtle vertical gradients, 1px top highlight and bottom fold lines, hover elevation shadows, and a `1 DIP` downward press shift.
     - `mygo/plugins/glass` frosted-glass material + rounded drop shadows on popover selects, context menus, menu bar panels, and status-bar toasts.
   - Workspace tabs:
     - Keys & generation (master-detail key manager)
     - Text encrypt/decrypt/sign/verify
     - File encrypt/decrypt/sign/verify
     - Packet inspection & feature matrix
     - Portable keyring storage
   - Built-in zero-dependency UI dictionary at `cmd/rnparmor/i18n.go`.
   - Application icon (`assets/icons/rnparmor-256.png` embedded via `assets/icons/icons.go`) applied at runtime to the main window and child windows (**About**, **New Key**, **Import Key Text**) via `w.SetIcon(...)`, and on macOS via `mygo.App.Dock.SetIcon(...)`.
   - Platform-adapted top menu bar with 4 tri-lingual groups (`File` / `Workspace` / `Language` / `Help`), plus the standard macOS Application menu prepended on `darwin`:
     - **Windows**: hides the traditional title bar (`TitleBarHidden`, `40 DIP`, `VibrancyMica`) and renders the integrated draggable menu bar inside the top edge while preserving the top-right window caption button area; **Linux**: retains the window-manager title bar and renders the same integrated menu bar inside the window; **macOS**: uses the native macOS system menu bar (`RnpArmor` Application menu containing `About`, `Services`, `Hide`, `Hide Others`, `Show All`, and `Cmd+Q`-bound `Quit`, followed by `File`, `Workspace`, `Language`, `Help`).
     - `File`: Choose Folder..., Open session, Load keyring, Save keyring, Quit (`File → Quit` across all platforms, as well as `Cmd+Q`, Application menu `Quit`, or Dock `Quit` on macOS, prompts a tri-lingual quit confirmation `AlertDialog` with an active-operation warning when a `librnp` task is running; `SessionEnding` shutdowns and direct main-window `×` closes are never blocked).
     - `Workspace`: 5 radio items synchronized bi-directionally with the workspace tabs.
     - `Language`: radio items (`English`, `中文`, `日本語`) that switch and re-render the menu bar, main window, and open child windows (**About**, **New Key**, **Import Key Text**) live.
     - `Help`: opens the standalone About child window (`About`).
   - Language preset by `--lang en|zh|ja`, `RNPARMOR_LANG`, or system `LANG`.
   - **Pinned bottom status bar & graded notifications**:
     - A single fixed bottom bar (`RoleStatus`) replaces the former stacked header lines to maximize workspace height, showing `librnp <version>`, the single-line library path (hover tooltip with full path, click to copy with **`Library path copied`** toast), loaded primary-key count, and live **`Ready`** / **`busy · <action>`** status.
     - Graded result feedback: routine successes open a 4-second auto-dismissing toast centered just above the bottom bar (hover pauses timer, manual **`×`** close, never covers the bar); signature verification results (`Verify text` / `Verify file`) and main-window errors open a rounded in-app **`AlertDialog`**; errors triggered inside an open child window (**New Key**, **Import Key Text**, **Add Subkey**, **Change Subkey Expiry**, **Revoke Subkey**) remain as inline red errors inside that child window; startup auto-load runs silently and all alerts redact passphrases and private key blocks.
   - **Standalone menu-less non-modal About child window (`580×520`)**:
     - Single-instance focused, fixed-size, no menu bar (`SetMenu(nil)` on non-macOS), includes a `Close` button.
     - Closing the About window leaves the main window unaffected; closing the main window closes **About**, **New Key**, and **Import Key Text** automatically; switching language updates window titles and content live.
     - Shows Application Version (`appVersion`, e.g., `v0.0.4` or `dev`), Author (`r404r (https://github.com/r404r)`), Repository URL (`https://github.com/r404r/RnpArmor`), RNP upstream (`https://github.com/rnpgp/rnp` + current `librnp` version), Local library path (`rnp.dll` / `librnp.so`), Keyring directory (`portable workspace` + `pubring.gpg`/`secring.gpg` existence), and UI Framework & Runtime (`MyGo` / `purego` / `Botan` versions).

2. **Expanded RNP feature surface in `internal/rnp`**
   - Key iteration/location (with nested `Subkeys` and `IsProtected` protection-state tracking), key import (`ImportKeys`), public/secret/revocation export (`ExportRevocation`), full subkey lifecycle (`AddSubkey`, `SetKeyExpiration`, `RevokeKey`, `DeleteSubkey` with primary-key deletion guard and `UsageAllowsAlg` checks), key-to-JSON, and delete.
   - Public-only & optional-passphrase read-only sessions (`OpenOptionalPass`), plus public-only `pubring.gpg` save/load without creating empty `secring.gpg`.
   - Operation-API key generation (`rnp_op_generate_*` via `GenerateKeyWithSpec`) with multiple algorithm families, accurate expiration (`0` = never expires, plus explicit `1`/`2`/`5`-year durations via `rnp_op_generate_set_expiration`), and optional RFC 4880 unprotected secret key generation (`Unprotected: true`).
   - Text operations: encrypt/decrypt, clearsign/detached/inline sign/verify.
   - File operations with option-rich APIs.
   - Packet dump (text/JSON) and feature querying (`rnp_supported_features`, `rnp_supports_feature`).
   - Extended verification metadata (status/hash/signer/timestamps), with explicit separation of:
     - cryptographic math validity
     - identity trust decision (not asserted by default)

3. **Portable-focused safety boundaries**
   - Absolute-path library loading + `SHA256SUMS` verification before loading.
   - Windows `LoadLibraryEx` restricted search semantics.
   - Explicit keyring load/save only; no implicit default keyring; empty initial passphrase (no pre-filled default), masked passphrase fields, concealed secret clipboard copy, and `0600` mode for secret/revocation file exports.
   - Non-clobbering keyring persistence (read-only actions never rewrite disk files) and non-overwrite output semantics for file publishing.

4. **Windows portable build + GUI subsystem + smoke flow hardening**
   - Windows `rnparmor.exe` is built with `-H=windowsgui` (Windows GUI subsystem) so launching it does not pop up a black console window.
   - `cmd/genwinres` generates a temporary AMD64 COFF `.syso` from `assets/icons/rnparmor.ico` during build so `rnparmor.exe` carries an embedded `.rsrc` icon resource, and `packaging/windows/rnparmor.iss` sets `SetupIconFile` for the installer.
   - `scripts/build-windows.ps1` verifies both the `Windows GUI` PE subsystem and `.rsrc` section via `dumpbin /headers`, audits PE imports (`dumpbin /imports`) across `rnparmor.exe` and all bundled DLLs against a Windows system-DLL allowlist, and records the subsystem in `windows-report.txt`.
   - `rnparmor.exe --smoke-test` supports `--smoke-out <path>` to write smoke output (`status=ok`, `app_version=<value>`, `library=...`, `version=...`, `i18n=ok`) to a file for deterministic CI validation under `-H=windowsgui`.
   - Windows script smoke path runs `--smoke-test --smoke-out` first, then a bounded GUI probe (with `PATH` restricted to `System32` so no external DLLs can be picked up).
   - Windows CI (`smoke.yml` / `release.yml`) caches and consumes the pinned prebuilt `r404r/rnp@v0.18.1-win.2` zip (`-Stage prebuilt-rnp`), while Linux/macOS CI (and the Windows source-build fallback stages) cache `out/deps`.

5. **Automated multi-platform release workflow**
   - `.github/workflows/release.yml` runs on `push` tag `v*` and `workflow_dispatch`.
   - Builds macOS Apple Silicon (`arm64`), Linux (`amd64`), and Windows (`amd64`) artifacts with platform icons (`RnpArmor.icns` in `RnpArmor.app`, `rnparmor.png` in Linux portable tarball, and `.rsrc` + `SetupIconFile` on Windows).
   - Publishes/updates GitHub Release with:
     - `rnparmor-macos-arm64.dmg` (ad-hoc signed `RnpArmor.app`, minimum macOS 13.0)
     - `rnparmor-linux-amd64.tar.gz`
     - `rnparmor-windows-amd64-setup.exe` (Inno Setup 6 per-user installer)
     - `rnparmor-windows-amd64.zip` (Windows portable bundle)
     - `windows-report.txt`
     - `rnparmor-${TAG}-SHA256SUMS.txt`

## Current Architecture (at a glance)

- `assets/icons/`
  - `rnparmor.png`, `rnparmor-256.png`, `rnparmor.ico`, `RnpArmor.icns`: transparent multi-platform application icon assets.
  - `icons.go`, `icons_test.go`: embeds `rnparmor-256.png` (`icons.AppIconPNG`) for runtime window and Dock icons.
- `cmd/rnparmor/`
  - `main.go`: MyGo app entry, platform window chrome (`mainWindowOptions`: Windows hidden title bar + Mica vs Linux/macOS default title bar), runtime window/Dock icon setup, platform-adapted menu bar (`menuTemplateForOS`: adds standard macOS `darwinApplicationMenu` with `About`, `Services`, `Hide`/`Hide Others`/`Show All`, and `Cmd+Q` `RoleQuit` on `darwin`, plus `File → Choose Folder...` and `File → Quit` via `requestQuit`), quit confirmation guard (`OnBeforeQuit` / `OnQuitCanceled`, `shouldInterceptQuit` intercepting live macOS app quits while letting `SessionEnding`, direct `×` window closes, and non-darwin `SIGTERM` pass through, plus busy-aware tri-lingual quit `AlertDialog`), light Fluent surface setup (`prepareSurface`) with `rnpCard` containers and raised buttons across workspaces and About, pinned bottom status bar & `AlertDialog` host, silent startup keyring auto-load (`runSilent`), empty initial passphrase + `OpenOptionalPass`, 5-workspace navigation (with shared recipient/signer pickers, `passphraseRow` symmetric password inputs with independent `showTextEncPass`/`showFileEncPass` eye toggles across Text Studio & File Workbench, and native file pickers on File & Packet pages), `580×520` non-modal About child window, `+ New Key` visibility/check state (`newKeyShowPass`, `newKeyShowPass2`, `newKeyChecked`), `passphraseRow` unlock input with `showUnlockPass` toggle in Portable Keyring, subkey modal reveal/reset flags (`subShowPass`, `expiryShowPass`, `revokeShowPass` cleared on success in `applyResult`), async session operations, `--smoke-out`, and build-time `appVersion` display/output.
  - `style_ui.go`: light Fluent & localized frosted-glass design layer (`rnpLightTheme` respecting system high-contrast/text-scale/accent preferences, `#edf1f7` canvas / Windows 11 Mica background, `rnpCard` white rounded cards, `rnpButton` / `rnpPrimaryButton` / `rnpDangerButton` gradient+highlight+fold+1-DIP-press controls, `rnpPassEye` SVG show/hide toggle with `passEyeIcon`/`passEyeOffIcon` and `flipPassVisible`, `useIntegratedMenuBar` / `viewIntegratedMenuBar` draggable top menu bar routing `File → Quit` through `requestQuit`, `ui.PopoverMenus` + `mygo/plugins/glass` `menuGlass` / `glassMenuPanel` popovers, and `toastGlass` frosted notification styling).
  - `feedback_ui.go`: pinned bottom status bar (`viewStatusBar`: translucent light surface showing `librnp` version, single-line click-to-copy library path with full-path hover tooltip, primary-key count excluding subkeys, and `Ready` / `busy · <action>` indicator), `viewToastViewport` centered above the status bar with `toastGlass` frosted cards (`toastLifetime = 4s`, hover-pause & manual `×` close), Scheme A graded feedback router (`noteActionFeedback` / `feedbackRoute`: success toast, `AlertDialog` for verification output & main-window failures, child-window inline error retention while open, silent startup load), and `safeNotice` redaction (masking passphrases as `••••` and hiding `BEGIN PGP PRIVATE` / `BEGIN PGP SECRET` blocks).
  - `keys_ui.go`: Phase 1 master-detail Key Manager workspace (`rnpCard` left/right panes, `+ New Key`, `Import File...`, `Import Text...`, `Refresh`, read-only Workspace + native `Choose Folder...`), segmented ownership filters (`All` / `My Keys` / `Public`), `Key ID (16)` ↔ `Fingerprint (40)` switch, live search (across both primary keys and nested subkeys), sortable primary-key table with counted subkey disclosure, detail inspector (grouped fingerprint + `copyFingerprintText` toast, badges including primary `Auth` and `No Passphrase`, nested subkey lifecycle cards with `+ Add Subkey...`, public/secret/revocation exports with confirmation & concealed secret copy, `Delete Key...` confirmation, collapsible `Raw Key JSON`), redacted async error alerts (`reportAsyncErr`), `validateNewKey`, `resetNewKeyPassUI` (invoked on window open, close, and `OnClosed`), and `rnpCard`-wrapped `Import Key Text` child window.
  - `subkey_ui.go`: left-pane hierarchical collapsible subkey tree builder (`  └ Subkey` rows synced with ID display mode, selection, and highlighting) and `rnpCard`-styled full subkey lifecycle dialogs (`Add Subkey` `560×680`, `Change Subkey Expiry` `480×420`, `Revoke Subkey` `500×460` + native confirmation, confirmation-gated `Delete...`, `No Passphrase` subkey badges, fingerprint copy toast, `passphraseRow` + `rnpPassEye` reveal toggles across all three subkey modals with automatic reset on open, close, `OnClosed`, and submit via `resetAddSubPassUI`/`resetExpiryPassUI`/`resetRevokePassUI`, and optional passphrase handling when the primary secret key is unprotected—still encrypting newly added subkeys when a passphrase is provided).
  - `keygen_ui.go`: scrollable `560×640` `rnpCard`-wrapped `+ New Key` dialog featuring 5 algorithm presets (`Modern (Ed25519 + Curve25519)` recommended default, `RSA 4096 + RSA 4096`, `RSA 3072 + RSA 3072`, `NIST P-256`, and `Custom` auto-expanding advanced options), preset drift detection, algorithm-linked curve/bit-length selectors, `passphraseRow` inputs paired with `rnpPassEye` reveal toggles (auto-resetting to hidden on open/close/submit), live mismatch highlighting & auto-clear (`passMismatchVisible` / `syncNewKeyPassError`), inline red alert box blocking mismatched submission via `submitNewKey`, live protected/unprotected secret-key notices (allowing both passphrase fields blank to create RFC 4880 unprotected keys; `takeNewKeyPassphrase` uses a typed passphrase only for that key and does not keep it as the next default), and tri-lingual dynamic field descriptions & tooltips.
  - `studio_ui.go`: Phase 2 shared primary-key recipient picker (`+ Add` with case-/space-insensitive deduplication, `Clear`, and manual CSV editing), secret-only primary signer dropdown (`Use selected key (default)` + manual fingerprint override), and native file `Browse...` / `Save As...` dialog helpers for File Workbench and Packet & Features styled with Fluent raised buttons.
  - `i18n.go`: tri-lingual catalog (EN/ZH/JA) with unified key-hierarchy terminology (`Primary Key` / `Subkey` in English, plus aligned Simplified Chinese and Japanese terms), status-bar/toast/alert strings, quit confirmation prompt & busy-operation warning (`dlg.quit_title`, `dlg.quit_msg`, `dlg.quit_busy_msg`, `btn.quit`), keygen preset, passphrase show/hide tooltips (`tip.show_passphrase` / `tip.hide_passphrase`), unprotected-key (`No Passphrase` badge/notices), and subkey lifecycle descriptions/tooltips, language resolution, and translation validation.
  - `main_test.go`: unit tests for smoke output generation/writing, menu template structure (`TestMenuTemplateLayoutAndRadioLanguage`, `TestMenuTemplateForOS` checking 4-group Linux/Windows vs 5-group macOS Application menu and single `Cmd+Q` binding), `TestQuitConfirmState` (quit interception, `SessionEnding`/`mainClosed`/non-darwin passthrough, cancel handling, and tri-lingual idle/busy messages), `TestFluentGlassChrome` (Windows Mica/hidden title bar vs Linux/macOS default title bar, integrated menu bar rules, light theme high-contrast/text-scale preferences, secondary/primary/danger button faces, and `menuGlass` / `toastGlass` styling), `TestPassphraseEyeEverywhere` (default hidden state across all 6 workspace/subkey toggles, `flipPassVisible` nil guard, independent toggling, close/`reset*PassUI`/`applyResult` reset vs error retention, tri-lingual eye tooltips, and `.Password(` single-site regression guard inside `keygen_ui.go` `passphraseRow`), state synchronization, `TestKeyManagerFilterSearchSortAndForms` (filter/search/sort/ID mode, protected & empty-passphrase validation, passphrase eye-toggle/reset, live mismatch field highlighting, submit-time block without mutating session passphrase, and mismatch auto-clear), `TestKeygenPresetsSyncAndTips`, `TestSubkeyTableExpiryUsageAndCatalog`, `TestStudioKeyPickersAndFileDialogPaths`, `TestI18nComplete`, `TestStatusBarAndFeedback`, decrypt/verify input resolution, recipient fallback rules, and real `librnp` end-to-end GUI action regression tests (`TestUIStateActionsEndToEnd` and `TestUIStateEmptyPassphraseLifecycle`).
- `cmd/genwinres/`
  - `main.go`: zero-dependency pure Go AMD64 COFF `.syso` resource generator embedding `rnparmor.ico` into `rnparmor.exe` at build time.
- `cmd/seeddemo/`
  - `main.go`, `main_test.go`: screenshot-CI-only helper binary (`--dir`) seeding the disposable 3-key demo keyring (`Alice Chen` protected with an extra signing subkey, `Carol Smith` unprotected, `Bob Tanaka` public-only) plus `demo-note.txt`, `demo-signed.asc`, and `demo-encrypted.pgp`; excluded from release builds.
- `internal/loadlib/`
  - `open.go`: absolute-path `librnp` resolution and `SHA256SUMS` verification before loading, including fallback from `Contents/MacOS/SHA256SUMS` to `Contents/Resources/SHA256SUMS` for macOS `.app` bundles.
- `internal/rnp/`
  - `api.go`: purego FFI bindings to librnp APIs (including `rnp_key_is_protected` and `rnp_op_generate_*` key/subkey generation operations).
  - `session.go`: session lifecycle (`Open`, `OpenOptionalPass`), passphrase callback controls, API models (`KeySummary.Subkeys`, `KeySummary.IsSub`, `KeySummary.IsProtected`, `KeySummary.CanAuth`, `KeyGenRequest.Unprotected`, `SubkeyGenRequest.Unprotected`).
  - `ops.go`: key management (`GenerateKeyWithSpec` switched to `librnp`'s `rnp_op_generate_*` API so `ExpirationSec` sets primary and encryption subkey expiration directly—`0` = never expires—instead of `rnp_generate_key_json` ignoring `"expiration"` on `librnp 0.18.1` and defaulting to 2 years; plus nested subkeys, `AddSubkey`, `SetKeyExpiration`, `RevokeKey`, `DeleteSubkey` with primary-key guard & `UsageAllowsAlg`, RFC 4880 unprotected secret key & subkey support, public-only `SaveTo`/`LoadFrom`, revocation export) + text/file crypto/sign/verify + packet/features.
  - `session_test.go`: compatibility tests + expanded integration scenarios (`TestSubkeyLifecycle`, `TestEmptyPassphraseKeyLifecycle`, `TestGenerateKeyExpiration` verifying `Never` / explicit durations on primary keys & subkeys, and public-only keyring loading/saving).
- `scripts/build-windows.ps1`
  - defaults CI to `-Stage prebuilt-rnp` (downloading & SHA-256-verifying the pinned `r404r/rnp@v0.18.1-win.2` portable zip from `deps/pins.json` and staging `rnp.dll` plus required sibling runtime DLLs and licenses into `out/lib` / `out/prebuilt-rnp`) while keeping source-build stages (`fetch-deps`/`botan`/`small-deps`/`deps`/`rnp`/`all`) as an optional fallback; embeds temporary `.syso` icon via `cmd/genwinres`, builds `-H=windowsgui` portable output and Inno Setup 6 installer (`rnparmor-windows-amd64-setup.exe`), writes `SHA256SUMS` covering all packaged files, verifies PE subsystem, `.rsrc` section, and recursive DLL imports across `rnparmor.exe` and all sibling DLLs, and runs tests + `--smoke-out` + GUI probe.
- `scripts/build-macos.sh`
  - builds pinned static deps (`Botan 3.10.0` + `json-c 0.19`), `librnp.dylib`, and `RnpArmor.app` (with `Contents/Resources/RnpArmor.icns` and `CFBundleIconFile` in `Info.plist`), runs ad-hoc `codesign --verify --deep --strict`, `go test`, and `--smoke-test`, and packages `rnparmor-macos-arm64.dmg`.
- `scripts/capture-linux-screenshots.sh`
  - seeds the demo keyring via `--seeder`, launches `rnparmor` under headless X11 (`Xvfb` + `openbox`) across `--lang en|zh|ja` and `RNPARMOR_DEMO_SCENE`, captures all 11 focused PNGs via `scrot`, and verifies dimensions and non-blank pixel variance.
- `packaging/windows/rnparmor.iss`
  - Inno Setup 6 script explicitly packaging `rnparmor.exe`, `*.dll`, `SHA256SUMS`, `LICENSE`, `PORTABLE.txt`, `DEPENDENCIES.txt`, and `licenses\*` for the Windows per-user installer (`rnparmor-windows-amd64-setup.exe`) with `SetupIconFile`.
- `docs/`
  - `USER_GUIDE.md` / `USER_GUIDE.zh-CN.md`: bilingual end-user installation, workspace, and troubleshooting guides.
  - `screenshots/`: 11 Linux runtime demo-keyring screenshots (`rnparmor-linux-{en,zh,ja}.png`, plus `rnparmor-linux-{text,file,packet,about}-{en,zh}.png`).
- `.github/workflows/smoke.yml`
  - `linux`, `windows-portable` (prebuilt `rnp_windows_portable` zip + cache), and `macos-arm64` jobs with per-branch concurrency cancel.
- `.github/workflows/release.yml`
  - tag-driven/manual multi-platform packaging and release publication.
- `.github/workflows/linux-screenshot.yml`
  - builds `librnp.so`, `rnparmor`, and `seeddemo`, runs `scripts/capture-linux-screenshots.sh` under `Xvfb` + `openbox` (including on `cmd/rnparmor/**`, `cmd/seeddemo/**`, `scripts/capture-linux-screenshots.sh`, `.github/workflows/linux-screenshot.yml`, or `assets/icons/**` PR changes), uploads `rnparmor-linux-screenshots` artifacts, and can commit all 11 updated PNGs to `docs/screenshots/` on non-`main` branches.

## GUI Workspaces

### 1) Keys & generation

In **All**, **My Keys**, and **Public**, expired or revoked keys have gray rows, and valid primary keys with subkeys have pale purple rows. A public subkey with no secret material inside a secret-key group keeps the original background. An outline identifies the selected row while its status stays visible. High contrast uses the theme’s colors and marks expired or revoked rows with a line at the top.

- Master-detail Key Manager workspace with top toolbar (`+ New Key`, `Import File...`, `Import Text...`, `Refresh`, and read-only Workspace + native `Choose Folder...`).
- The **Algorithm** column and key details show the curve and bit count for primary keys and subkeys, for example `EdDSA · Ed25519 · 255` or `RSA · 3072`. When both curves are available, the details show the primary curve and the curve of the subkey librnp selects for encryption.
- The Keys toolbar, workspace folder, filters and search stay visible as you scroll. The key table and detail pane resize with the window and scroll vertically on their own. The table keeps its column headings visible while scrolling through rows and still scrolls sideways for wide columns. Name / Email takes the width the other columns leave until you resize it. Drag its right edge to set a width, down to 120 DIPs. The table continues to fill the pane, and the chosen width is kept for the current session.
- When the full toolbar would leave too little room for the key table, **New Key** stays visible and the other toolbar commands move into **More actions**. Workspace selection, filters, key ID mode and search stay in place. The full toolbar returns when the window has enough room.
- **Import File...** can select one or several key files in the same native dialog on Windows, macOS, and Linux. Each file is checked on its own. Files that pass are imported together and written once to the workspace that was current when the dialog closed. A file that is not a key is skipped and named, including an empty file and an armor file that contains no key. Cancel, a file that cannot be read, a file that is not a normal file, a file past the import size limit, and a workspace change write nothing. **Import Text...** stays one pasted block. The mail public-key check stays one file. Automated tests cover these rules with librnp on Linux. They do not open the native dialog, and they were not run on Windows or macOS.
- The active workspace uses a solid blue tab, and the selected `All` / `My Keys` / `Public` filter has a pale blue fill and an outline. Both keep an independent keyboard focus ring and follow high contrast settings.
- Key groups start expanded, with an arrow and subkey count. Hover over `99+` to see the exact count. A group's manual state survives filtering and sorting during the session. Searching by UID, Key ID, fingerprint or algorithm temporarily opens a collapsed group when its subkey matches. Clearing search restores manual states and selects the primary key if its selected subkey becomes hidden. The `Key ID (16)` ↔ `Fingerprint (40)` switch and linked subkey details are available in the same table.
- Detail inspector with grouped 4-character fingerprint + `Copy Fingerprint`, status, ownership, **`No Passphrase`**, and capability badges (including primary `Auth`), `Subkeys` section with full secret-key subkey lifecycle management (`+ Add Subkey...` `560×680` with usage-enforced algorithm filtering, `Change Expiry...` `480×420`, `Revoke...` `500×460` + native confirmation, and warning-gated `Delete...` that protects the primary key; all three passphrase prompts use `passphraseRow` + `rnpPassEye` auto-resetting on open/close/submit), `Copy Public Key` / `Export Public (.asc)...`, secret-only `Export Secret (.asc)...` (with confirmation prompt & `0600` file mode) / concealed `Copy Secret` / `Revocation Cert...` (`.rev.asc`), confirmation-gated `Delete Key...`, and collapsible `Raw Key JSON`. Unprotected primary keys allow leaving the passphrase blank across subkey add/expiry/revoke/delete and subsequent encrypt/decrypt/sign/verify actions (while entering a passphrase in `+ Add Subkey...` still encrypts that new subkey individually).
- Standalone `+ New Key` window (`560×640`) with `Name`/`Email`, optional masked `Passphrase` + `Confirm Passphrase` (each paired with a `rnpPassEye` show/hide eye button with tri-lingual `Show passphrase`/`Hide passphrase` tooltip that auto-resets to hidden on open, close, and submit), live red field error & submit-time inline red alert blocking mismatches via `submitNewKey` (including single-side empty confirmation, auto-clearing via `syncNewKeyPassError` when matched), `Expiration` (`Never` / `1 Year` / `2 Years` / `5 Years` backed by `rnp_op_generate_*` so `Never` truly sets `0` expiration on both primary and encryption subkeys instead of falling back to 2 years on `librnp 0.18.1`), 5 algorithm presets (`Modern (Ed25519 + Curve25519)` recommended default, `RSA 4096 + RSA 4096`, `RSA 3072 + RSA 3072`, `NIST P-256`, `Custom`), collapsible `Advanced algorithms` with algorithm-linked curve/bit selectors and tri-lingual field descriptions & tooltips. Leaving both passphrase fields blank displays an explicit unencrypted-storage notice and creates an OpenPGP RFC 4880 unprotected secret key; read-only / public-only keyrings (`pubring.gpg` without `secring.gpg`) also open with an empty passphrase.
- Read-only actions never rewrite disk keyrings, empty-session explicit saves fail safely, and deleting the last key cleans up empty files.

### 2) Text studio

- Select one of four tasks: Encrypt, Decrypt, Sign, or Verify. The left pane holds task inputs and the right pane shows results; the initial split is 54% / 46%.
- Encryption uses either a password or recipient public keys. With no available public key, password mode is the default; otherwise public-key mode is the default. A manual choice is retained. Neither method silently falls back to the selected key.
- Password encryption requires matching password and confirmation fields, with eye toggles and live mismatch feedback once confirmation is nonempty; submission rejects empty or mismatched passwords. Public-key mode requires recipients. Only the selected method's credentials are submitted unless hybrid encryption is enabled.
- Collapsed Advanced options include cipher, compression, Encrypt and sign, and optional hybrid encryption. Hybrid is off by default; either the public key or the password can decrypt, so it is not a double lock.
- Sign keeps a key-passphrase field on the page. A value you already typed is used, and no extra window opens. If that field is empty and the secret key has a passphrase, RnpArmor asks once. A key with no passphrase is not asked. Decrypt classifies the OpenPGP input and puts **Decrypt with** under it. Private key is the default. Automatic matching uses only the current workspace, keeps one primary key when it is the only match, and asks you to choose when several match. Specifying a private key limits the attempt to that primary key and its subkeys. A key that does not match asks you to choose again and does not try another key. A hidden recipient is not matched by scanning every key. **Message password** appears only when the message actually has a password packet. A password-only message shows that field alone. A mixed message stays on the private key until you switch, and a failure does not switch methods. The private-key passphrase is asked only for the key this attempt must unlock. Passwords are cleared when the operation ends. The result names the primary key and its full fingerprint, and names a subkey only when that subkey is confirmed. A password result does not show the password. Password decrypt of signed text checks the signature with the workspace public keys and does not read the secret ring. That result matches **Decrypt text** and the private-key path for the same text: a missing signer key or a bad signature returns no plaintext. Signed unencrypted text uses **Verify text**. A detached signature uses **Go to Verify** and does not extract text by itself. Copy or clear results, or send encrypted and signed results to the corresponding test task. A revoked encryption subkey stays selectable by its full fingerprint, and ciphertext written to it before revocation still decrypts. A damaged message whose session key was accepted is an integrity failure, not a wrong password or a mismatched key, and no plaintext is kept. A failure that is neither a proven passphrase rejection, a key mismatch, nor an integrity failure stays in the same method and asks you to choose again. When that ciphertext also has an anonymous recipient, a group you picked by hand is not replaced by a named match. Once a named recipient is known, automatic matching still uses only those named groups. ASCII armor is decoded by the library once before any packet is removed. A cut-off or too-short checksum line, a missing end line, or an end label that does not match stops the attempt with no plaintext and is not reported as a wrong passphrase. A checksum number the library still accepts is decrypted. The first try without a passphrase walks only public-key session packets, ignoring a verified standard PGP marker anywhere before the encrypted data, and asks for a passphrase only when the whole try cannot decrypt. A password packet is not used to decide that the private-key passphrase was wrong. The correct passphrase of a key that is not a recipient asks you to choose again and does not reopen the passphrase prompt. A wrong message password does not try the private key, and a wrong key does not try the message password. Choosing a subkey focuses the filter first, filters by the full fingerprint, and the confirm button says “Unlock this subkey”. Escape closes that chooser in one press and returns to the key button, whether or not the filter contains text.

### 3) File workbench

- The same four-task split layout, encryption choices, confirmation, advanced options, and sign passphrase apply to files. Decrypt uses the same key and password rules as Text Studio. A destination is required for encrypted input and is not overwritten. An unencrypted cleartext or inline signature that still carries its original keeps **Go to Verify** as the primary action and also offers **Extract original**. The form states that the original was not signature-verified. An empty destination disables extract, and an existing file is not overwritten. Success reports only the saved path and that unverified notice: no private key, no password, and no claim that the signature is valid. A detached signature has no extract and does not write a destination. It moves the file to the signature path, leaves the source empty, keeps a destination you already filled, and hides save until the input can be decrypted again. Verify does not write that destination. Extract, and a password decrypt that shows a signature result, load only the workspace public keys and do not read the secret ring. A missing signer is distinct from a signature that does not check, and a failed extract is shown without writing a file. After the output is staged, and before the final publish decision, the source file's identity and digest are read again. A change publishes nothing. If publishing finishes first, a later cancel keeps that one success receipt. Choosing a new source or destination, or typing or pasting one into its field, retires a publish that is still running, in that same action. A success receipt that arrives later stays only while it is still that same request. Changing a path and changing it back, switching between a private key and a message password, or choosing another key does not bring the old receipt back.
- Native file dialogs select source, destination, and signature paths. The right pane shows a task summary and output or verification report; file output retains absolute-path and non-overwrite protections.

### 4) Packet & features

- `Browse...` native Open dialog (defaults to `OpenPGP` filter) on `Packet input file`; dump OpenPGP packets in text or JSON.
- Query supported algorithms/features globally or by `type:name`.

### 5) Portable keyring storage

- Read-only `Workspace` path with native `Choose Folder...` picker and explicit `Open+Load` / `Save` / `Reload keys` controls (supporting public-only `pubring.gpg` as well as full `pubring.gpg` + `secring.gpg`). Startup defaults to the startup working directory; if that directory is the filesystem root (`/` from macOS Finder or the Dock), it uses the current user's home. Preferences are stored in a config file (`RnpArmor/config.json` in the user config directory, or `config.json` beside the executable when `PORTABLE.txt` is beside it). The passphrase is not written. This page has no passphrase; a protected secret key is asked again when you copy, export, or sign. Decrypt asks only for the key that must be unlocked.
- Publish the selected public key to `keys.openpgp.org` (default; confirmation mail stays in the inbox) or `keyserver.ubuntu.com` (no email check, and the upload cannot be undone), and search either server to import a chosen key into the current workspace without marking it trusted. Search opens as a modal window, and results sit in a frame labeled Search results.
- From the key detail, certify someone else's primary-key user IDs with one of your certify-capable secret keys after comparing both full fingerprints character by character; the signature is written onto that public key in the current workspace and does not mark the key trusted, change a secret key, or upload it.
- From the key detail of someone else's primary key, record that you checked selected user IDs after the full fingerprint is shown and you tick the confirmation box. The note is `rnparmor-identity-checks.json` in that workspace folder (`0600` on Unix, inherited folder permissions on Windows). Copying the folder keeps it; another folder does not see it. It is not a certification, not trust, and public export, keyserver publish, `pubring.gpg` / `secring.gpg`, and signature verification leave it unused. The detail line uses muted text.
- Key detail reads a certification revocation that is already on someone else's user ID. Each row shows whether the signature checked and, separately, whether that certification is currently in effect. Expiration is a number of seconds after the signature was created; zero means it does not expire. A failed read is not treated as currently in effect. The row also shows whether the certification is withdrawn, including a same-time order that cannot be decided, a revocation that is not allowed, a missing signer, an outsider, another user ID, an unverified signature target, or a withdrawal that is still undetermined. A verified full fingerprint is shown only after the signature check succeeds. Rows are grouped by the exact user ID bytes, and a user ID with no signature stays visible. The raw bytes are shown only when two user IDs on that key trim to the same visible name. An unreadable Revocable subpacket leaves that certification undetermined even when no revocation is present, and a matching revocation stays undetermined too. A verified delegated revocation leaves only the certification that named that revoker undetermined, including when the revocation carries an unverified signature target. It does not confirm a withdrawal. Another certification of the same user ID that did not name that revoker, another user ID, and a signature from someone else stay unchanged. librnp's top-level expired status is also returned for a signature read before it becomes valid. The signature's error list separates that not-yet-valid case, a signature that has really expired, and a list that cannot be read. None of the three is shown as a failed check, and none lights the pale badge. A not-yet-valid signature keeps the check line and the verified fingerprint, and the effect line says it is not yet in effect. A signature that has really expired keeps the check line and the verified fingerprint, and the effect line says it has expired. An unreadable time list keeps the check line and does not say the certification has expired. A later revocation from the original signer still takes priority. This version does not create a revocation.
- A pale-green **Signed by my key** badge marks one active third-party certification only when the signature checked, the verified fingerprint is complete, the matching primary in this workspace has a real secret (`None`, `Encrypted`, or `Encrypted-Hashed`, including a passphrase lock; not `GPG-None`, `GPG-Smartcard`, or `Unknown`), both that signing primary and the target primary are still inside the 64-bit validity end (an unlimited key counts; a key that is still reported valid after that end, a key that was never valid, or a key whose end could not be read does not), the certification has not expired, and the withdrawal is neither confirmed nor still undetermined. Changing the workspace pauses these badges at once, before the new directory is read. They come back only when a refresh for the workspace that is still current succeeds. A finished action from an earlier workspace does not restore them or replace the key list. A click dropped because another action is still running does not change the workspace or clear the pause. If the workspace was saved but the key list could not be reread, the list stays and these badges pause until that refresh succeeds. This does not mark the key trusted.
- A protected secret key is asked in a one-time masked window when you copy, export, or sign. That passphrase is not saved and is not reused for the next operation. An unprotected secret key is not asked. Decrypt asks only for the private key that the attempt must unlock, after trying without a passphrase. An unrelated protected key is not asked. The message password is separate and is not saved.

### 6) Platform-adapted menu bar, quit confirmation, frosted overlays & standalone About child window

- Window chrome & menu bar (`File`, `Workspace`, `Language`, `Help`, plus the standard macOS Application menu on `darwin`):
  - **Windows**: hides the traditional title bar (`40 DIP`, native Mica on Windows 11 with cool-gray fallback on Windows 10) and renders an integrated in-window menu bar reserving the top-right window caption area and supporting drag-to-move on the title and empty spacer strip.
  - **Linux**: keeps the window manager's title bar and window controls while rendering the same integrated menu bar inside the window.
  - **macOS**: uses the native macOS system menu bar starting with the **RnpArmor** Application menu (`About`, `Services`, `Hide`, `Hide Others`, `Show All`, and `Cmd+Q`-bound `Quit`), followed by `File`, `Workspace`, `Language`, and `Help`, and shows the app title above the tabs.
- **Quit confirmation dialog**: triggering `File → Quit` on any platform—or `Cmd+Q`, Application menu → `Quit`, or Dock right-click → `Quit` on macOS—raises a tri-lingual confirmation `AlertDialog` (`Quit RnpArmor?`, adding an explicit warning when a `librnp` operation is currently running) on the focused main window; clicking **Quit** exits cleanly while clicking **Cancel** or pressing `Esc` keeps the app running. System shutdown/logout (`SessionEnding`) and clicking the main window close button (`×`) directly are never stalled by a second prompt.
- All workspaces and child windows render inside pure-white `#ffffff` rounded cards (`rnpCard`) over the light `#edf1f7` canvas / Mica surface, using raised gradient buttons (`1 DIP` press shift) and `mygo/plugins/glass` frosted-glass popover selects, context menus, menu panels, and toasts.
- `Help → About` opens a `580×520` non-modal, fixed-size, menu-less standalone child window (single-instance focused, with a `Close` button).
- Closing the About window leaves the main window running; closing the main window closes the About window automatically; live language switches update both windows immediately.
- Displays read-only details (app version, author, repository, RNP upstream, local library path, portable keyring directory + `pubring.gpg`/`secring.gpg` existence, runtime stack) and explicitly notes that the system default keyring is not read.

### 7) Pinned bottom status bar & graded notifications

- The former stacked version/path/status lines in the header are consolidated into a fixed bottom status bar (`RoleStatus`), freeing vertical space inside every workspace.
- Status bar displays: `librnp <version>`, the single-line elided `librnp` / `rnp.dll` path (hover for full path tooltip; click to copy with **`Library path copied`** toast), loaded primary-key count (`<N> keys` / `1 key`), and live state (**`Ready`** or **`busy · <action>`**).
- Action feedback follows graded routing:
  - Routine successes (generate, import, export, copy public/secret/fingerprint/library path, delete, encrypt/decrypt/sign, packet dump, feature query, keyring open/save/reload, subkey add/expiry/revoke/delete) show a 4-second auto-dismissing toast just above the status bar (hover pauses countdown, **`×`** closes manually, status bar stays uncovered).
  - Signature verification (`Verify text` / `Verify file`) and main-window failures show a rounded in-app **`AlertDialog`** with an **`OK`** button.
  - Child-window failures (**New Key**, **Import Key Text**, **Add Subkey**, **Change Subkey Expiry**, **Revoke Subkey**) remain as inline red errors inside the open child window; startup auto-load runs silently and notices redact passphrases/private keys.

## Verification Model

Verification output intentionally distinguishes:

- **Math validity** (signature cryptographically matches content/key)
- **Identity trust** (who that signer is, and whether trusted in policy)

RnpArmor reports the first; it does **not** automatically elevate to the second.

## CLI

```bash
# Probe librnp and validate i18n catalog; no GUI loop
rnparmor --smoke-test

# Write smoke output to a file (used by CI on Windows -H=windowsgui builds)
rnparmor --smoke-test --smoke-out out/smoke-out.txt

# Force UI language
rnparmor --lang en
rnparmor --lang zh
rnparmor --lang ja
```

Expected smoke output includes:

```text
status=ok
app_version=dev
library=...
version=...
i18n=ok
```

Language preset fallback order:

1. `--lang`
2. `RNPARMOR_LANG`
3. `LANG`
4. default `en`

## Build & Test

### Linux

```bash
bash scripts/build-librnp.sh
bash scripts/prepare-mygo.sh
export RNPARMOR_LIBRNP="$PWD/out/lib/librnp.so"
export GOFLAGS="-mod=readonly -modfile=$PWD/out/go.mod"
go test ./...
CGO_ENABLED=1 go test -race -gcflags=all=-d=checkptr=0 ./...
CGO_ENABLED=0 go build -o rnparmor ./cmd/rnparmor
```

### macOS (Apple Silicon / arm64)

```bash
# one-shot: runs deps -> rnp -> package (default --stage all)
bash scripts/build-macos.sh

# staged mode (for local iteration or CI caching)
bash scripts/build-macos.sh --stage deps
bash scripts/build-macos.sh --stage rnp
bash scripts/build-macos.sh --stage package

# inject app version into Info.plist and binary metadata
bash scripts/build-macos.sh --stage package --version v0.0.1
```

`scripts/build-macos.sh` targets `MACOSX_DEPLOYMENT_TARGET=13.0` (`LSMinimumSystemVersion=13.0`) on Apple Silicon (`arm64`):

- `deps`: builds static `Botan 3.10.0` (using the same 57-module list in `scripts/windows/botan3-modules.txt`, stamped with `.modules-sha256`) and static `json-c 0.19` into `out/deps`.
- `rnp`: builds `librnp.dylib` (`@loader_path/librnp.dylib`) linked statically against Botan and `json-c`, and dynamically against macOS system `/usr/lib/libz` and `/usr/lib/libbz2` plus `-framework Security` (verified via `otool -L` to avoid external Homebrew paths).
- `package`: builds `CGO_ENABLED=0 GOOS=darwin GOARCH=arm64` `rnparmor`, assembles `out/dist/RnpArmor.app` (`Contents/MacOS/rnparmor`, `Contents/MacOS/librnp.dylib`, `Contents/Resources/RnpArmor.icns`, `Contents/Resources/LICENSE`, `Contents/Resources/SHA256SUMS`, `Contents/Resources/licenses/`, with `CFBundleIconFile` in `Info.plist`), verifies icon presence before applying ad-hoc signatures and `codesign --verify --deep --strict`, executes `go test` and `--smoke-test`, and packages `out/rnparmor-macos-arm64.dmg` via `hdiutil create`.

> macOS Gatekeeper note: `RnpArmor.app` is ad-hoc signed and **not Apple-notarized**. Opening it for the first time from Finder may trigger a Gatekeeper warning (use Control-click → Open or System Settings → Privacy & Security if prompted).

### Windows (portable & installer)

```powershell
# default CI fast path: stage pinned prebuilt rnp.dll & runtime DLLs, then package
pwsh -File .\scripts\build-windows.ps1 -Stage prebuilt-rnp
pwsh -File .\scripts\build-windows.ps1 -Stage package

# optional source-build fallback: runs deps -> rnp -> package (default -Stage all)
pwsh -File .\scripts\build-windows.ps1

# coarse source fallback stages
pwsh -File .\scripts\build-windows.ps1 -Stage deps
pwsh -File .\scripts\build-windows.ps1 -Stage rnp
pwsh -File .\scripts\build-windows.ps1 -Stage package

# granular source fallback stages (require Python 3 and Ninja)
pwsh -File .\scripts\build-windows.ps1 -Stage fetch-deps
pwsh -File .\scripts\build-windows.ps1 -Stage botan
pwsh -File .\scripts\build-windows.ps1 -Stage small-deps

# inject app version into rnparmor.exe metadata shown by --smoke-test/About
pwsh -File .\scripts\build-windows.ps1 -Version v0.0.1

# stage + version together
pwsh -File .\scripts\build-windows.ps1 -Stage package -Version v0.0.1
```

Windows dependency staging supports two modes:

- **Default CI prebuilt path (`-Stage prebuilt-rnp`, pinned in `deps/pins.json` as `rnp_windows_portable`)**:
  - Downloads and SHA-256-verifies `r404r/rnp@v0.18.1-win.2` (`rnp-windows-x64-portable.zip`, commit `5ede42bfd49c4992550d3c642d5d1b2286c1da9a`, SHA-256 `5886bf2bcd17ca2f0ed1e959c9e08a21865fc9c4a8bbf42d4dc691a53414361b`, `4,328,958` bytes).
  - Stages `rnp.dll` together with the 6 required sibling runtime DLLs (`botan-3.dll`, `bz2.dll`, `libz.dll`, `MSVCP140.dll`, `VCRUNTIME140.dll`, `VCRUNTIME140_1.dll`) into `out/lib`—excluding `rnp.exe`, `rnpkeys.exe`, `README.txt`, and unused `getopt.dll` (included only if `rnp.dll`'s import table references it)—and bundles all corresponding third-party licenses (`RNP-LICENSE.md`, `RNP-LICENSE-OCB.md`, `sexpp-LICENSE.md`, `vcpkg-botan.txt`, `vcpkg-bzip2.txt`, `vcpkg-zlib.txt`, `vcpkg-dirent.txt`, `vcpkg-getopt-win32.txt`, `nlohmann-json-MIT.txt`, `msvc-runtime-license.txt`, `mygo-MIT.txt`, `purego-Apache-2.0.txt`) into `licenses/` inside both the portable zip and Inno Setup installer.
  - Because the VC143 CRT DLLs sit directly alongside `rnp.dll` and recursive PE import auditing checks `rnparmor.exe` plus every shipped DLL, clean Windows machines do not need a separate MSVC Redistributable install, and `SHA256SUMS` covers `rnp.dll` and all sibling DLLs in the bundle.
- **Optional source-build fallback (`-Stage fetch-deps` / `botan` / `small-deps` / `deps` / `rnp` / `all`)**:
  - Preserved in `scripts/build-windows.ps1` (requires Python 3 and `ninja.exe`). Builds minimized static `Botan 3.10.0` (from the 57-module list in `scripts/windows/botan3-modules.txt`), static `json-c 0.19`, `zlib 1.4`, and `bzip2 1.0.8` plus `dirent 1.24` (`dirent.h`), compiles `rnp.dll` from source, clears any `out/prebuilt-rnp` marker so prebuilt and source DLL sets never mix, and bundles the static-build license texts into `licenses/`.

`scripts/build-windows.ps1` supports the following `-Stage` values:

1. `prebuilt-rnp`: download, SHA-256-verify, and extract pinned `r404r/rnp@v0.18.1-win.2` (`rnp_windows_portable`), validate `dumpbin /imports rnp.dll`, publish `rnp.dll` + required sibling runtime DLLs into `out/lib`, and stage prebuilt license texts into `out/prebuilt-rnp/licenses`
2. `fetch-deps`: *(source fallback)* download, checksum-verify, and extract `Botan 3.10.0`, `json-c 0.19`, `zlib 1.4`, `bzip2 1.0.8`, and `dirent 1.24` into `out/src` (skipped when `out/deps` hot cache is complete)
3. `botan`: *(source fallback)* build and install minimized static `Botan 3.10.0` into `out/deps/botan` (stamped with `.modules-sha256`)
4. `small-deps`: *(source fallback)* build and install static `json-c`, `zlib`, and `bzip2` into `out/deps`, stage `dirent.h`, and cache dependency licenses under `out/deps/licenses`
5. `deps`: *(source fallback)* execute `fetch-deps -> botan -> small-deps`
6. `rnp`: *(source fallback)* clear `out/prebuilt-rnp`, build static-linked `rnp.dll` into `out/win-build/rnp-dll/rnp.dll`, and publish it to `out/lib`
7. `package`: generate temporary `cmd/rnparmor/rsrc_windows_amd64.syso` from `assets/icons/rnparmor.ico` via `cmd/genwinres`, build `rnparmor.exe` with `-H=windowsgui`, clean up the temporary `.syso`, copy `*.dll` from `out/lib`, `LICENSE`, and `licenses/`, verify `Windows GUI` PE subsystem, `.rsrc` section (`dumpbin /headers`), and recursive PE imports across `rnparmor.exe` + all bundled DLLs (`DEPENDENCIES.txt`), generate `PORTABLE.txt` and `SHA256SUMS` (covering all packaged files including `rnp.dll` and sibling DLLs), run `go test` against packaged `rnp.dll` with `PATH` restricted to `System32`, run `--smoke-test --smoke-out` and the bounded GUI probe, and produce the portable zip, Inno Setup 6 installer (`SetupIconFile=..\..\assets\icons\rnparmor.ico`), and report
8. `all`: *(source fallback default)* execute `deps -> rnp -> package`

The `package` stage creates `out\dist\rnparmor-windows-amd64`, builds the installer via `packaging/windows/rnparmor.iss` (explicitly packaging `rnparmor.exe`, `*.dll`, `SHA256SUMS`, `LICENSE`, `PORTABLE.txt`, `DEPENDENCIES.txt`, and `licenses\*`) + Inno Setup 6 (`ISCC.exe`), and executes:

1. `dumpbin /headers` check confirming `rnparmor.exe` targets the `Windows GUI` subsystem (recorded in `out\windows-report.txt`) and contains the `.rsrc` icon resource section
2. `go test -count=1 -timeout 20m ./internal/loadlib/ ./internal/rnp/ ./cmd/rnparmor/` with `RNPARMOR_LIBRNP` pointing to the packaged `rnp.dll` and `PATH` restricted to `System32`
3. `rnparmor.exe --smoke-test --smoke-out <path>` (verifying `status=ok`, `app_version=<Version>`, and `i18n=ok`)
4. a bounded GUI process probe

Outputs: `out\rnparmor-windows-amd64.zip`, `out\rnparmor-windows-amd64-setup.exe` (default per-user non-admin install with `PrivilegesRequired=lowest`, Start Menu entry, optional desktop shortcut, and standard uninstaller), and `out\windows-report.txt`.

## CI

Workflow: `.github/workflows/smoke.yml`

- `linux` job:
  - dependency cache on `out/deps`
  - pinned `librnp` build + `go test -race` + `CGO_ENABLED=0` build
- `windows-portable` job:
  - caches `out/cache/rnp-windows-x64-portable.zip` via `actions/cache@v4` with key `${{ runner.os }}-rnp-windows-portable-v1-${{ hashFiles('deps/pins.json') }}`
  - defaults CI to `-Stage prebuilt-rnp` (`r404r/rnp@v0.18.1-win.2`, SHA-256-verified) followed by `-Stage package` (keeping source-build stages in `scripts/build-windows.ps1` as optional fallback)
  - uploads `out/rnparmor-windows-amd64.zip`, `out/rnparmor-windows-amd64-setup.exe`, and `out/windows-report.txt`
- `macos-arm64` job (`runs-on: macos-15`):
  - dependency cache on `out/deps` with key `${{ runner.os }}-arm64-deps-v1-${{ hashFiles('deps/pins.json', 'scripts/windows/botan3-modules.txt', 'scripts/build-macos.sh') }}`
  - staged macOS flow (`deps -> save cache -> rnp -> package`)
  - uploads `out/rnparmor-macos-arm64.dmg`

Workflow: `.github/workflows/release.yml`

- triggers:
  - `push` tags matching `v*`
  - `workflow_dispatch` (optional `tag` input)
- jobs:
  - `linux-portable`: build/test/package `rnparmor-linux-amd64.tar.gz` (including `rnparmor.png` from `assets/icons/rnparmor.png`)
  - `windows-portable`: caches `out/cache/rnp-windows-x64-portable.zip` (`${{ runner.os }}-rnp-windows-portable-v1-${{ hashFiles('deps/pins.json') }}`) and runs `-Stage prebuilt-rnp` followed by `-Stage package -Version "${{ steps.tag.outputs.value }}"` (source stages remain in `scripts/build-windows.ps1` as fallback) to produce `rnparmor-windows-amd64.zip`, `rnparmor-windows-amd64-setup.exe`, and `windows-report.txt`
  - `macos-arm64` (`runs-on: macos-15`): uses the same `arm64-deps-v1` cache key and staged sequence (`deps -> save cache -> rnp -> package --version "${{ steps.tag.outputs.value }}"`) to produce `rnparmor-macos-arm64.dmg`
  - `publish-release`: on all three platform jobs green, creates/updates GitHub Release and uploads `rnparmor-macos-arm64.dmg`, `rnparmor-linux-amd64.tar.gz`, `rnparmor-windows-amd64-setup.exe`, `rnparmor-windows-amd64.zip`, `windows-report.txt`, and `rnparmor-${TAG}-SHA256SUMS.txt`

Workflow: `.github/workflows/linux-screenshot.yml`

- triggers:
  - `workflow_dispatch` (optional `commit_screenshots` boolean, non-`main` branches only)
  - `pull_request` modifying `scripts/capture-linux-screenshots.sh`, `.github/workflows/linux-screenshot.yml`, `assets/icons/**`, `cmd/rnparmor/**`, or `cmd/seeddemo/**`
- `linux-screenshot` job (`runs-on: ubuntu-latest`):
  - builds pinned `librnp.so`, `rnparmor`, and `seeddemo`, runs `scripts/capture-linux-screenshots.sh` under `Xvfb` + `openbox`, uploads `rnparmor-linux-screenshots` (`out/screenshots/*.png`), and optionally commits the 11 `docs/screenshots/rnparmor-linux-*.png` images on non-`main` branches

## Security & Operational Boundaries

- Dynamic library loading is constrained and integrity-checked.
- No implicit default keyring read/write path.
- Passphrase callback re-entry is blocked by design; startup starts with an empty passphrase (no pre-filled default), UI passphrase and password inputs default to masked mode with a `rnpPassEye` reveal toggle (auto-resetting on modal open, close, and submit), secret-key clipboard copies use concealed mode, and error/alert notices redact in-memory passphrases (`••••`) and `BEGIN PGP PRIVATE` / `BEGIN PGP SECRET` blocks (`The details were hidden because they may contain key material.`). When both passphrase fields in `+ New Key` are intentionally left empty to generate a `No Passphrase` key, secret key packets are stored unencrypted on disk (with `0600` permissions on Unix); reserve unprotected secret keys for isolated local/automated testing or scenarios where plaintext-at-rest risk is acceptable, and use a strong passphrase for everyday primary keys.
- Large input/output caps are enforced in memory paths.
- Portable test guidance remains: do not use real production keys/passphrases in this stage.

## Repository Status Notes

- `v0.1.14` keeps the **Name / Email** width you set in the Keys table for the current session. Drag the right edge of the column header to narrow it to 120 logical pixels. Before the first manual adjustment, the column uses the available space, and the table continues to fill the pane. [PR #59](https://github.com/r404r/RnpArmor/pull/59)
- `v0.1.13` shows the algorithm, curve, and bit count for primary keys and subkeys in the Keys list and details. The details show the primary curve and the curve of librnp's default encryption subkey when both are available. Long labels wrap to keep the status and selection outline visible at the default split. [PR #58](https://github.com/r404r/RnpArmor/pull/58)
- `v0.1.12` keeps the Keys list against the divider as the pane grows and gives the extra width to **Name / Email**. Shrinking the window after moving the divider to its right limit keeps the selection outline visible when the columns fit. Independent Linux window testing covered all three languages and horizontal scrolling in narrow panes. [PR #57](https://github.com/r404r/RnpArmor/pull/57)
- `v0.1.11` adds **Help → User Guide** above **About**. The default browser opens the Chinese guide in the Chinese interface and the English guide in the English and Japanese interfaces. The Portable Keyring **?** still opens its own section. Independent Linux window testing covered all three languages. [PR #56](https://github.com/r404r/RnpArmor/pull/56)
- `v0.1.10` lets you automatically match or explicitly select a private key in Text Studio and File Workbench. A message password is available when the message supports it. Decryption asks only for the private-key or subkey passphrase it needs. Truncated messages produce no plaintext, and file saves preserve existing targets. Independent Linux window testing covered both workspaces in all three languages, including cancellation. [PR #55](https://github.com/r404r/RnpArmor/pull/55)
- `v0.1.9` keeps New Key, workspace selection, filters, and search visible while the key table and detail pane resize with the window and scroll independently. When space is tight, secondary commands move into **More actions**. Independent Linux window testing covered all three languages and the Japanese layout at 200% text size with high contrast. [PR #54](https://github.com/r404r/RnpArmor/pull/54)
- `v0.1.8` makes the selected workspace tab and key filter easier to see. Subkey groups start expanded, have individual count and collapse controls, and temporarily expand to show search matches. Clearing search restores manual collapse choices. All three key filters now show gray rows for expired and revoked keys, pale purple rows for valid primary keys with subkeys, and selection outlines that preserve row colors. Public-only subkeys in secret-key groups keep their original background. With larger system text, key names stay on one line and the table can scroll sideways. [PR #52](https://github.com/r404r/RnpArmor/pull/52) · [PR #53](https://github.com/r404r/RnpArmor/pull/53)
- `v0.1.7` shades expired or revoked secret-key rows gray and valid primary keys with subkeys light purple in **My Keys**. The selection outline preserves the row color, and high-contrast mode marks expired and revoked secret keys with a top rule. The status text stays visible at the default split in short key ID mode. The native interface was independently tested in all three languages on Linux. [PR #51](https://github.com/r404r/RnpArmor/pull/51)
- `v0.1.6` lets you select several OpenPGP key files in one native import dialog. Accepted files are saved together. Empty or invalid key files are skipped and named. Cancel and file read errors leave the keyring unchanged. The native selection and import flow was independently verified on Linux. [PR #50](https://github.com/r404r/RnpArmor/pull/50)
- `v0.1.5` decodes folded Outlook MSG headers, separates decryption and verification results, and lets you preview, import and verify a matching public key from the current message layer or a local file. Classic Outlook export still needs native retesting. [PR #48](https://github.com/r404r/RnpArmor/pull/48)
- `v0.1.4` adds offline OpenPGP mail decryption and verification for `.eml` and `.msg` in the File Workbench, with key selection, cancelable processing, and attachment saving and drag-out. Linux desktop testing covered Thunar and Dolphin. Native verification in classic Outlook, Explorer, and Finder remains on the backlog. [PR #46](https://github.com/r404r/RnpArmor/pull/46) · [Native verification TODO](docs/FEATURE_TODO.md#待补原生环境手动验收)

- `v0.1.3` ([PR #43](https://github.com/r404r/RnpArmor/pull/43)) lets the signer export the certified public key after signing a user ID. The holder can preview new certifications and accompanying changes, then merge them into an existing matching key. The merge updates only the workspace's public keyring.

- `v0.1.2` ([PR #39](https://github.com/r404r/RnpArmor/pull/39)) lets you record and clear a workspace-only check for selected user IDs after comparing the full primary-key fingerprint. The record stays in the workspace folder. It does not travel with a public key export or affect signature verification.

- `v0.1.1` ([PR #40](https://github.com/r404r/RnpArmor/pull/40)) shows existing user ID certification revocations and adds a pale green **Signed by my key** badge to eligible third-party certifications. The key detail distinguishes valid, withdrawn, expired, and uncertain states. Badges update on expiry and stay hidden if the workspace key list cannot be refreshed.

- `v0.1.0` ([PR #38](https://github.com/r404r/RnpArmor/pull/38)) adds a [feature research backlog](docs/FEATURE_TODO.md) and project rules for recording deferred work, reviewing entries after implementation, and documenting the release version. The desktop features are the same as in `v0.0.15`.

- `v0.0.1`–`v0.0.15` have been released across macOS (`arm64`), Linux (`amd64`), and Windows (`amd64`): `v0.0.2` added Apache-2.0 licensing ([`LICENSE`](LICENSE)), Linux runtime screenshots, multi-platform application icons, and the bilingual user guides ([`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) / [`docs/USER_GUIDE.zh-CN.md`](docs/USER_GUIDE.zh-CN.md)); `v0.0.3` fixed the GUI action deadlock and keyring persistence edge cases; `v0.0.4` shipped Phase 1 (master-detail Key Manager, 16/40-char ID switch, masked New Key dialog, public-only empty-passphrase startup, native folder picker) and Phase 2 (`cmd/rnparmor/studio_ui.go` recipient/signer pickers, masked symmetric passphrase, native file `Browse...` / `Save As...` dialogs), plus release upload hardening; `v0.0.5` delivered PR #14 (`+ New Key` algorithm presets, curve/size linking, tri-lingual tips, `Primary Key / Subkey` terminology, `TestKeygenPresetsSyncAndTips`) and PR #15 (`cmd/rnparmor/subkey_ui.go`, left-pane hierarchical collapsible subkey tree, full subkey lifecycle `AddSubkey`/`SetKeyExpiration`/`RevokeKey`/`DeleteSubkey`, `TestSubkeyLifecycle`, `TestSubkeyTableExpiryUsageAndCatalog`, and expanded `TestUIStateActionsEndToEnd`); `v0.0.6` delivered PR #16 (RFC 4880 empty-passphrase unprotected key generation, `No Passphrase` badges, optional passphrases across subkey lifecycle and crypto flows, `TestEmptyPassphraseKeyLifecycle`, and `TestUIStateEmptyPassphraseLifecycle`); `v0.0.7` delivered PR #17 (`cmd/rnparmor/feedback_ui.go`, pinned bottom status bar, click-to-copy library path toast, Scheme A graded result notifications, `TestI18nComplete`, `TestStatusBarAndFeedback`) and PR #18 (`cmd/rnparmor/style_ui.go` light Fluent theme honoring system high-contrast/text-scale/accent preferences, `#edf1f7`/Windows 11 Mica canvas + white `rnpCard` panels, raised gradient/1-DIP-press buttons, Windows/Linux integrated menu bar vs macOS system menu bar, `mygo/plugins/glass` frosted popovers/menus/toasts, `TestFluentGlassChrome`); `v0.0.8` shipped PR #19 (`cmd/seeddemo`, 11 refreshed Linux runtime demo screenshots embedded across the bilingual docs) and PR #20 (`rnpPassEye` show/hide toggles in `+ New Key`, live/submit mismatch blocking, `GenerateKeyWithSpec` migration to `librnp` `rnp_op_generate_*` for real `Never` & duration expiration, `TestGenerateKeyExpiration`, and expanded `TestKeyManagerFilterSearchSortAndForms`); `v0.0.9` delivered PR #21 (`passphraseRow` / `rnpPassEye` show/hide toggles across all 8 app-wide password inputs + `TestPassphraseEyeEverywhere`), PR #22 (Windows prebuilt `r404r/rnp@v0.18.1-win.2` CI pipeline via `-Stage prebuilt-rnp` with sibling runtime DLLs, licenses, `SHA256SUMS`, and recursive PE import audit), and PR #23 (`v0.0.9` Linux demo screenshot refresh across bilingual docs); `v0.0.10` delivered PR #24 (standard macOS Application menu with `About`, `Services`, `Hide`/`Hide Others`/`Show All`, and `Cmd+Q`-bound `Quit`, tri-lingual quit confirmation dialog with active-operation warning for macOS `Cmd+Q` / Application `Quit` / Dock `Quit` and cross-platform `File → Quit`, unblocked `SessionEnding` / `×` / Linux `SIGTERM`, plus `TestMenuTemplateForOS` and `TestQuitConfirmState`); `v0.0.11` delivered PR #26 (four-task Text Studio and File Workbench, mutually exclusive password or public-key encryption with a confirm-password field, in-page decrypt and sign passphrases, hybrid encryption kept in Advanced and off by default, tri-lingual labels, and refreshed Linux screenshots). `v0.0.12` delivered PR #28 (when the launch directory is the filesystem root, including macOS Finder or Dock `/`, the portable keyring workspace defaults to the current user's home; otherwise the startup directory is kept; workspace, language, last tab, pane splits, cipher, compression, and the Packet JSON switch persist in a config file, and the passphrase is not stored). `v0.0.13` delivered PR #30 (publish a public key to `keys.openpgp.org`, which emails only unpublished addresses, or to `keyserver.ubuntu.com` after a cannot-undo warning; search by email, a 16-character key ID, or a full fingerprint, and import only after confirmation without marking the key trusted) and PR #31 (certify another person's user IDs from the key detail, default level generic, after the full fingerprint is compared character by character, without marking the key trusted or uploading it). `v0.0.14` delivered PR #33 (the keyserver search window is modal to the main window, the query is about three lines tall, Search sits above a frame labeled Search results, and Close is at the bottom right). `v0.0.15` delivered PR #35 (Portable Keyring no longer has a passphrase field; a protected secret is asked once when copying, exporting, exporting a revocation certificate, or signing or decrypting; the card's top-right ? opens this page's user guide).

- Desktop manual UX validation—including Windows 10/11 Chinese IME, high-DPI, and Inno Setup installer flow, plus macOS Apple Silicon first-launch Gatekeeper handling—remains environment-dependent and must be confirmed in dedicated manual runs.

## License

- RnpArmor is licensed under the **Apache License, Version 2.0** (`Copyright 2026 r404r`); see [`LICENSE`](LICENSE) for the full text.
- Distributed bundle license locations:
  - Windows (`rnparmor-windows-amd64.zip`, `rnparmor-windows-amd64-setup.exe`) and Linux (`rnparmor-linux-amd64.tar.gz`): `LICENSE` and `licenses/` at the bundle root.
  - macOS (`rnparmor-macos-arm64.dmg` / `RnpArmor.app`): `RnpArmor.app/Contents/Resources/LICENSE` and `RnpArmor.app/Contents/Resources/licenses/`.

## Third-Party and Pins

See:

- `deps/pins.json`
- `third_party/NOTICES.md`
- bundled `LICENSE` and `licenses/`
