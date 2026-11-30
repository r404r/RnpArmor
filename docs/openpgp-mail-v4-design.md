# OpenPGP mail file processing

## Scope

The File Workbench gets a dedicated mail area for opening or dropping one EML or Outlook MSG. Other encryption, signing, and key management features keep their entry points. EML and MSG, native attachment drag-out, saving selected or all attachments, cancellation, and multiple-key selection are all part of the first delivery. Preserve the supplied fixture README and check its expectations alongside the full fourteen-case v4 acceptance list.

## Input and verification

- Parse EML with Go's mail and MIME libraries. Use a boundary reader that retains each signed MIME entity's original header and encoded body bytes. Apply RFC 3156 line ending canonicalization where required. Verify the MIME entity before decoding its transfer encoding or character set for display. Parse nested encryption and signatures recursively with bounded input, decoded data, depth, and part counts. Let the user choose between nested attached messages when they can be processed separately.
- Read MSG's OLE container with a pinned release of the pure Go `github.com/richardlehane/mscfb` and map the MAPI properties and attachment streams needed by this feature. Recover intact OpenPGP ciphertext, clear-signed armor, or the original MIME entity and its detached signature. Pass these to the same OpenPGP processing path as EML. A detached signature without recoverable original signed bytes gets a format-specific error that recommends saving EML. Use the MAPI properties for display metadata and for ordinary messages.
- Keep OpenPGP packet inspection, decryption, integrity checks, and signature verification in the existing pinned librnp. Collect every signature's cryptographic status and the matching signer metadata. Report mathematical verification and the signing key's expiry or revocation separately. Preserve unsuccessful and unchecked verification results even when authenticated ciphertext decrypts successfully. Present the signature conclusion ahead of the body, and show a warning in the body when a signature failed or could not be checked.
- Derive recipients and signers from packet IDs or fingerprints. Resolve to the corresponding primary key and subkey in the current local workspace. Try the selected candidate or eligible default fingerprint first, then deterministic automatic matches. Email and user ID are only local lookup hints and never establish identity. When automatic matching cannot find an eligible secret key, allow a local candidate retry and show the recipients. Fixture 08 contains an encryption subkey ID, `D49F819B2F11BDED`. The supplied Bob public key links that subkey to the expected primary ID `1023F257FE6E5B6E`. Show both when that mapping is available locally. Without it show the actual packet ID.
- Supply passphrases for the applicable key only when librnp asks for one. A failed attempt can be retried. Store only the default key fingerprint in existing application preferences. A workspace change invalidates active prompts and in-flight results.

## Desktop and native file delivery

- Run parsing and cryptography off the UI thread, with a dedicated worker process when needed to interrupt a blocked native operation. Reuse the application binary's worker entry point and use bounded pipes, keeping mail, plaintext and passphrases out of command lines, logs and temporary files. Kill and reap a canceled worker. Clear owned confidential buffers, discard stale results, and return the drop area to its idle state. Keep 50 MB decoded attachments supported even after MIME and OpenPGP transport encoding.
- Use MyGo's native drop target for enter, over, leave and drop. Extend the platform adapter if the current backend supplies file names only at drop and cannot report unsupported types during hover. All drag state, warnings and error results must remain usable in English, Simplified Chinese and Japanese.
- Format HTML with a restricted local renderer that cannot execute scripts or load remote resources, navigate, or resolve external URLs. Plain text and safe formatted HTML are separate body views. Never materialize plaintext until the user chooses to save or drops an attachment at a filesystem destination.
- Use OS file transfer contracts for outbound attachments. On Windows provide a named virtual file through OLE FileDescriptor/FileContents. On macOS use an AppKit file promise. On Linux verify an accepted-drop destination contract with the actual desktop file manager. For an X11 recipient supporting Direct Save, honor the destination only after drop. For Wayland test delivery with the environment's file-transfer protocol and use the v4 conditional, immediately cleaned staging directory only if truly needed and compatible with the receiver. Use the same file sanitization and no-overwrite path across delivery methods. Never count a path-only mock or internal drag as a passing system drop.
- Single and batch saves write safe basenames. For a collision pick the next available numbered name without replacing a file. Cancellation leaves completed files in place and lists them with any errors. Warn before the first plaintext save or drag delivery.

## Verification and dependencies

Use fixed librnp v0.18.1, Botan, and json-c in an isolated workspace. No additional OpenPGP implementation. Add standards-aligned synthetic cases for unsupported and lossy inputs, signature and key states, nested messages, multiple keys, three attachments, and cancellation with a 50 MB attachment. Retain supplied test keys outside the repository and publication artifacts. Test real drag operations on each supported native backend. For Outlook fixtures, record whether Outlook itself saved the sample or whether the MSG was generated from the format specification.

- [RFC 3156 OpenPGP/MIME](https://datatracker.ietf.org/doc/html/rfc3156)
- [Microsoft Outlook MSG file format](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxmsg/)
- [Microsoft CFB reader for Go](https://github.com/richardlehane/mscfb)
- [librnp v0.18.1 public ABI](https://github.com/rnpgp/rnp/blob/v0.18.1/include/rnp/rnp.h)
- [MyGo drag and transfer APIs](https://github.com/egoist/mygo/blob/v0.10.0/docs/data-transfer.md)
- [Windows Shell virtual file formats](https://learn.microsoft.com/en-us/windows/win32/shell/clipboard#cfstr_filedescriptor)
- [AppKit file promise callback](https://developer.apple.com/documentation/appkit/nsfilepromiseproviderdelegate/filepromiseprovider(_:writepromiseto:completionhandler:))
