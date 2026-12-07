# OpenPGP mail native delivery

Attachment saving and native delivery use a read lease over the existing in-memory attachment. No native offer creates a temporary file. Closing the application or clearing the message cancels the lease and waits for started local writes to close and clean up before the worker reports back to the UI. The Save dialog numbers conflicts. When a native receiver supplies an exact destination, the application creates that path exclusively and does not substitute a different filename.

## Implemented adapters

- **Windows OLE** starts from the MyGo row's native pointer gesture and runs its own narrow data object on the main STA. It offers one Unicode file descriptor and a read-only stream at index zero. A receiver can negotiate the descriptor and obtain a stream handle before release. Reading returns a pending error until OLE accepts the drop. An asynchronous consumer can retain the bytes through `IDataObjectAsyncCapability`, with release on `EndOperation` or cancellation. The adapter reports a failed extraction once and treats cancellation separately. A missing COPY effect does not confirm that a file was saved. Explorer behavior requires a Windows run, including cleanup of a destination it owns if a stream is interrupted. [Windows Shell transfer protocol](https://learn.microsoft.com/en-us/windows/win32/shell/datascenarios), [OLE completion result](https://learn.microsoft.com/en-us/windows/win32/api/shldisp/nf-shldisp-idataobjectasynccapability-endoperation)
- **macOS AppKit** uses the app's native window and pointer event to start an `NSDraggingSession` with an `NSFilePromiseProvider`. Filename negotiation reads metadata alone. The provider keeps its delegate alive until after the session so Finder can request the file on the provider's operation queue. Delivery uses the coordinated URL supplied to the write callback. A canceled, closed, or expired offer releases the attachment. Only the write callback can claim it, once. Finder behavior requires a macOS run. [Apple file-promise write callback](https://developer.apple.com/documentation/appkit/nsfilepromiseproviderdelegate/filepromiseprovider(_:writepromiseto:completionhandler:))
- **Linux GTK/X11** uses a fresh native selection response for each X Direct Save request. Preflight cannot write. After the native drop signal, the adapter copies in the background to the negotiated path while the GTK loop remains available for cancel and close. It responds with success once the file has been written and closed. A collision produces a visible failure and leaves the existing file untouched. A file manager that cancels after a negative preflight can still use the Save workflow. [X Direct Save protocol](https://www.freedesktop.org/specifications/xds/)

The current package build uses MyGo v1.0.0-beta.4, which already loads GTK 4. This GTK 3 drag-out bridge is not opened in that process, because loading `libgtk-3.so.0` aborts the window. X11 Direct Save and Wayland KIO wait for a GTK 4 port. MyGo's own drop path still delivers files.

## Incoming file path metadata

The package scripts build pinned MyGo `v1.0.0-beta.4` and do not apply `third_party/patches/mygo-v0.10.0-*.patch`. Those patches do not apply to this MyGo. Hover does not receive local paths. The drop still receives the paths MyGo delivers. The paragraphs below describe the v0.10.0 patches and are not the current build. The Linux drag-out bridge above is also not loaded.

The stock MyGo v0.10.0 build reports whether a file is hovering. The workbench shows that it will check the file on release. The application always checks the paths delivered by the actual drop before opening a message. On GTK, the application also requests the URI list for the active hover.

The [AppKit patch](../third_party/patches/mygo-v0.10.0-appkit-file-drag-paths.patch) reads only advertised `public.file-url` metadata and resolves Finder's file reference URLs. It caches paths for one native drag sequence, clears them on exit and drop, and leaves the original pasteboard read on drop in place. The macOS package script applies both patches to a build-local copy of MyGo and checks AppKit path handling with that same temporary module file. The patch is covered by the [MyGo MIT notice](../third_party/licenses/mygo-MIT.txt).

To reproduce, apply the shared `mygo-v0.10.0-file-drag-paths.patch` from the integration branch first, followed by the AppKit patch, to an isolated copy of the pinned MyGo module. Set a `replace github.com/egoist/mygo => <copy>` in a temporary copy of RnpArmor's modfile and build with `-modfile`. The Darwin test `TestFilePathFromHoverURL` is independent of the desktop and can be run on macOS. The shared `TestFileDragPaths` checks hover state and drop with distinct paths without opening a window. Real Finder hover and drag out still need macOS desktop verification.

MyGo's proposed passive `FileDragHover` method reports a Boolean. The mail drop zone needs local paths when the source offers them, so it can flag unsupported extensions before release. Use a temporary Go module file with an isolated copy of MyGo v0.10.0 to test the metadata extension. For a platform package built with that extension, run the build and adapter tests with the same module file. Record the Explorer or Finder behavior separately. [MyGo passive hover proposal](https://github.com/egoist/mygo/pull/2607)

The [Windows metadata patch](../third_party/patches/mygo-v0.10.0-file-drag-paths.patch) reads a bounded list of `CF_HDROP` names during `DragEnter`. The drop zone uses the snapshot only for its hover message. Leaving clears it, and dropping still reads the delivered names. The Windows package script applies the patch to a build-local copy of the pinned module and uses the same temporary module file for build and tests. An unpatched MyGo build can still validate the files delivered by the drop and asks the user to wait for validation during hover.

## Wayland and KDE KIO

KIO already has a destination-directory protocol for file promises from Ark. Its `DropJob` detects the two formats `application/x-kde-ark-dndextract-service` and `application/x-kde-ark-dndextract-path`, then calls `org.kde.ark.DndExtract.extractSelectedFilesTo` over the local session bus with the drop location. It sends a directory and waits for the method reply. [KIO DropJob source](https://github.com/KDE/kio/blob/be4883bd816fa5737ee8cf5153936a771e8c8270/src/widgets/dropjob.cpp)

On Wayland, the application offers COPY and exports a short-lived, one-shot destination request on the local session bus. The MIME negotiation exposes the bus name, and a native COPY drop is required before GTK supplies the unlisted object path. The receiver sends a local directory. The adapter uses the same sanitization, exclusive file creation, and numeric suffixes as Save, then returns the actual write result. A canceled or rejected drop expires the offer. Closing waits for any pending filesystem cleanup. The Save action remains available without a compatible drop target.

Desktop tests used Dolphin 23.08.5 with KIO 5.115.0 on Weston 13. The 37-byte attachment matched the source checksum after a drop into a new directory or a directory with an existing file of the same name. Canceling or choosing a read-only destination produced no attachment. Headless protocol tests use a private D-Bus session and synthetic attachments.

```sh
RNPARMOR_TEST_KIO_BUS=1 dbus-run-session -- go test -mod=readonly ./cmd/rnparmor -run '^TestMailKIOBus$'
```

## Passphrase input boundary

The mail prompt holds committed text in one editable UTF-8 byte buffer, masks the field, and omits its undo history and plain-text readback. Growth, deletion, and dismissal clear app-owned storage. Submit moves the same buffer to the processor callback, which owns clearing it after use. MyGo and the OS can supply transient immutable strings for key input, IME commits, and user-initiated paste. The application cannot wipe those copies or the user's clipboard.
