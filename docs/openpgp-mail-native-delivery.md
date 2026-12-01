# OpenPGP mail native delivery

Attachment saving and native delivery use a read lease over the existing in-memory attachment. No native offer creates a temporary file. Closing the application or clearing the message cancels the lease and waits for started local writes to close and clean up before the worker reports back to the UI. The Save dialog numbers conflicts. When a native receiver supplies an exact destination, the application creates that path exclusively and does not substitute a different filename.

## Implemented adapters

- **Windows OLE** starts from the MyGo row's native pointer gesture and runs its own narrow data object on the main STA. It offers one Unicode file descriptor and a read-only stream at index zero. A receiver can negotiate the descriptor and obtain a stream handle before release. Reading returns a pending error until OLE accepts the drop. An asynchronous consumer can retain the bytes through `IDataObjectAsyncCapability`, with release on `EndOperation` or cancellation. Explorer behavior requires a Windows run, including cleanup of a destination it owns if a stream is interrupted. [Windows Shell transfer protocol](https://learn.microsoft.com/en-us/windows/win32/shell/datascenarios)
- **macOS AppKit** uses the app's native window and pointer event to start an `NSDraggingSession` with an `NSFilePromiseProvider`. Filename negotiation reads metadata alone. The provider keeps its delegate alive until after the session so Finder can request the file on the provider's operation queue. Delivery uses the coordinated URL supplied to the write callback. Finder behavior requires a macOS run. [Apple file-promise write callback](https://developer.apple.com/documentation/appkit/nsfilepromiseproviderdelegate/filepromiseprovider(_:writepromiseto:completionhandler:))
- **Linux GTK/X11** uses a fresh native selection response for each X Direct Save request. Preflight cannot write. After the native drop signal, the adapter copies in the background to the negotiated path while the GTK loop remains available for cancel and close. It responds with success once the file has been written and closed. A collision produces a visible failure and leaves the existing file untouched. A file manager that cancels after a negative preflight can still use the Save workflow. [X Direct Save protocol](https://www.freedesktop.org/specifications/xds/)

MyGo v0.10.0 binds its existing incoming Windows and macOS targets to the native content surface. The public hover event carries a Boolean and its file paths arrive with the drop event. A narrow upstream extension can preserve paths captured from `CF_HDROP` during OLE `DragEnter`, and file URLs from AppKit's `draggingPasteboard` during `draggingEntered:`. The extension needs to pair paths with a drag generation, clear them on leave, and pass them to the UI without accepting any file contents. The existing GTK/X11 adapter asks asynchronously for `text/uri-list` during hover and validates the eventual drop again. [MyGo v0.10.0 drag and drop](https://github.com/egoist/mygo/blob/v0.10.0/docs/ui/drag-and-drop.md)

MyGo's proposed passive `FileDragHover` method reports a Boolean. The mail drop zone needs local paths when the source offers them, so it can flag unsupported extensions before release. Use a temporary Go module file with an isolated copy of MyGo v0.10.0 to test the metadata extension. For a platform package built with that extension, run the build and adapter tests with the same module file. Record the Explorer or Finder behavior separately. [MyGo passive hover proposal](https://github.com/egoist/mygo/pull/2607)

The [Windows metadata patch](../third_party/patches/mygo-v0.10.0-file-drag-paths.patch) reads a bounded list of `CF_HDROP` names during `DragEnter`. The drop zone uses the snapshot only for its hover message. Leaving clears it, and dropping still reads the delivered names. The Windows package script applies the patch to a build-local copy of the pinned module and uses the same temporary module file for build and tests. An unpatched MyGo build can still validate the files delivered by the drop and asks the user to wait for validation during hover.

## Wayland and KDE KIO

KIO already has a destination-directory protocol for file promises from Ark. Its `DropJob` detects the two formats `application/x-kde-ark-dndextract-service` and `application/x-kde-ark-dndextract-path`, then calls `org.kde.ark.DndExtract.extractSelectedFilesTo` over the local session bus with the drop location. It sends a directory and waits for the method reply. [KIO DropJob source](https://github.com/KDE/kio/blob/be4883bd816fa5737ee8cf5153936a771e8c8270/src/widgets/dropjob.cpp)

On Wayland, the application offers COPY and exports a short-lived, one-shot destination request on the local session bus. The MIME negotiation exposes the bus name, and a native COPY drop is required before GTK supplies the unlisted object path. The receiver sends a local directory. The adapter uses the same sanitization, exclusive file creation, and numeric suffixes as Save, then returns the actual write result. A canceled or rejected drop expires the offer. Closing waits for any pending filesystem cleanup. The Save action remains available without a compatible drop target.

The protocol tests use a private D-Bus session and synthetic attachments. The compositor and Dolphin or another KIO receiver still need desktop verification. Run the protocol test with:

```sh
RNPARMOR_TEST_KIO_BUS=1 dbus-run-session -- go test -mod=readonly ./cmd/rnparmor -run '^TestMailKIOBus$'
```

## Passphrase input boundary

The mail prompt holds committed text in one editable UTF-8 byte buffer, masks the field, and omits its undo history and plain-text readback. Growth, deletion, and dismissal clear app-owned storage. Submit moves the same buffer to the processor callback, which owns clearing it after use. MyGo and the OS can supply transient immutable strings for key input, IME commits, and user-initiated paste. The application cannot wipe those copies or the user's clipboard.
