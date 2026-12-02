package rnp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// MaxInput is the largest plaintext or detached input this slice reads.
	MaxInput = 32 << 20
	// MaxOutput is the memory cap passed to rnp_output_to_memory.
	MaxOutput = 40 << 20
)

var (
	ErrExists   = errors.New("refusing to overwrite an existing file")
	ErrTooLarge = errors.New("input exceeds the memory limit")
	ErrEmpty    = errors.New("input is empty")
	ErrRelative = errors.New("path must be absolute")
	// ErrWorkspaceChanged means the public or secret ring changed after this
	// operation read it. The save did not write. A program that ignores the
	// workspace lock is outside this check.
	ErrWorkspaceChanged = errors.New("workspace key ring changed before save")
	// ErrAtomicUnsupported means this feature cannot publish the output
	// on the current system without replacing an existing file. The older
	// copy is not used for this output.
	ErrAtomicUnsupported = errors.New("atomic no-replace publish is not available on this system")
)

// stageBeforeBody runs after the temp handle is owned and before chmod,
// write, or sync. Tests inject a failure there. Nil in the app.
var stageBeforeBody func(st *DecryptStage) error

func readLimited(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%w: %s", ErrRelative, path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	if info.Size() == 0 {
		return nil, ErrEmpty
	}
	if info.Size() > MaxInput {
		return nil, ErrTooLarge
	}
	return os.ReadFile(path)
}

// ReadRegularLimited opens path without following a symlink, checks that the
// handle is a regular file, and stops at MaxInput+1 bytes.
func ReadRegularLimited(path string) ([]byte, error) {
	return ReadRegularLimit(context.Background(), path, MaxInput)
}

// ReadRegularLimit reads one regular file through the open handle.
// It stops after limit+1 bytes so a growing file cannot pass the check
// that was made on an earlier stat. A canceled ctx abandons the buffer.
func ReadRegularLimit(ctx context.Context, path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%w: %s", ErrRelative, path)
	}
	if limit < 0 {
		return nil, ErrTooLarge
	}
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readCapLimit(ctx, f, limit)
}

func readCapLimit(ctx context.Context, f *os.File, limit int64) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 32<<10)
	defer wipe(tmp)
	for {
		if err := ctx.Err(); err != nil {
			wipe(buf)
			return nil, err
		}
		n, err := f.Read(tmp)
		if n > 0 {
			next, gerr := growAppend(buf, tmp[:n], int(limit))
			if gerr != nil {
				return nil, gerr
			}
			buf = next
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			wipe(buf)
			return nil, err
		}
		if n == 0 {
			break
		}
	}
	if len(buf) == 0 {
		return nil, ErrEmpty
	}
	return buf, nil
}

// FileID is the identity of one open file or directory.
// Unix uses the device and inode from that handle. Windows uses the
// volume serial and the 64-bit file index from that handle.
// A zero ID never matches.
type FileID struct {
	dev uint64
	ino uint64
	ok  bool
}

// Same reports whether both IDs were read and name the same object.
func (id FileID) Same(other FileID) bool {
	return id.ok && other.ok && id.dev == other.dev && id.ino == other.ino
}

// Valid reports whether the ID was read from a handle.
func (id FileID) Valid() bool { return id.ok }

// ReadRegularIdent reads one regular file and returns the identity of the
// same open handle. The bytes and the ID cannot come from different files.
func ReadRegularIdent(ctx context.Context, path string, limit int64) ([]byte, FileID, error) {
	if !filepath.IsAbs(path) {
		return nil, FileID{}, fmt.Errorf("%w: %s", ErrRelative, path)
	}
	if limit < 0 {
		return nil, FileID{}, ErrTooLarge
	}
	f, err := openRegular(path)
	if err != nil {
		return nil, FileID{}, err
	}
	defer f.Close()
	id, err := fileIDOf(f)
	if err != nil {
		return nil, FileID{}, err
	}
	buf, err := readCapLimit(ctx, f, limit)
	if err != nil {
		return nil, FileID{}, err
	}
	return buf, id, nil
}

// FileIdentity returns the identity of a regular file without reading it.
func FileIdentity(path string) (FileID, error) {
	if !filepath.IsAbs(path) {
		return FileID{}, fmt.Errorf("%w: %s", ErrRelative, path)
	}
	f, err := openRegular(path)
	if err != nil {
		return FileID{}, err
	}
	defer f.Close()
	return fileIDOf(f)
}

// DirectoryID returns the identity of a directory. A replaced directory
// at the same path does not match.
func DirectoryID(path string) (FileID, error) {
	if !filepath.IsAbs(path) {
		return FileID{}, fmt.Errorf("%w: %s", ErrRelative, path)
	}
	f, id, err := openDirectory(path)
	if err != nil {
		return FileID{}, err
	}
	f.Close()
	return id, nil
}

// growAppend appends src and wipes the previous block when the slice moves.
// max is the largest length that may be kept. One byte past max is too large.
func growAppend(dst, src []byte, max int) ([]byte, error) {
	if len(src) == 0 {
		return dst, nil
	}
	if max < 0 || len(dst) > max || len(src) > max-len(dst) {
		wipe(dst)
		return nil, ErrTooLarge
	}
	need := len(dst) + len(src)
	if cap(dst) < need {
		ncap := cap(dst) * 2
		if ncap < need {
			ncap = need
		}
		if ncap > max {
			ncap = max
		}
		next := make([]byte, len(dst), ncap)
		copy(next, dst)
		wipe(dst)
		dst = next
	}
	return append(dst, src...), nil
}

// commitNew writes data to a temporary file in the destination directory
// and publishes it only if dst does not exist. On Linux the publish is
// renameat2(RENAME_NOREPLACE), so a crash leaves the temp name, not a
// truncated dst. The temp name starts with .rnparmor- and is removed on
// failure. Callers must not log data.
func commitNew(dst string, data []byte, mode os.FileMode) error {
	return commitWith(dst, data, mode, publish)
}

// CommitDecrypt publishes data for the studio decrypt output only.
// The file is written in the destination directory and takes the name
// only when that name is absent. Linux uses renameat2. Other systems
// use their same-directory no-replace rename, or ErrAtomicUnsupported.
// This does not change commitNew.
func CommitDecrypt(dst string, data []byte) error {
	st, err := StageDecrypt(dst, data)
	if err != nil {
		return err
	}
	if err := st.Publish(); err != nil {
		if aerr := st.Abort(); aerr != nil {
			return fmt.Errorf("%w; cleanup: %v", err, aerr)
		}
		return err
	}
	return nil
}

// DecryptStage is a temp file in the destination directory.
// Create, exclusive rename, and cleanup all use the directory handle
// captured at stage time. A later path does not name that directory.
// Data is not logged.
type DecryptStage struct {
	leaf      string
	destLeaf  string
	dir       *os.File
	held      *os.File
	dirID     FileID
	published bool
}

// DirID is the destination directory identity captured when the temp file
// was created.
func (st *DecryptStage) DirID() FileID {
	if st == nil {
		return FileID{}
	}
	return st.dirID
}

// StageDecrypt writes data to a temp file next to dst.
// It does not create dst. The caller checks the request again, then Publish.
// The destination directory is opened before the temp file so Abort can
// unlink that directory even after its path changes.
func StageDecrypt(dst string, data []byte) (*DecryptStage, error) {
	if !filepath.IsAbs(dst) {
		return nil, fmt.Errorf("%w: %s", ErrRelative, dst)
	}
	destLeaf := filepath.Base(dst)
	if destLeaf == "" || destLeaf == "." || destLeaf == ".." || strings.ContainsAny(destLeaf, `/\`) {
		return nil, fmt.Errorf("%w: %s", ErrRelative, dst)
	}
	if _, err := os.Lstat(dst); err == nil {
		return nil, fmt.Errorf("%w: %s", ErrExists, destLeaf)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	dir, dirID, err := openStageDirectory(filepath.Dir(dst))
	if err != nil {
		return nil, err
	}
	f, leaf, err := createStaged(dir)
	if err != nil {
		dir.Close()
		return nil, err
	}
	// Own the DELETE handle before chmod, write, or sync. On Windows a
	// closed handle cannot be unlinked by path, so a later failure has to
	// delete through this handle.
	held, rerr := retainStaged(f)
	if held == nil {
		held = f
	}
	st := &DecryptStage{leaf: leaf, destLeaf: destLeaf, dir: dir, dirID: dirID, held: held}
	ownErr := rerr
	if ownErr == nil && stageBeforeBody != nil {
		ownErr = stageBeforeBody(st)
	}
	if ownErr == nil {
		ownErr = held.Chmod(0o600)
	}
	if ownErr == nil {
		_, ownErr = held.Write(data)
	}
	if ownErr == nil {
		ownErr = held.Sync()
	}
	if ownErr != nil {
		if aerr := st.Abort(); aerr != nil {
			ownErr = errors.Join(ownErr, aerr)
		}
		return nil, ownErr
	}
	return st, nil
}

// Publish moves the temp file onto the destination name. A second call is
// an error. The rename uses the directory handle from StageDecrypt.
func (st *DecryptStage) Publish() error {
	if st == nil || st.leaf == "" || st.dir == nil || st.published {
		return errors.New("decrypt output is not staged")
	}
	if err := publishStaged(st.dir, st.held, st.leaf, st.destLeaf); err != nil {
		return err
	}
	st.published = true
	st.leaf = ""
	if st.held != nil {
		_ = st.held.Close()
		st.held = nil
	}
	if st.dir != nil {
		_ = st.dir.Sync()
		st.dir.Close()
		st.dir = nil
	}
	return nil
}

// Abort removes the temp file. It does nothing after a successful Publish.
// Cleanup uses the held file and the directory handle only. A path delete
// is not used, so a directory that later reuses the old path is left alone.
// A cleanup failure is returned.
func (st *DecryptStage) Abort() error {
	if st == nil || st.published {
		return nil
	}
	var err error
	if st.held != nil {
		if derr := deleteHeld(st.held); derr != nil {
			err = derr
		}
		_ = st.held.Close()
		st.held = nil
	}
	if st.dir != nil && st.leaf != "" {
		if uerr := unlinkLeaf(st.dir, st.leaf); uerr != nil && err == nil {
			err = uerr
		}
	}
	st.leaf = ""
	if st.dir != nil {
		_ = st.dir.Close()
		st.dir = nil
	}
	return err
}

func commitWith(dst string, data []byte, mode os.FileMode, pub func(tmp, dst string) error) error {
	if !filepath.IsAbs(dst) {
		return fmt.Errorf("%w: %s", ErrRelative, dst)
	}
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("%w: %s", ErrExists, filepath.Base(dst))
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(dst)
	f, err := os.CreateTemp(dir, ".rnparmor-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := pub(tmp, dst); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// PublishExclusive creates dst only when that name is absent. A symlink,
// hard link, or any other existing directory entry is left unchanged.
func PublishExclusive(dst string, data []byte, mode os.FileMode) error {
	return commitNew(dst, data, mode)
}

// replaceRegularFile publishes data onto an existing regular file.
// The temporary file is in the same directory, and one rename takes the
// destination name. The existing permission is kept. The mode argument is
// ignored so a caller cannot force 0644 after the bytes are in place.
// On failure the temporary file is removed and dst stays where it was.
func replaceRegularFile(dst string, data []byte, _ os.FileMode) error {
	info, err := os.Lstat(dst)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return ErrCertRing
	}
	dir := filepath.Dir(dst)
	f, err := os.CreateTemp(dir, ".rnparmor-cert-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(info.Mode().Perm()); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

func openDirInfo(path string) (os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, ErrRelative
	}
	return info, nil
}
