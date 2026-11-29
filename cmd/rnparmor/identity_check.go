package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	identityCheckFileName = "rnparmor-identity-checks.json"
	identityCheckVersion  = 1
	identityCheckMaxBytes = 1 << 20
)

var (
	errIdentityCorrupt = errors.New("identity check file is damaged")
	errIdentitySave    = errors.New("identity check file was not saved")
	// publishIdentityFile replaces a regular file. On failure it must leave
	// the destination untouched. os.Rename does that on Linux and Windows
	// (MoveFileEx with MOVEFILE_REPLACE_EXISTING) and fails when the
	// destination is a directory. Tests replace this to force a failed save.
	publishIdentityFile = os.Rename
)

// identityRecord is one workspace note that a person compared a primary
// key. It is not an OpenPGP certification and it is not trust.
type identityRecord struct {
	Fingerprint string `json:"fingerprint"`
	UID         string `json:"uid"`
	CheckedUnix int64  `json:"checkedUnix"`
}

type identityBook struct {
	Records []identityRecord
}

type identityFile struct {
	Version int              `json:"version"`
	Records []identityRecord `json:"records"`
}

func workspaceDir(dir string) (string, error) {
	abs, err := normalizeWorkspace(dir)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

func (b identityBook) clone() identityBook {
	out := identityBook{Records: append([]identityRecord(nil), b.Records...)}
	return out
}

func (b identityBook) checked(fp, uid string) bool {
	fp = normFP(fp)
	if fp == "" || uid == "" {
		return false
	}
	for _, rec := range b.Records {
		if rec.Fingerprint == fp && rec.UID == uid {
			return true
		}
	}
	return false
}

func (b identityBook) staleUIDs(fp string, current []string) []string {
	fp = normFP(fp)
	if fp == "" {
		return nil
	}
	have := map[string]bool{}
	for _, uid := range current {
		if uid != "" {
			have[uid] = true
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, rec := range b.Records {
		if rec.Fingerprint != fp || rec.UID == "" || have[rec.UID] || seen[rec.UID] {
			continue
		}
		seen[rec.UID] = true
		out = append(out, rec.UID)
	}
	sort.Strings(out)
	return out
}

func (b *identityBook) upsert(fp, uid string, now int64) {
	for i := range b.Records {
		if b.Records[i].Fingerprint == fp && b.Records[i].UID == uid {
			b.Records[i].CheckedUnix = now
			return
		}
	}
	b.Records = append(b.Records, identityRecord{Fingerprint: fp, UID: uid, CheckedUnix: now})
}

func (b *identityBook) remove(fp string, uids []string) {
	drop := map[string]bool{}
	for _, uid := range uids {
		if uid != "" {
			drop[uid] = true
		}
	}
	kept := b.Records[:0]
	for _, rec := range b.Records {
		if rec.Fingerprint == fp && drop[rec.UID] {
			continue
		}
		kept = append(kept, rec)
	}
	b.Records = kept
}

func normFP(fp string) string {
	return strings.ToUpper(stripID(fp))
}

func uniqueUIDs(uids []string) []string {
	out := make([]string, 0, len(uids))
	seen := map[string]bool{}
	for _, uid := range uids {
		if uid == "" || seen[uid] {
			continue
		}
		seen[uid] = true
		out = append(out, uid)
	}
	return out
}

func loadIdentityBook(dir string) (identityBook, error) {
	if strings.TrimSpace(dir) == "" {
		return identityBook{}, nil
	}
	abs, err := workspaceDir(dir)
	if err != nil {
		return identityBook{}, fmt.Errorf("%w", err)
	}
	path := filepath.Join(abs, identityCheckFileName)
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return identityBook{}, nil
		}
		return identityBook{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > identityCheckMaxBytes {
		return identityBook{}, errIdentityCorrupt
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return identityBook{}, err
	}
	if int64(len(raw)) > identityCheckMaxBytes {
		return identityBook{}, errIdentityCorrupt
	}
	var file identityFile
	if err := json.Unmarshal(raw, &file); err != nil || file.Version != identityCheckVersion {
		return identityBook{}, errIdentityCorrupt
	}
	book, err := normalizeIdentityFile(file)
	if err != nil {
		return identityBook{}, err
	}
	return book, nil
}

func normalizeIdentityFile(file identityFile) (identityBook, error) {
	seen := map[string]int{}
	out := make([]identityRecord, 0, len(file.Records))
	for _, rec := range file.Records {
		fp := normFP(rec.Fingerprint)
		if fp == "" || rec.UID == "" {
			return identityBook{}, errIdentityCorrupt
		}
		key := fp + "\n" + rec.UID
		if idx, ok := seen[key]; ok {
			if rec.CheckedUnix >= out[idx].CheckedUnix {
				out[idx].CheckedUnix = rec.CheckedUnix
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, identityRecord{Fingerprint: fp, UID: rec.UID, CheckedUnix: rec.CheckedUnix})
	}
	return identityBook{Records: out}, nil
}

func saveIdentityBook(dir string, book identityBook) error {
	abs, err := workspaceDir(dir)
	if err != nil {
		return fmt.Errorf("%w: %v", errIdentitySave, err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return fmt.Errorf("%w: %v", errIdentitySave, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: not a directory", errIdentitySave)
	}
	out := book.clone()
	if out.Records == nil {
		out.Records = []identityRecord{}
	}
	sort.Slice(out.Records, func(i, j int) bool {
		if out.Records[i].Fingerprint != out.Records[j].Fingerprint {
			return out.Records[i].Fingerprint < out.Records[j].Fingerprint
		}
		return out.Records[i].UID < out.Records[j].UID
	})
	payload, err := json.MarshalIndent(identityFile{Version: identityCheckVersion, Records: out.Records}, "", "  ")
	if err != nil {
		return fmt.Errorf("%w: %v", errIdentitySave, err)
	}
	payload = append(payload, '\n')
	path := filepath.Join(abs, identityCheckFileName)
	// Same directory CreateTemp as writeUserConfig. A fixed ".tmp" name
	// would truncate an existing file or follow a symlink, and two saves
	// would share it. Only this temp name is removed if publish fails.
	f, err := os.CreateTemp(abs, ".rnparmor-id-*")
	if err != nil {
		return fmt.Errorf("%w: %v", errIdentitySave, err)
	}
	tmp := f.Name()
	done := false
	defer func() {
		if !done {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("%w: %v", errIdentitySave, err)
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		return fmt.Errorf("%w: %v", errIdentitySave, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("%w: %v", errIdentitySave, err)
	}
	// One publish. Do not remove the destination and try again: that can
	// delete the previous record or an empty directory, and the second
	// rename can fail too. The temp file is already mode 0600, so a
	// successful replace keeps that mode. Do not Chmod the destination
	// afterwards; a mode error would report failure after the new bytes
	// are already in place.
	if err := publishIdentityFile(tmp, path); err != nil {
		return fmt.Errorf("%w: %v", errIdentitySave, err)
	}
	done = true
	return nil
}

func confirmIdentityCheck(dir, fp string, uids []string, now int64) (identityBook, error) {
	book, err := loadIdentityBook(dir)
	if err != nil {
		return identityBook{}, err
	}
	fp = normFP(fp)
	selected := uniqueUIDs(uids)
	if fp == "" || len(selected) == 0 {
		return book, errIdentitySave
	}
	next := book.clone()
	for _, uid := range selected {
		next.upsert(fp, uid, now)
	}
	if err := saveIdentityBook(dir, next); err != nil {
		return book, err
	}
	return next, nil
}

func clearIdentityCheck(dir, fp string, uids []string) (identityBook, error) {
	book, err := loadIdentityBook(dir)
	if err != nil {
		return identityBook{}, err
	}
	fp = normFP(fp)
	selected := uniqueUIDs(uids)
	if fp == "" || len(selected) == 0 {
		return book, errIdentitySave
	}
	next := book.clone()
	next.remove(fp, selected)
	if err := saveIdentityBook(dir, next); err != nil {
		return book, err
	}
	return next, nil
}
