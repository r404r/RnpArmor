package rnp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
)

// RingAbsent is the digest of a missing pubring.gpg or secring.gpg.
const RingAbsent = "absent"

// ImportPublicOnly loads ring and file as public key material.
// A secret key in either input is an error. Nothing is written.
func (s *Session) ImportPublicOnly(ctx context.Context, ring, file []byte) error {
	return s.importPublicOnly(ctx, ring, file)
}

// ExportPublicPackets returns the public keyring this session holds.
// The caller wipes the bytes. A session that holds a secret key is refused.
func (s *Session) ExportPublicPackets(ctx context.Context) ([]byte, error) {
	return s.exportPublicPackets(ctx)
}

// WithMergeLock holds the workspace merge lock while fn runs.
// It does not stop a writer that ignores the lock.
func WithMergeLock(dir string, fn func() error) error {
	unlock, err := holdMergeLock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}

// ReplaceRegularFile publishes data onto an existing regular file.
// The previous permission is kept. A failed publish leaves the file in place.
func ReplaceRegularFile(dst string, data []byte) error {
	return replaceRegularFile(dst, data, 0)
}

// CreateRegularFile creates dst only when that name is absent.
func CreateRegularFile(dst string, data []byte, mode os.FileMode) error {
	return PublishExclusive(dst, data, mode)
}

// WorkspaceRingDigest hashes pubring.gpg and secring.gpg. A missing file is
// RingAbsent. The caller wipes nothing; the digests are hex, not key material.
func WorkspaceRingDigest(dir string) (pub, sec string, err error) {
	pub, err = ringFileDigest(filepath.Join(dir, "pubring.gpg"))
	if err != nil {
		return "", "", err
	}
	sec, err = ringFileDigest(filepath.Join(dir, "secring.gpg"))
	return pub, sec, err
}

func ringFileDigest(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return RingAbsent, nil
		}
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", ErrCertRing
	}
	if info.Size() > MaxInput {
		return "", ErrTooLarge
	}
	b, err := ReadRegularLimited(path)
	if err != nil {
		return "", err
	}
	defer wipe(b)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
