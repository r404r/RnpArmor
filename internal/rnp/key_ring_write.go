package rnp

import (
	"context"
	"os"
)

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
