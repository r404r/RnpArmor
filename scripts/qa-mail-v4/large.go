//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"

	"github.com/ebitengine/purego"
)

// A file-path ABI is used only by this generator. The pre-feature rnp Go
// helpers limit input to 32 MiB. Synthetic intermediate files are removed
// before the generator returns and never become application dependencies.
type streamingRNP struct {
	create        func(*uintptr, string, string) uint32
	destroy       func(uintptr) uint32
	input         func(*uintptr, string) uint32
	inputDestroy  func(uintptr) uint32
	output        func(*uintptr, string, uint32) uint32
	outputDestroy func(uintptr) uint32
	load          func(uintptr, string, uintptr, uint32) uint32
	locate        func(uintptr, string, string, *uintptr) uint32
	keyDestroy    func(uintptr) uint32
	encryptCreate func(*uintptr, uintptr, uintptr, uintptr) uint32
	recipient     func(uintptr, uintptr) uint32
	encrypt       func(uintptr) uint32
	encryptFree   func(uintptr) uint32
	verifyCreate  func(*uintptr, uintptr, uintptr, uintptr) uint32
	verifyFlags   func(uintptr, uint32) uint32
	verify        func(uintptr) uint32
	verifyFree    func(uintptr) uint32
}

func withStreamingRNP(lib string, work func(streamingRNP) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	handle, err := purego.Dlopen(lib, purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return err
	}
	defer purego.Dlclose(handle)
	var api streamingRNP
	for _, sym := range []struct {
		name string
		fn   any
	}{
		{"rnp_ffi_create", &api.create}, {"rnp_ffi_destroy", &api.destroy},
		{"rnp_input_from_path", &api.input}, {"rnp_input_destroy", &api.inputDestroy},
		{"rnp_output_to_file", &api.output}, {"rnp_output_destroy", &api.outputDestroy},
		{"rnp_load_keys", &api.load}, {"rnp_locate_key", &api.locate},
		{"rnp_key_handle_destroy", &api.keyDestroy},
		{"rnp_op_encrypt_create", &api.encryptCreate}, {"rnp_op_encrypt_add_recipient", &api.recipient},
		{"rnp_op_encrypt_execute", &api.encrypt}, {"rnp_op_encrypt_destroy", &api.encryptFree},
		{"rnp_op_verify_create", &api.verifyCreate}, {"rnp_op_verify_set_flags", &api.verifyFlags},
		{"rnp_op_verify_execute", &api.verify}, {"rnp_op_verify_destroy", &api.verifyFree},
	} {
		symbol, err := purego.Dlsym(handle, sym.name)
		if err != nil {
			return fmt.Errorf("%s: %w", sym.name, err)
		}
		purego.RegisterFunc(sym.fn, symbol)
	}
	return work(api)
}

func check(operation string, status uint32) error {
	if status == 0 {
		return nil
	}
	return fmt.Errorf("%s: librnp status 0x%08x", operation, status)
}

func (a streamingRNP) loadRing(session uintptr, ring string, flags uint32) error {
	var input uintptr
	if err := check("open ring", a.input(&input, ring)); err != nil {
		return err
	}
	defer a.inputDestroy(input)
	return check("load ring", a.load(session, "GPG", input, flags))
}

func (a streamingRNP) operation(src, dst string, run func(uintptr, uintptr, uintptr) error) error {
	var session, input, output uintptr
	if err := check("create session", a.create(&session, "GPG", "GPG")); err != nil {
		return err
	}
	defer a.destroy(session)
	if err := check("open input", a.input(&input, src)); err != nil {
		return err
	}
	defer a.inputDestroy(input)
	if err := check("open new output", a.output(&output, dst, 0)); err != nil {
		return err
	}
	return errors.Join(run(session, input, output), check("close output", a.outputDestroy(output)))
}

func (a streamingRNP) encryptFile(src, dst, pub, fp string) error {
	return a.operation(src, dst, func(session, input, output uintptr) error {
		if err := a.loadRing(session, pub, 1<<0); err != nil {
			return err
		}
		var key, op uintptr
		if err := check("locate recipient", a.locate(session, "fingerprint", fp, &key)); err != nil {
			return err
		}
		if key == 0 {
			return errors.New("streaming recipient missing")
		}
		defer a.keyDestroy(key)
		if err := check("create encrypt", a.encryptCreate(&op, session, input, output)); err != nil {
			return err
		}
		defer a.encryptFree(op)
		if err := check("add recipient", a.recipient(op, key)); err != nil {
			return err
		}
		return check("encrypt", a.encrypt(op))
	})
}

func (a streamingRNP) decryptFile(src, dst, sec string, flags uint32) error {
	return a.operation(src, dst, func(session, input, output uintptr) error {
		if err := a.loadRing(session, sec, 1<<1); err != nil {
			return err
		}
		var op uintptr
		if err := check("create decrypt", a.verifyCreate(&op, session, input, output)); err != nil {
			return err
		}
		defer a.verifyFree(op)
		if err := check("set decrypt flags", a.verifyFlags(op, flags)); err != nil {
			return err
		}
		return check("decrypt and authenticate", a.verify(op))
	})
}

func (qa *fixtureRun) verifyHidden(packet, plaintext []byte) error {
	from := filepath.Join(qa.out, ".hidden-check.pgp")
	to := filepath.Join(qa.out, ".hidden-check.mime")
	defer os.Remove(from)
	defer os.Remove(to)
	if err := qa.write(filepath.Base(from), packet); err != nil {
		return err
	}
	ring := filepath.Join(qa.out, "keys-14-open", "secring.gpg")
	if err := withStreamingRNP(qa.lib, func(a streamingRNP) error {
		const allowHiddenRecipient = 1 << 2
		return a.decryptFile(from, to, ring, allowHiddenRecipient)
	}); err != nil {
		return err
	}
	got, err := os.ReadFile(to)
	if err != nil || !bytes.Equal(got, plaintext) {
		return errors.New("explicitly supplied hidden recipient did not decrypt the original MIME entity")
	}
	return nil
}

func writeNew(path string, build func(io.Writer) error) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return errors.Join(build(file), file.Close())
}

func (qa *fixtureRun) largeAttachment(fp, name string, size int64, withFirst bool) error {
	tmp, err := os.MkdirTemp(qa.out, ".large-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	clearPath := filepath.Join(tmp, "plain.mime")
	packetPath := filepath.Join(tmp, "encrypted.pgp")
	decodedPath := filepath.Join(tmp, "decoded.pgp")
	decryptedPath := filepath.Join(tmp, "check.mime")
	outerPath := filepath.Join(qa.out, name)
	var attachments []fileInfo
	hash := sha256.New()
	if err := writeNew(clearPath, func(w io.Writer) error {
		const head = "Content-Type: multipart/mixed; boundary=qa-big\r\n\r\n" +
			"--qa-big\r\nContent-Type: text/plain\r\n\r\nSynthetic QA large attachment.\r\n"
		if _, err := io.WriteString(w, head); err != nil {
			return err
		}
		if withFirst {
			const content = "Completed before the large write.\r\n"
			const first = "--qa-big\r\nContent-Type: text/plain\r\n" +
				"Content-Disposition: attachment; filename=qa-first.txt\r\nContent-Transfer-Encoding: base64\r\n\r\n"
			if _, err := io.WriteString(w, first); err != nil {
				return err
			}
			if err := writeB64(w, bytes.NewBufferString(content)); err != nil {
				return err
			}
			if _, err := io.WriteString(w, "\r\n"); err != nil {
				return err
			}
			sum := sha256.Sum256([]byte(content))
			attachments = append(attachments, fileInfo{"qa-first.txt", int64(len(content)), hex.EncodeToString(sum[:])})
		}
		const large = "--qa-big\r\nContent-Type: application/octet-stream\r\n" +
			"Content-Disposition: attachment; filename=qa-large.bin\r\nContent-Transfer-Encoding: base64\r\n\r\n"
		if _, err := io.WriteString(w, large); err != nil {
			return err
		}
		// Reproducible test data that does not collapse to a tiny ciphertext.
		source := io.LimitReader(rand.NewChaCha8([32]byte{13}), size)
		if err := writeB64(w, io.TeeReader(source, hash)); err != nil {
			return err
		}
		_, err := io.WriteString(w, "\r\n--qa-big--\r\n")
		return err
	}); err != nil {
		return err
	}
	qa.data.Attachments[name] = append(attachments, fileInfo{"qa-large.bin", size, hex.EncodeToString(hash.Sum(nil))})
	ring := filepath.Join(qa.out, "keys-14-open")
	if err := withStreamingRNP(qa.lib, func(a streamingRNP) error {
		if err := a.encryptFile(clearPath, packetPath, filepath.Join(ring, "pubring.gpg"), fp); err != nil {
			return err
		}
		if err := withInput(packetPath, func(packet io.Reader) error {
			return writeNew(outerPath, func(out io.Writer) error {
				return writeEncrypted(out, "QA 13 large encrypted attachment", packet)
			})
		}); err != nil {
			return err
		}
		if err := withInput(outerPath, func(input io.Reader) error {
			reader, err := encryptedReader(input)
			if err != nil {
				return err
			}
			return writeNew(decodedPath, func(out io.Writer) error {
				_, err := io.Copy(out, reader)
				return err
			})
		}); err != nil {
			return err
		}
		return a.decryptFile(decodedPath, decryptedPath, filepath.Join(ring, "secring.gpg"), 0)
	}); err != nil {
		return err
	}
	return withInput(decryptedPath, func(input io.Reader) error {
		return qa.checkAttachments(input, name)
	})
}

func withInput(path string, consume func(io.Reader) error) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(consume(file), file.Close())
}
