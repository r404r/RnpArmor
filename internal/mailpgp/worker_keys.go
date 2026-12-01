package mailpgp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func serveKeyPreview(r io.Reader, w io.Writer, wr workerRequest) error {
	prev, err := PreviewMailKeys(context.Background(), KeyInspect{
		Request: Request{
			Path: wr.Path, Workspace: wr.Workspace, LibraryPath: wr.Library, Layer: wr.Layer,
			SelectedFingerprint: wr.Selected, SourceSHA: wr.SourceSHA, LayerSHA: wr.LayerSHA,
		},
		Origin: wr.Origin, FilePath: wr.FilePath, File: wr.File,
		Passphrase: workerPassphrase(r, w),
	})
	if err != nil {
		prev.Clear()
		return writeWorkerCode(w, err)
	}
	body, merr := json.Marshal(prev)
	prev.Clear()
	if merr != nil {
		wipe(body)
		return merr
	}
	defer wipe(body)
	return writeFrame(w, frameResult, body)
}

func serveKeyApply(r io.Reader, w io.Writer, wr workerRequest) error {
	if wr.Binding == nil {
		return writeWorkerCode(w, ErrKeyStale)
	}
	res, err := ApplyMailKeys(context.Background(), KeyApply{
		Request: Request{
			Path: wr.Path, Workspace: wr.Workspace, LibraryPath: wr.Library, Layer: wr.Layer,
			SelectedFingerprint: wr.Selected, SourceSHA: wr.SourceSHA, LayerSHA: wr.LayerSHA,
		},
		Binding: *wr.Binding, Packets: wr.Packets, Selected: wr.Chosen,
		Passphrase: workerPassphrase(r, w),
		beforePublish: func(ringSHA string) error {
			body, merr := json.Marshal(struct {
				Stage   string `json:"stage"`
				RingSHA string `json:"ring_sha"`
			}{Stage: "key-publish", RingSHA: ringSHA})
			if merr != nil {
				return merr
			}
			defer wipe(body)
			return writeFrame(w, frameProgress, body)
		},
	})
	if res.Written {
		body, merr := json.Marshal(res)
		if merr != nil {
			return merr
		}
		defer wipe(body)
		return writeFrame(w, frameResult, body)
	}
	if err == nil {
		err = fail(ErrKeyMaterial, "public key ring was not written")
	}
	return writeWorkerCode(w, err)
}

func workerPassphrase(r io.Reader, w io.Writer) func(context.Context, Key) ([]byte, error) {
	return func(ctx context.Context, key Key) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		body, merr := json.Marshal(key)
		if merr != nil {
			return nil, merr
		}
		werr := writeFrame(w, frameNeedPass, body)
		wipe(body)
		if werr != nil {
			return nil, werr
		}
		ft, pass, rerr := readFrame(r)
		if rerr != nil {
			return nil, rerr
		}
		if ft == frameCancel {
			wipe(pass)
			return nil, context.Canceled
		}
		if ft != framePass {
			wipe(pass)
			return nil, fail(ErrBadPassphrase, "passphrase frame is missing")
		}
		return pass, nil
	}
}

func writeWorkerCode(w io.Writer, err error) error {
	b, _ := json.Marshal(workerError{Code: string(publicCode(err))})
	defer wipe(b)
	_ = writeFrame(w, frameError, b)
	return err
}

// RunKeyPreview asks the mail worker which public keys are on this layer
// and whether each signature can be checked with only those keys.
// It does not write a key ring.
func RunKeyPreview(ctx context.Context, exe string, in KeyInspect) (KeyPreview, error) {
	var out KeyPreview
	err := runKeyOp(ctx, exe, workerRequest{
		Op: "key-preview", Path: in.Path, Workspace: in.Workspace, Library: in.LibraryPath,
		Layer: in.Layer, Origin: in.Origin, FilePath: in.FilePath, File: in.File,
		Selected: in.SelectedFingerprint, SourceSHA: in.SourceSHA, LayerSHA: in.LayerSHA,
	}, in.Passphrase, func(payload []byte) error {
		if err := json.Unmarshal(payload, &out); err != nil {
			out.Clear()
			return err
		}
		return nil
	})
	if err != nil {
		out.Clear()
		return KeyPreview{}, err
	}
	return out, nil
}

// RunKeyApply asks the mail worker to write one selected public key.
// Written means the public ring was replaced. It is not a signature result.
func RunKeyApply(ctx context.Context, exe string, in KeyApply) (KeyApplyResult, error) {
	var out KeyApplyResult
	err := runKeyOp(ctx, exe, workerRequest{
		Op: "key-apply", Path: in.Path, Workspace: in.Workspace, Library: in.LibraryPath,
		Layer: in.Layer, Packets: in.Packets, Binding: &in.Binding, Chosen: in.Selected,
		Selected: in.SelectedFingerprint, SourceSHA: in.SourceSHA, LayerSHA: in.LayerSHA,
	}, in.Passphrase, func(payload []byte) error {
		return json.Unmarshal(payload, &out)
	})
	if err != nil {
		return KeyApplyResult{}, err
	}
	return out, nil
}

func runKeyOp(ctx context.Context, exe string, req workerRequest, pass func(context.Context, Key) ([]byte, error), take func([]byte) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cmd := exec.Command(WorkerArgs(exe)[0], WorkerArgs(exe)[1:]...)
	cmd.Env = os.Environ()
	cmd.Stderr = io.Discard
	hideWorkerWindow(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	waited := false
	reap := func() {
		if waited {
			return
		}
		waited = true
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}
	defer reap()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
		case <-done:
		}
	}()
	defer close(done)

	body, err := json.Marshal(req)
	if err != nil {
		wipe(body)
		return err
	}
	werr := writeFrame(stdin, frameRequest, body)
	wipe(body)
	if werr != nil {
		if ctx.Err() != nil {
			return receiptOr(ctx.Err(), req, "", take)
		}
		return werr
	}
	var expect string
	for {
		if err := ctx.Err(); err != nil {
			return receiptOr(err, req, expect, take)
		}
		typ, payload, rerr := readFrame(stdout)
		if rerr != nil {
			if ctx.Err() != nil {
				return receiptOr(ctx.Err(), req, expect, take)
			}
			return receiptOr(rerr, req, expect, take)
		}
		if err := ctx.Err(); err != nil {
			wipe(payload)
			return receiptOr(err, req, expect, take)
		}
		switch typ {
		case frameProgress:
			var note struct {
				Stage   string `json:"stage"`
				RingSHA string `json:"ring_sha"`
			}
			if json.Unmarshal(payload, &note) == nil && note.Stage == "key-publish" && note.RingSHA != "" {
				expect = note.RingSHA
			}
			wipe(payload)
		case frameNeedPass:
			var key Key
			_ = json.Unmarshal(payload, &key)
			wipe(payload)
			if pass == nil {
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				return ErrBadPassphrase
			}
			got, perr := pass(ctx, key)
			if perr != nil {
				wipe(got)
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				if errors.Is(perr, context.Canceled) || ctx.Err() != nil {
					return context.Canceled
				}
				return ErrBadPassphrase
			}
			werr := writeFrame(stdin, framePass, got)
			wipe(got)
			if werr != nil {
				if ctx.Err() != nil {
					return receiptOr(ctx.Err(), req, expect, take)
				}
				return werr
			}
		case frameResult:
			err := take(payload)
			wipe(payload)
			return err
		case frameError:
			_, code := unpackError(payload)
			wipe(payload)
			if code != "" {
				return ErrorCode(code)
			}
			return ErrDecrypt
		case frameCancel:
			wipe(payload)
			return context.Canceled
		default:
			wipe(payload)
			return fail(ErrMalformed, "unexpected worker frame")
		}
	}
}

func receiptOr(fallback error, req workerRequest, expect string, take func([]byte) error) error {
	payload, ok := lostReceipt(req, expect)
	if !ok {
		return fallback
	}
	defer wipe(payload)
	if err := take(payload); err != nil {
		return fallback
	}
	return nil
}

func lostReceipt(req workerRequest, expect string) ([]byte, bool) {
	if req.Op != "key-apply" || expect == "" {
		return nil, false
	}
	sum, err := pubFileDigest(req.Workspace)
	var res KeyApplyResult
	switch {
	case err != nil:
		res = KeyApplyResult{Pending: true, RingSHA: expect}
	case sum == expect:
		res = KeyApplyResult{Written: true, RingSHA: expect}
	default:
		return nil, false
	}
	b, merr := json.Marshal(res)
	if merr != nil {
		wipe(b)
		return nil, false
	}
	return b, true
}

func pubFileDigest(dir string) (string, error) {
	path := dir + string(os.PathSeparator) + "pubring.gpg"
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fail(ErrKeyring, "public key ring is not a regular file")
	}
	b, err := rnp.ReadRegularLimited(path)
	if err != nil {
		return "", err
	}
	defer wipe(b)
	return shaHex(b), nil
}
