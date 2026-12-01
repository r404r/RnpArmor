package mailpgp

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
)

func serveKeyPreview(w io.Writer, wr workerRequest) error {
	prev, err := PreviewMailKeys(context.Background(), KeyInspect{
		Request: Request{
			Path: wr.Path, Workspace: wr.Workspace, LibraryPath: wr.Library, Layer: wr.Layer,
		},
		Origin: wr.Origin, FilePath: wr.FilePath, File: wr.File,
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

func serveKeyApply(w io.Writer, wr workerRequest) error {
	if wr.Binding == nil {
		return writeWorkerCode(w, ErrKeyStale)
	}
	res, err := ApplyMailKeys(context.Background(), KeyApply{
		Request: Request{
			Path: wr.Path, Workspace: wr.Workspace, LibraryPath: wr.Library, Layer: wr.Layer,
		},
		Binding: *wr.Binding, Packets: wr.Packets,
	})
	if err != nil || !res.Written {
		if err == nil {
			err = fail(ErrKeyMaterial, "public key ring was not written")
		}
		return writeWorkerCode(w, err)
	}
	body, merr := json.Marshal(res)
	if merr != nil {
		return merr
	}
	defer wipe(body)
	return writeFrame(w, frameResult, body)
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
	}, func(payload []byte) error {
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

// RunKeyApply asks the mail worker to write a previewed public key into
// the current workspace. Written means the public ring was replaced.
// It is not a signature result.
func RunKeyApply(ctx context.Context, exe string, in KeyApply) (KeyApplyResult, error) {
	var out KeyApplyResult
	err := runKeyOp(ctx, exe, workerRequest{
		Op: "key-apply", Path: in.Path, Workspace: in.Workspace, Library: in.LibraryPath,
		Layer: in.Layer, Packets: in.Packets, Binding: &in.Binding,
	}, func(payload []byte) error {
		return json.Unmarshal(payload, &out)
	})
	if err != nil {
		return KeyApplyResult{}, err
	}
	return out, nil
}

func runKeyOp(ctx context.Context, exe string, req workerRequest, take func([]byte) error) error {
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
			return ctx.Err()
		}
		return werr
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		typ, payload, rerr := readFrame(stdout)
		if rerr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return rerr
		}
		if err := ctx.Err(); err != nil {
			wipe(payload)
			return err
		}
		switch typ {
		case frameProgress, frameNeedPass:
			wipe(payload)
			if typ == frameNeedPass && cmd.Process != nil {
				_ = cmd.Process.Kill()
				return fail(ErrKeyMaterial, "public key import asked for a passphrase")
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
