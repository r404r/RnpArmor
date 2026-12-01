package mailpgp

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
)

const (
	workerFlag = "--rnparmor-mail-worker"

	frameRequest  byte = 1
	frameProgress byte = 2
	frameNeedPass byte = 3
	framePass     byte = 4
	frameResult   byte = 5
	frameError    byte = 6
	frameCancel   byte = 7

	// maxFrame fits one mail body at MailMaxBytes after standard base64 expansion
	// inside the JSON result (50 MiB + 1 becomes about 67 MiB).
	maxFrame = 96 << 20
)

// WorkerArgs is the only command line the worker receives. It has no
// passphrase, plaintext, or message bytes.
func WorkerArgs(exe string) []string {
	return []string{exe, workerFlag}
}

// ServeWorker reads one request from r and writes the result to w.
// The passphrase and the plaintext travel only on this pipe.
func ServeWorker(r io.Reader, w io.Writer) error {
	typ, payload, err := readFrame(r)
	if err != nil {
		return err
	}
	defer wipe(payload)
	if typ == frameCancel {
		return context.Canceled
	}
	if typ != frameRequest {
		return fail(ErrMalformed, "worker request is missing")
	}
	var wr workerRequest
	if err := json.Unmarshal(payload, &wr); err != nil {
		return fail(ErrMalformed, "worker request cannot be read")
	}
	defer func() {
		wipe(wr.File)
		wipe(wr.Packets)
	}()
	switch wr.Op {
	case "", "process":
		return serveProcess(r, w, wr)
	case "key-preview":
		return serveKeyPreview(r, w, wr)
	case "key-apply":
		return serveKeyApply(r, w, wr)
	default:
		return writeWorkerCode(w, fail(ErrMalformed, "worker operation is unknown"))
	}
}

func serveProcess(r io.Reader, w io.Writer, wr workerRequest) error {
	res, err := Process(context.Background(), Request{
		Path:                wr.Path,
		Workspace:           wr.Workspace,
		LibraryPath:         wr.Library,
		DefaultFingerprint:  wr.Default,
		SelectedFingerprint: wr.Selected,
		Layer:               wr.Layer,
		SourceSHA:           wr.SourceSHA,
		LayerSHA:            wr.LayerSHA,
	}, Callbacks{
		Progress: func(p Progress) {
			b, merr := json.Marshal(p)
			if merr == nil {
				_ = writeFrame(w, frameProgress, b)
				wipe(b)
			}
		},
		Passphrase: func(ctx context.Context, key Key) ([]byte, error) {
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
		},
	})
	if err != nil && !keepStructured(err) {
		defer res.Clear()
		code := string(publicCode(err))
		b, _ := json.Marshal(workerError{Code: code})
		_ = writeFrame(w, frameError, b)
		return err
	}
	payloadOut, merr := marshalResult(res)
	res.Clear()
	if merr != nil {
		return merr
	}
	defer wipe(payloadOut)
	if err != nil {
		// Structured results travel with the error code in the same frame.
		wrap, _ := json.Marshal(workerPacked{Error: string(publicCode(err)), Result: payloadOut})
		defer wipe(wrap)
		return writeFrame(w, frameError, wrap)
	}
	return writeFrame(w, frameResult, payloadOut)
}

// RunWorker starts exe as the mail worker. Cancel kills the process and reaps it.
// cb.Passphrase is invoked when the worker asks. Plaintext is not written to disk.
func RunWorker(ctx context.Context, exe string, req Request, cb Callbacks) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	cmd := exec.Command(WorkerArgs(exe)[0], WorkerArgs(exe)[1:]...)
	cmd.Env = os.Environ()
	cmd.Stderr = io.Discard
	hideWorkerWindow(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return Result{}, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return Result{}, err
	}
	if err := cmd.Start(); err != nil {
		return Result{}, err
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
			// Kill only. A cancel frame on this stdin can block behind a full
			// pipe or a passphrase write, and it must not be the cancel path.
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
		case <-done:
		}
	}()
	defer close(done)

	body, err := json.Marshal(workerRequest{
		Path: req.Path, Workspace: req.Workspace, Library: req.LibraryPath,
		Default: req.DefaultFingerprint, Selected: req.SelectedFingerprint, Layer: req.Layer,
		SourceSHA: req.SourceSHA, LayerSHA: req.LayerSHA,
	})
	if err != nil {
		return Result{}, err
	}
	werr := writeFrame(stdin, frameRequest, body)
	wipe(body)
	if werr != nil {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		return Result{}, werr
	}
	for {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		typ, payload, rerr := readFrame(stdout)
		if rerr != nil {
			if ctx.Err() != nil {
				return Result{}, ctx.Err()
			}
			return Result{}, rerr
		}
		if err := ctx.Err(); err != nil {
			discardFrame(typ, payload)
			return Result{}, err
		}
		switch typ {
		case frameProgress:
			var p Progress
			if json.Unmarshal(payload, &p) == nil && cb.Progress != nil {
				cb.Progress(p)
			}
			wipe(payload)
		case frameNeedPass:
			var key Key
			_ = json.Unmarshal(payload, &key)
			wipe(payload)
			if cb.Passphrase == nil {
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				return Result{}, ErrBadPassphrase
			}
			pass, perr := cb.Passphrase(ctx, key)
			if perr != nil {
				wipe(pass)
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				if errors.Is(perr, context.Canceled) || ctx.Err() != nil {
					return Result{}, context.Canceled
				}
				return Result{}, ErrBadPassphrase
			}
			werr := writeFrame(stdin, framePass, pass)
			wipe(pass)
			if werr != nil {
				if ctx.Err() != nil {
					return Result{}, ctx.Err()
				}
				return Result{}, werr
			}
		case frameResult:
			if ctx.Err() != nil {
				discardFrame(typ, payload)
				return Result{}, ctx.Err()
			}
			res, derr := unmarshalResult(payload)
			wipe(payload)
			if derr != nil {
				res.Clear()
				return Result{}, derr
			}
			if ctx.Err() != nil {
				res.Clear()
				return Result{}, ctx.Err()
			}
			return res, nil
		case frameError:
			if ctx.Err() != nil {
				discardFrame(typ, payload)
				return Result{}, ctx.Err()
			}
			res, code := unpackError(payload)
			wipe(payload)
			if ctx.Err() != nil {
				res.Clear()
				return Result{}, ctx.Err()
			}
			if keepStructuredCode(code) {
				return res, ErrorCode(code)
			}
			res.Clear()
			if code != "" {
				return Result{}, ErrorCode(code)
			}
			return Result{}, ErrDecrypt
		case frameCancel:
			wipe(payload)
			return Result{}, context.Canceled
		default:
			wipe(payload)
			return Result{}, fail(ErrMalformed, "unexpected worker frame")
		}
	}
}

// discardFrame drops a frame that must not be delivered after cancellation.
func discardFrame(typ byte, payload []byte) {
	switch typ {
	case frameResult:
		if res, err := unmarshalResult(payload); err == nil {
			res.Clear()
		}
	case frameError:
		res, _ := unpackError(payload)
		res.Clear()
	}
	wipe(payload)
}

type workerRequest struct {
	Op        string      `json:"op,omitempty"`
	Path      string      `json:"path"`
	Workspace string      `json:"workspace"`
	Library   string      `json:"library"`
	Default   string      `json:"default_fingerprint"`
	Selected  string      `json:"selected_fingerprint"`
	Layer     []int       `json:"layer,omitempty"`
	Origin    string      `json:"origin,omitempty"`
	FilePath  string      `json:"file_path,omitempty"`
	File      []byte      `json:"file,omitempty"`
	Packets   []byte      `json:"packets,omitempty"`
	Binding   *KeyBinding `json:"binding,omitempty"`
	SourceSHA string      `json:"source_sha,omitempty"`
	LayerSHA  string      `json:"layer_sha,omitempty"`
	Chosen    string      `json:"chosen_key,omitempty"`
}

type workerError struct {
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

type workerPacked struct {
	Error  string          `json:"error"`
	Result json.RawMessage `json:"result"`
}

type wireResult struct {
	Header      Header      `json:"header"`
	Protection  Protection  `json:"protection"`
	PlainText   []byte      `json:"plain"`
	HTML        []byte      `json:"html"`
	Attachments []wireAtt   `json:"attachments,omitempty"`
	Signatures  []Signature `json:"signatures,omitempty"`
	Recipients  []Key       `json:"recipients,omitempty"`
	Candidates  []Key       `json:"candidates,omitempty"`
	UsedKey     *Key        `json:"used_key,omitempty"`
	Layers      []Layer     `json:"layers"`
	SourceSHA   string      `json:"source_sha,omitempty"`
	LayerSHA    string      `json:"layer_sha,omitempty"`
}

type wireAtt struct {
	Name      string `json:"name"`
	MediaType string `json:"media_type"`
	Bytes     []byte `json:"bytes"`
}

func marshalResult(res Result) ([]byte, error) {
	w := wireResult{
		Header: res.Header, Protection: res.Protection, Signatures: res.Signatures,
		Recipients: res.Recipients, Candidates: res.Candidates, UsedKey: res.UsedKey, Layers: res.Layers,
		PlainText: res.PlainText,
		HTML:      res.HTML,
		SourceSHA: res.SourceSHA,
		LayerSHA:  res.LayerSHA,
	}
	if len(res.Attachments) > 0 {
		w.Attachments = make([]wireAtt, len(res.Attachments))
		for i, at := range res.Attachments {
			w.Attachments[i] = wireAtt{Name: at.Name, MediaType: at.MediaType, Bytes: at.Bytes}
		}
	}
	return json.Marshal(w)
}

func unmarshalResult(b []byte) (Result, error) {
	var w wireResult
	if err := json.Unmarshal(b, &w); err != nil {
		return Result{}, err
	}
	res := Result{
		Header: w.Header, Protection: w.Protection, Signatures: w.Signatures,
		Recipients: w.Recipients, Candidates: w.Candidates, UsedKey: w.UsedKey, Layers: w.Layers,
		PlainText: w.PlainText,
		HTML:      w.HTML,
		SourceSHA: w.SourceSHA,
		LayerSHA:  w.LayerSHA,
	}
	for _, at := range w.Attachments {
		res.Attachments = append(res.Attachments, Attachment{Name: at.Name, MediaType: at.MediaType, Bytes: at.Bytes})
	}
	return res, nil
}

func unpackError(b []byte) (Result, string) {
	var packed workerPacked
	if json.Unmarshal(b, &packed) == nil && packed.Error != "" && len(packed.Result) > 0 {
		res, err := unmarshalResult(packed.Result)
		if err == nil {
			return res, packed.Error
		}
	}
	var we workerError
	if json.Unmarshal(b, &we) == nil && we.Code != "" {
		return Result{}, we.Code
	}
	return Result{}, ""
}

func writeFrame(w io.Writer, typ byte, payload []byte) error {
	if len(payload) > maxFrame {
		return ErrTooLarge
	}
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[:4], uint32(len(payload)))
	hdr[4] = typ
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	if n > maxFrame {
		return 0, nil, ErrTooLarge
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		wipe(buf)
		return 0, nil, err
	}
	return hdr[4], buf, nil
}

func keepStructured(err error) bool {
	return errors.Is(err, ErrMissingSecret) || errors.Is(err, ErrChooseLayer) || errors.Is(err, ErrDecrypt)
}

func keepStructuredCode(code string) bool {
	return code == string(ErrMissingSecret) || code == string(ErrChooseLayer) || code == string(ErrDecrypt)
}

func publicCode(err error) ErrorCode {
	var f *failure
	if errors.As(err, &f) {
		return f.code
	}
	for _, code := range []ErrorCode{
		ErrFileType, ErrMalformed, ErrTooLarge, ErrLossyMSG,
		ErrMissingSecret, ErrBadPassphrase, ErrDecrypt, ErrChooseLayer, ErrKeyring, ErrKeyringTooLarge,
		ErrNoPublicKey, ErrKeyMaterial, ErrKeyStale, ErrSourceChanged,
	} {
		if errors.Is(err, code) {
			return code
		}
	}
	return ErrDecrypt
}
