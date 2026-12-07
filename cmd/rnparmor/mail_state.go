package main

import (
	"context"
	"encoding/hex"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/r404r/RnpArmor/internal/mailpgp"
)

// The production initializer supplies the processor when the mail worker is
// integrated. A nil processor keeps the workbench visible but unavailable.
type mailWorkbench struct {
	processor mailpgp.Processor
	platform  mailPlatform

	epoch        uint64
	picking      bool
	req          mailpgp.Request
	job          *mailJob
	prompt       *mailPassphrase
	pass         mailPassphraseInput
	result       mailpgp.Result
	resultReady  bool
	problem      string
	body         mailBody
	bodyMode     int
	bodyPage     int
	candidate    string
	layer        int
	retryOpen    bool
	scroll       *ui.ScrollState
	attachments  *mailAttachmentSet
	checked      []bool
	save         *mailSaveJob
	saveReport   *mailSaveReport
	warnOpen     bool
	warnAccepted bool
	afterWarning func()
	dragProblem  string
	dragArmed    *ui.Signal[int] // index + 1, for the first drag after the warning

	keyPreview func(context.Context, mailpgp.KeyInspect) (mailpgp.KeyPreview, error)
	keyApply   func(context.Context, mailpgp.KeyApply) (mailpgp.KeyApplyResult, error)
	keyReload  func()
	keyPick    func(func(string))
	keyBusy    bool
	keyHold    *mailKeyHold
	keyNotice  string
	keyKeep    bool
	keyProblem string
	keyCancel  context.CancelFunc
}

type mailKeyHold struct {
	preview   mailpgp.KeyPreview
	scroll    *ui.ScrollState
	epoch     uint64
	path      string
	layer     []int
	workspace string
	picked    int
	pickedSet bool
}

func (m *mailWorkbench) dragArmedSignal() *ui.Signal[int] {
	if m.dragArmed == nil {
		m.dragArmed = ui.NewSignal(0)
	}
	return m.dragArmed
}

type mailJob struct {
	ctx         context.Context
	cancel      context.CancelFunc
	start       time.Time
	mu          sync.Mutex
	last        mailpgp.Progress
	promptStart time.Time
	promptTime  time.Duration
}

// ensureScroll returns a scroll state with its signals allocated.
// A zero ScrollState panics in TrackScroll because its place signal is nil.
func ensureScroll(p **ui.ScrollState) *ui.ScrollState {
	if *p == nil {
		*p = ui.NewScrollState()
	}
	return *p
}

func (j *mailJob) progress(p mailpgp.Progress) {
	j.mu.Lock()
	j.last = p
	j.mu.Unlock()
}

func (j *mailJob) currentProgress() mailpgp.Progress {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.last
}

func (j *mailJob) pause() {
	j.mu.Lock()
	j.promptStart = time.Now()
	j.mu.Unlock()
}

func (j *mailJob) resume() {
	j.mu.Lock()
	j.promptTime += time.Since(j.promptStart)
	j.promptStart = time.Time{}
	j.mu.Unlock()
}

func (j *mailJob) elapsed() time.Duration {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	if !j.promptStart.IsZero() {
		now = j.promptStart
	}
	return now.Sub(j.start) - j.promptTime
}

type mailPassphrase struct {
	key  mailpgp.Key
	mu   sync.Mutex
	done chan struct{}
	pass []byte
	err  error
}

func (p *mailPassphrase) answer(pass []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.done:
		clear(pass)
	default:
		p.pass, p.err = pass, err
		close(p.done)
	}
}

func (p *mailPassphrase) wait(ctx context.Context) ([]byte, error) {
	select {
	case <-p.done:
	case <-ctx.Done():
		p.answer(nil, ctx.Err())
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	pass := p.pass
	p.pass = nil
	if err := ctx.Err(); err != nil {
		clear(pass)
		return nil, err
	}
	return pass, p.err
}

func (s *uiState) mailOnMain(fn func()) {
	if s.mailDispatch != nil {
		s.mailDispatch(fn)
		return
	}
	mygo.RunOnMain(fn)
}

func (s *uiState) closeMailPrompt(err error) {
	m := &s.mail
	m.pass.clear()
	if m.prompt != nil {
		if m.job != nil {
			m.job.resume()
		}
		m.prompt.answer(nil, err)
		m.prompt = nil
	}
}

func (s *uiState) resetMail() {
	m := &s.mail
	if m.job != nil {
		m.job.cancel()
	}
	if m.save != nil {
		m.save.cancel()
	}
	s.closeMailPrompt(context.Canceled)
	if m.attachments != nil {
		m.attachments.retireAndWait()
	}
	m.result.Clear()
	m.body.clear()
	if m.keyCancel != nil {
		m.keyCancel()
	}
	if m.keyHold != nil {
		m.keyHold.preview.Clear()
	}
	*m = mailWorkbench{
		processor: m.processor, platform: m.platform,
		keyPreview: m.keyPreview, keyApply: m.keyApply,
		keyReload: m.keyReload, keyPick: m.keyPick,
		epoch: m.epoch + 1, warnAccepted: m.warnAccepted,
	}
}

// mailHoverHint classifies names known during a hover. Nil is unknown.
// One .eml or .msg is ready. Anything else is a rejection. The drop
// checks the paths of that drop again.
func mailHoverHint(paths []string) string {
	if paths == nil {
		return "unknown"
	}
	if validMailSelection(paths) {
		return "ready"
	}
	return "invalid"
}

func validMailSelection(paths []string) bool {
	if len(paths) != 1 {
		return false
	}
	switch strings.ToLower(filepath.Ext(paths[0])) {
	case ".eml", ".msg":
		return true
	default:
		return false
	}
}

func mailFingerprint(v string) string {
	v = strings.ToUpper(strings.TrimSpace(v))
	if len(v) != 32 && len(v) != 40 && len(v) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(v); err != nil {
		return ""
	}
	return v
}

func (s *uiState) openMail(paths []string) {
	if len(paths) != 1 {
		s.resetMail()
		s.mail.problem = "one_file"
		return
	}
	if !validMailSelection(paths) {
		s.resetMail()
		s.mail.problem = "file_type"
		return
	}
	s.startMail(mailpgp.Request{
		Path: paths[0], LibraryPath: s.libPath, Workspace: s.workspace,
		DefaultFingerprint: s.mailDefaultFP,
	})
}

func (s *uiState) startMail(req mailpgp.Request) {
	process := s.mail.processor
	if process == nil {
		return
	}
	// A selected layer and its siblings belong to this file and workspace.
	// Retain only the selector metadata while processing, never the old result.
	var layers []mailpgp.Layer
	if req.Layer != nil && req.Path == s.mail.req.Path && req.Workspace == s.mail.req.Workspace {
		layers = s.mail.result.Layers
	}
	notice := ""
	if s.mail.keyKeep && req.Path == s.mail.req.Path && req.Workspace == s.mail.req.Workspace && slices.Equal(req.Layer, s.mail.req.Layer) {
		notice = s.mail.keyNotice
	}
	s.resetMail()
	s.mail.result.Layers = layers
	s.mail.keyNotice = notice
	ctx, cancel := context.WithCancel(context.Background())
	j := &mailJob{ctx: ctx, cancel: cancel, start: time.Now(), last: mailpgp.Progress{Stage: mailpgp.StageParse}}
	s.mail.req, s.mail.job, s.mail.candidate = req, j, req.SelectedFingerprint

	go func() {
		result, err := process(ctx, req, mailpgp.Callbacks{
			Progress: j.progress,
			Passphrase: func(ctx context.Context, key mailpgp.Key) ([]byte, error) {
				// Tie a request-scoped prompt to the processing job as well.
				ctx, cancel := context.WithCancel(ctx)
				defer cancel()
				stop := context.AfterFunc(j.ctx, cancel)
				defer stop()
				prompt := &mailPassphrase{key: key, done: make(chan struct{})}
				s.mailOnMain(func() {
					if s.mail.job != j || ctx.Err() != nil {
						prompt.answer(nil, context.Canceled)
						return
					}
					s.closeMailPrompt(context.Canceled)
					s.mail.prompt = prompt
					j.pause()
					s.invalidateAll()
				})
				pass, err := prompt.wait(ctx)
				s.mailOnMain(func() {
					if s.mail.prompt == prompt {
						s.closeMailPrompt(context.Canceled)
						s.invalidateAll()
					}
				})
				return pass, err
			},
		})
		var body mailBody
		if err == nil && ctx.Err() == nil {
			body = prepareMailBody(ctx, &result)
		}
		if ctx.Err() != nil {
			result.Clear()
			body.clear()
			return
		}
		// RunOnMain is synchronous and may drop the callback at shutdown.
		// On success completeMail takes ownership by emptying both sources.
		s.mailOnMain(func() { s.completeMail(j, &result, &body, err) })
		result.Clear()
		body.clear()
	}()
}

func (s *uiState) completeMail(j *mailJob, result *mailpgp.Result, body *mailBody, err error) {
	m := &s.mail
	if m.job != j || j.ctx.Err() != nil {
		return
	}
	s.closeMailPrompt(context.Canceled)
	m.job = nil
	j.cancel()
	if errors.Is(err, context.Canceled) {
		s.resetMail()
		s.invalidateAll()
		return
	}
	m.problem = mailProblem(err)
	if m.problem == "decrypt_error" && m.req.SelectedFingerprint != "" && len(result.Candidates) > 0 {
		m.problem = "decrypt_retry"
	}
	m.resultReady = err == nil
	if len(result.Layers) == 0 && (m.resultReady || mailCanRetry(m.problem)) && m.req.Layer != nil {
		result.Layers = m.result.Layers
		for i, layer := range result.Layers {
			if slices.Equal(layer.Path, m.req.Layer) {
				m.layer = i + 1
				break
			}
		}
	}
	if m.resultReady {
		m.attachments = newMailAttachmentSet(result.Attachments)
		m.checked = make([]bool, len(result.Attachments))
		m.body = *body
		*body = mailBody{}
		if len(m.body.plain) == 0 && len(m.body.formatted) > 0 {
			m.bodyMode = 1
		}
	} else {
		// Errors can carry retry metadata, but never expose partial plaintext.
		for _, attachment := range result.Attachments {
			clear(attachment.Bytes)
		}
	}
	clear(result.PlainText)
	clear(result.HTML)
	result.PlainText, result.HTML, result.Attachments = nil, nil, nil
	if result.SourceSHA != "" {
		m.req.SourceSHA = result.SourceSHA
	}
	if result.LayerSHA != "" {
		m.req.LayerSHA = result.LayerSHA
	}
	m.result = *result
	*result = mailpgp.Result{}
	s.invalidateAll()
}

func mailProblem(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, mailpgp.ErrFileType):
		return "file_type"
	case errors.Is(err, mailpgp.ErrMalformed):
		return "malformed"
	case errors.Is(err, mailpgp.ErrKeyring):
		return "keyring_error"
	case errors.Is(err, mailpgp.ErrKeyringTooLarge):
		return "keyring_too_large"
	case errors.Is(err, mailpgp.ErrTooLarge):
		return "too_large"
	case errors.Is(err, mailpgp.ErrLossyMSG):
		return "lossy_msg"
	case errors.Is(err, mailpgp.ErrMissingSecret):
		return "missing_secret"
	case errors.Is(err, mailpgp.ErrBadPassphrase):
		return "bad_passphrase"
	case errors.Is(err, mailpgp.ErrDecrypt):
		return "decrypt_error"
	case errors.Is(err, mailpgp.ErrChooseLayer):
		return "choose_layer"
	case errors.Is(err, mailpgp.ErrNoPublicKey):
		return "key_no_key"
	case errors.Is(err, mailpgp.ErrKeyMaterial):
		return "key_rejected"
	case errors.Is(err, mailpgp.ErrKeyStale):
		return "key_stale"
	case errors.Is(err, mailpgp.ErrSourceChanged):
		return "key_reopen"
	default:
		return "process_error"
	}
}

func (s *uiState) mailPassphraseCallback() func(context.Context, mailpgp.Key) ([]byte, error) {
	return func(ctx context.Context, key mailpgp.Key) ([]byte, error) {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		prompt := &mailPassphrase{key: key, done: make(chan struct{})}
		s.mailOnMain(func() {
			if ctx.Err() != nil {
				prompt.answer(nil, context.Canceled)
				return
			}
			s.closeMailPrompt(context.Canceled)
			s.mail.prompt = prompt
			if s.mail.job != nil {
				s.mail.job.pause()
			}
			s.invalidateAll()
		})
		pass, err := prompt.wait(ctx)
		s.mailOnMain(func() {
			if s.mail.prompt == prompt {
				s.closeMailPrompt(context.Canceled)
				s.invalidateAll()
			}
		})
		return pass, err
	}
}

func mailSignatureWarning(r mailpgp.Result) bool {
	for _, sig := range r.Signatures {
		if sig.Status != mailpgp.SignatureValid || sig.SignatureExpiry {
			return true
		}
	}
	return len(r.Signatures) == 0 && (r.Protection == mailpgp.ProtectionSigned ||
		r.Protection == mailpgp.ProtectionEncryptedSigned)
}

func mailKeyFingerprint(key mailpgp.Key) string {
	if fp := mailFingerprint(key.PrimaryFingerprint); fp != "" {
		return fp
	}
	return mailFingerprint(key.Fingerprint)
}
