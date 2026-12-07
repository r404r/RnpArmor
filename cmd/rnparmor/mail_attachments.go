package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/mailpgp"
)

// The native adapter publishes paths for the current hover generation only.
// It owns starting and stopping the OS drag session and releases any acquired
// promise on completion, cancellation, native startup failure or source loss.
type mailPlatform interface {
	HoverFiles(zone ui.Element) (paths []string, known bool)
	BindAttachmentDrag(window *mygo.Window, row ui.Element, source mailDragSource)
}

type mailDragSource struct {
	Name, MediaType string
	Size            int64
	Begin           func() *mailFilePromise
	ReportFailure   func(string)
}

// Call delivery only after the system has accepted a drop. Native format
// probing or requesting a file descriptor does not constitute acceptance.
type mailFilePromise struct {
	Context context.Context
	mu      sync.Mutex
	item    mailpgp.Attachment
	set     *mailAttachmentSet
	release func()
}

func (p *mailFilePromise) WriteAtDrop(ctx context.Context, dir string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.release == nil {
		return "", context.Canceled
	}
	ctx, cancel := p.deliveryContext(ctx)
	defer cancel()
	dirRoot, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer dirRoot.Close()
	return saveMailAttachment(ctx, dirRoot, p.item)
}

// writeAtExactDrop implements native receivers which have already selected
// the complete destination name. Only the explicit Save workflow numbers a
// conflicting filename.
func (p *mailFilePromise) writeAtExactDrop(ctx context.Context, path string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.release == nil {
		return context.Canceled
	}
	name := filepath.Base(path)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || safeMailName(name) != name {
		return os.ErrInvalid
	}
	ctx, cancel := p.deliveryContext(ctx)
	defer cancel()
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer root.Close()
	return writeNewMailFile(ctx, root, name, p.item.Bytes)
}

func (p *mailFilePromise) WriteContentsAtDrop(ctx context.Context, dst io.Writer) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.release == nil {
		return context.Canceled
	}
	ctx, cancel := p.deliveryContext(ctx)
	defer cancel()
	return writeMailBytes(ctx, dst, p.item.Bytes)
}

func (p *mailFilePromise) deliveryContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	if p.Context.Err() != nil {
		cancel()
	}
	stop := context.AfterFunc(p.Context, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func (p *mailFilePromise) Release() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.release != nil {
		p.release()
		p.release = nil
		p.item = mailpgp.Attachment{}
	}
}

// The UI owns the set until reset. Workers and native transfers hold a read
// lease so reset can cancel immediately and wipe once the last reader exits.
type mailAttachmentSet struct {
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	items  []mailpgp.Attachment
	users  int
	writes sync.WaitGroup
}

func newMailAttachmentSet(items []mailpgp.Attachment) *mailAttachmentSet {
	ctx, cancel := context.WithCancel(context.Background())
	for i := range items {
		items[i].Name = safeMailName(items[i].Name)
	}
	return &mailAttachmentSet{ctx: ctx, cancel: cancel, items: items}
}

func (a *mailAttachmentSet) borrow() ([]mailpgp.Attachment, func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ctx.Err() != nil {
		return nil, nil
	}
	a.users++
	return a.items, func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.users--
		a.clearIfRetired()
	}
}

func (a *mailAttachmentSet) retire() {
	a.cancel()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.clearIfRetired()
}

// Lock Add against retire before Wait begins. A completed writer signals
// before dispatching its report to the main thread.
func (a *mailAttachmentSet) beginWrite() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ctx.Err() != nil {
		return false
	}
	a.writes.Add(1)
	return true
}

func (a *mailAttachmentSet) retireAndWait() {
	a.retire()
	a.writes.Wait()
}

func (a *mailAttachmentSet) clearIfRetired() {
	if a.ctx.Err() != nil && a.users == 0 {
		for _, item := range a.items {
			clear(item.Bytes)
		}
		a.items = nil
	}
}

func safeMailName(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || strings.ContainsRune(`/\:*?"<>|`, r) {
			return '_'
		}
		return r
	}, name)
	for strings.Contains(name, "..") {
		name = strings.ReplaceAll(name, "..", "_")
	}
	name = strings.Trim(name, ". ")
	if name == "" {
		return "attachment"
	}
	stem, _, _ := strings.Cut(name, ".")
	switch strings.ToUpper(strings.TrimSpace(stem)) {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "COM¹", "COM²", "COM³",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³":
		name = "_" + name
	}
	ext := filepath.Ext(name)
	if len(name) > 200 {
		stem := strings.TrimSuffix(name, ext)
		ext = trimMailUTF8(ext, 24)
		name = strings.TrimRight(trimMailUTF8(stem, 200-len(ext)), ". ") + ext
	}
	return strings.TrimRight(name, ". ")
}

func trimMailUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

type mailSaveEntry struct {
	name    string
	problem string
}

type mailSaveReport struct {
	entries  []mailSaveEntry
	total    int
	canceled bool
}

type mailSaveJob struct {
	cancel context.CancelFunc
	mu     sync.Mutex
	done   int
	total  int
}

func (j *mailSaveJob) completed() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.done
}

func (j *mailSaveJob) advance() {
	j.mu.Lock()
	j.done++
	j.mu.Unlock()
}

func saveMailItems(ctx context.Context, dir string, items []mailpgp.Attachment, indices []int, advance func()) mailSaveReport {
	report := mailSaveReport{total: len(indices)}
	root, rootErr := os.OpenRoot(dir)
	if rootErr == nil {
		defer root.Close()
	}
	for _, index := range indices {
		if ctx.Err() != nil {
			report.canceled = true
			break
		}
		item := items[index]
		entry := mailSaveEntry{name: item.Name}
		if rootErr != nil {
			entry.problem = "save_directory"
		} else {
			name, err := saveMailAttachment(ctx, root, item)
			switch {
			case err == nil:
				entry.name = name
			case errors.Is(err, context.Canceled):
				report.canceled = true
				return report
			case errors.Is(err, os.ErrPermission):
				entry.problem = "save_permission"
			case errors.Is(err, os.ErrExist):
				entry.problem = "save_collision"
			default:
				entry.problem = "save_error"
			}
		}
		report.entries = append(report.entries, entry)
		advance()
	}
	return report
}

func saveMailAttachment(ctx context.Context, root *os.Root, item mailpgp.Attachment) (string, error) {
	name := safeMailName(item.Name)
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	for n := 1; n <= 10000; n++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if n > 1 {
			name = fmt.Sprintf("%s (%d)%s", base, n, ext)
		}
		err := writeNewMailFile(ctx, root, name, item.Bytes)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		return name, nil
	}
	return "", os.ErrExist
}

func writeNewMailFile(ctx context.Context, root *os.Root, name string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := writeMailBytes(ctx, f, data); err != nil {
		// Empty the open inode before removing the output. If the target
		// directory becomes non-writable while saving, removing the name
		// can fail even though the open file can still be truncated.
		return errors.Join(err, f.Truncate(0), f.Close(), root.Remove(name))
	}
	if err := f.Close(); err != nil {
		return errors.Join(err, root.Remove(name))
	}
	return nil
}

func writeMailBytes(ctx context.Context, dst io.Writer, data []byte) error {
	for len(data) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := data[:min(len(data), 128<<10)]
		n, err := dst.Write(chunk)
		if err != nil {
			return err
		}
		if n != len(chunk) {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return ctx.Err()
}

func (s *uiState) confirmMailPlaintext(action func()) {
	m := &s.mail
	if m.warnAccepted {
		action()
		return
	}
	m.afterWarning = action
	m.warnOpen = true
	s.invalidateAll()
}

func (s *uiState) makeMailDragSource(index int, item mailpgp.Attachment) mailDragSource {
	set := s.mail.attachments
	armed := s.mail.dragArmedSignal()
	return mailDragSource{
		Name: item.Name, MediaType: item.MediaType, Size: int64(len(item.Bytes)),
		Begin: func() *mailFilePromise {
			m := &s.mail
			if m.attachments != set || m.save != nil || m.picking || m.warnOpen {
				return nil
			}
			if !m.warnAccepted {
				// The first drag asks for permission. The next gesture gives
				// the adapter a fresh native pointer event to start a drag.
				s.confirmMailPlaintext(func() { armed.Set(index + 1) })
				return nil
			}
			items, release := set.borrow()
			if release == nil {
				return nil
			}
			armed.Set(0)
			m.dragProblem = ""
			return &mailFilePromise{Context: set.ctx, item: items[index], set: set, release: release}
		},
		ReportFailure: func(key string) {
			if s.mail.attachments == set {
				s.mail.dragProblem = key
				s.invalidateAll()
			}
		},
	}
}

func (s *uiState) chooseMailSaveDirectory(indices []int) {
	m := &s.mail
	if len(indices) == 0 || m.attachments == nil || m.save != nil || m.picking {
		return
	}
	s.confirmMailPlaintext(func() {
		s.pickMailPath(true, func(path string) {
			s.startMailSave(path, indices)
		})
	})
}

func (s *uiState) startMailSave(dir string, indices []int) {
	m := &s.mail
	if m.attachments == nil || m.save != nil {
		return
	}
	set := m.attachments
	items, release := set.borrow()
	if release == nil {
		return
	}
	if !set.beginWrite() {
		release()
		return
	}
	ctx, cancel := context.WithCancel(set.ctx)
	job := &mailSaveJob{cancel: cancel, total: len(indices)}
	m.save, m.saveReport = job, nil
	m.dragProblem = ""
	go func() {
		defer cancel()
		report := saveMailItems(ctx, dir, items, indices, job.advance)
		release()
		set.writes.Done()
		s.mailOnMain(func() {
			if s.mail.save == job {
				s.mail.save, s.mail.saveReport = nil, &report
				s.invalidateAll()
			}
		})
	}()
}
