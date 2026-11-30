package rnp

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/r404r/RnpArmor/internal/loadlib"
)

var (
	ErrClosed  = errors.New("session closed")
	ErrReenter = errors.New("librnp call from the password callback")
	ErrPass    = errors.New("passphrase unavailable")
	ErrNoKey   = errors.New("session has no generated key")
)

// VerifyResult is the outcome of a detached signature check.
// MathValid means librnp reported RNP_SUCCESS for that signature against
// a key in this session. IdentityTrusted is always false: a signature
// check is not an identity or trust decision.
type VerifyResult struct {
	MathValid         bool
	Status            uint32
	StatusText        string
	IdentityTrusted   bool
	SignerKeyID       string
	SignerFingerprint string
	CreatedUnix       uint32
	ExpiresUnix       uint32
	HashAlg           string
}

type KeySummary struct {
	Fingerprint string
	KeyID       string
	PrimaryUID  string
	Algorithm   string
	CreatedUnix uint32
	ExpiresUnix uint64 // declared absolute expiry; zero means no expiry
	HasSecret   bool
	IsLocked    bool
	IsProtected bool // secret only; public keys stay false
	// KeyMaterialValid is rnp_key_is_valid. It ignores the secret and can
	// stay true after the 64-bit validity end. SecretProtection is
	// rnp_key_get_protection_type when a secret part exists. ValidTillKnown
	// is rnp_key_valid_till64: false when that read fails. ValidTillUnix is
	// the absolute end. The unlimited sentinel is ^uint64(0). Zero means
	// the key was never valid. A revocation is folded into that end.
	KeyMaterialValid bool
	SecretProtection string
	ValidTillKnown   bool
	ValidTillUnix    uint64
	IsRevoked        bool
	CanSign          bool
	CanEncrypt       bool
	CanCertify       bool
	CanAuth          bool
	IsPrimary        bool
	IsSub            bool
	Subkeys          []KeySummary
	// UserIDs and Certifications are set for a primary key. Photo
	// attributes are omitted. A certification is not a trust decision.
	UserIDs        []string
	Certifications []UserIDCertification
}

// UsableSecret reports a real secret this process can use. None,
// Encrypted, and Encrypted-Hashed count, including a passphrase-locked
// secret. GPG-None, GPG-Smartcard, Unknown, and a failed read do not.
// An invalid or revoked key does not.
func (k KeySummary) UsableSecret() bool {
	if !k.HasSecret || !k.KeyMaterialValid || k.IsRevoked {
		return false
	}
	switch k.SecretProtection {
	case "None", "Encrypted", "Encrypted-Hashed":
		return true
	default:
		return false
	}
}

// KeyValidAt reports whether the 64-bit validity end still covers now.
// A failed read, the never-valid sentinel 0, and an end at or before now
// are not covered. The unlimited sentinel stays covered. This is separate
// from KeyMaterialValid: rnp_key_is_valid can stay true after the end.
func (k KeySummary) KeyValidAt(now time.Time) bool {
	if !k.ValidTillKnown {
		return false
	}
	unix := now.Unix()
	if unix < 0 {
		return false
	}
	return uint64(unix) < k.ValidTillUnix
}

// Certification levels passed to rnp_key_certification_create.
// Empty on a request means generic. Positive is never the default.
const (
	CertGeneric  = "generic"
	CertPersona  = "persona"
	CertCasual   = "casual"
	CertPositive = "positive"
)

// UserIDCertification is one certification or certification-revocation
// signature on a user ID. SignerFingerprint is the issuer stored in the
// packet and may be only a key ID. VerifiedFingerprint is the signer's
// full fingerprint, and only after the signature check succeeds.
// SignerMissing is true when that signer's public key is not in this
// session. Valid is only the signature check.
//
// Standing is the read-only recognition for this signature. It does not
// mark the key trusted. CertificationBadgeGreen is the only gate for the
// pale badge: the check succeeded, the signer has a real usable secret,
// the signature is not a self-signature, the verified fingerprint is
// complete, the expiration was read and has not passed, the signature is
// already in effect, its time detail was readable, and the certification
// is definitely not withdrawn. The signing and target primaries also
// need KeyValidAt. Every other standing stays ordinary.
//
// ExpireSeconds is the value from rnp_signature_get_expiration: seconds
// after CreatedUnix, not an absolute time. Zero means no expiration.
// ExpireKnown is false when that read fails. RevocableUnknown means the
// Revocable subpacket could not be read, which is not the same as absent.
type UserIDCertification struct {
	UserID            string
	userIDRaw         string
	SignerFingerprint string
	Level             string
	CreatedUnix       uint32
	Valid             bool
	// SignatureExpired is the true-expiry detail RNP_ERROR_SIG_EXPIRED.
	// The top-level RNP_ERROR_SIGNATURE_EXPIRED is not enough: that status
	// is also returned when the only detail is a future timestamp.
	// SignatureFuture is that not-yet-valid detail. SignatureTimeUnknown
	// means the detail list could not be read as one of those two.
	// None of the three is a failed check, and the verified fingerprint
	// stays for each of them as well as for a clean success.
	SignatureExpired     bool
	SignatureFuture      bool
	SignatureTimeUnknown bool
	SignerMissing        bool
	SigKind              string
	VerifiedFingerprint  string
	SignerHasSecret      bool
	SelfSigned           bool
	Standing             string
	NotRevocable         bool
	RevocableUnknown     bool
	HasSignatureTarget   bool
	RevokerFingerprint   string
	ExpireSeconds        uint32
	ExpireKnown          bool
}

// CertifyRequest signs each user ID once. Signer and target are primary
// key fingerprints. The signer must be a secret key that can certify.
// The target must be someone else's public key.
type CertifyRequest struct {
	SignerFingerprint string
	TargetFingerprint string
	UserIDs           []string
	Level             string
}

// SubkeyGenRequest asks AddSubkey to append one subkey to an existing
// primary secret key. Usage is encrypt, sign, or authenticate.
// Unprotected skips secret-key protection. The default false keeps it.
type SubkeyGenRequest struct {
	Usage         string
	Algorithm     string
	Bits          int
	Curve         string
	HashAlg       string
	Cipher        string
	ExpirationSec uint32
	Unprotected   bool
}

type KeyGenRequest struct {
	UserID        string
	PrimaryAlg    string
	PrimaryBits   int
	PrimaryCurve  string
	SubkeyAlg     string
	SubkeyBits    int
	SubkeyCurve   string
	HashAlg       string
	SymmCipher    string
	S2KIterations uint32
	ExpirationSec uint32
	Unprotected   bool // omit protection JSON; default false stays protected
}

type EncryptOptions struct {
	RecipientFprints []string
	Password         string
	SignerFprint     string
	Cipher           string
	Compression      string
	CompressionLevel int
	Armor            bool
}

type SignMode string

const (
	SignModeCleartext SignMode = "cleartext"
	SignModeDetached  SignMode = "detached"
	SignModeInline    SignMode = "inline"
)

type DecryptVerifyResult struct {
	Plaintext string
	Verify    VerifyResult
}

func defaultAlg(v, d string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return d
	}
	return strings.ToUpper(v)
}

// Session is the only owner of one rnp_ffi_t. Do and the methods that call
// it take s.mu and then the process-wide apiMu, so two sessions cannot
// enter librnp at once. The password callback runs on that same OS thread
// and must not call back into the session.
type Session struct {
	mu         sync.Mutex
	ffi        uintptr
	primary    uintptr
	encKey     uintptr
	slot       uintptr
	closed     bool
	enteredTID int
	callsAt    int
}

var apiMu sync.Mutex

// DefaultLibrary is the absolute librnp path from RNPARMOR_LIBRNP or the
// executable directory. It does not look at the working directory.
func DefaultLibrary() (string, error) { return loadlib.Resolve() }

// Probe loads librnp and returns rnp_version_string. It does not create
// a keyring and does not read a passphrase.
func Probe(path string) (string, error) {
	if err := ensureLib(path); err != nil {
		return "", err
	}
	apiMu.Lock()
	defer apiMu.Unlock()
	if bound.version == nil {
		return "", errors.New("rnp_version_string was not bound")
	}
	v := bound.version()
	if v == "" {
		return "", errors.New("empty librnp version")
	}
	return v, nil
}

var (
	loadOnce   sync.Once
	loadErr    error
	loadedPath string
)

func ensureLib(path string) error {
	loadOnce.Do(func() {
		h, err := loadlib.Open(path)
		if err != nil {
			loadErr = err
			return
		}
		loadErr = bind(h)
		loadedPath = path
	})
	if loadErr != nil {
		return loadErr
	}
	if loadedPath != path {
		return fmt.Errorf("librnp already loaded from %s", loadedPath)
	}
	return nil
}

// Open creates an empty GPG-format ffi and registers the password slot.
// pass is copied. The caller can wipe its own buffer. Open does not read
// or write the default keyring. An empty passphrase is ErrPass.
func Open(libPath string, pass []byte) (*Session, error) {
	if inCallback.Load() {
		return nil, ErrReenter
	}
	if len(pass) == 0 || len(pass) > maxPass {
		return nil, ErrPass
	}
	return openPrepared(libPath, pass)
}

// OpenOptionalPass is Open for public and read-only work. An empty
// passphrase is allowed and still rejected when longer than maxPass.
// Secret unlock, sign, decrypt, and protected export need a later
// non-empty passphrase. The slot is copied; the caller can wipe pass.
func OpenOptionalPass(libPath string, pass []byte) (*Session, error) {
	if inCallback.Load() {
		return nil, ErrReenter
	}
	if len(pass) > maxPass {
		return nil, ErrPass
	}
	return openPrepared(libPath, pass)
}

func openPrepared(libPath string, pass []byte) (*Session, error) {
	if inCallback.Load() {
		return nil, ErrReenter
	}
	if err := ensureLib(libPath); err != nil {
		return nil, err
	}
	id, err := newSlot(pass)
	if err != nil {
		return nil, err
	}
	apiMu.Lock()
	defer apiMu.Unlock()
	var ffi uintptr
	if err := bound.check("ffi_create", bound.ffiCreate(&ffi, "GPG", "GPG")); err != nil {
		dropSlot(id)
		return nil, err
	}
	if err := bound.check("set_pass_provider", bound.setPass(ffi, passCB, id)); err != nil {
		bound.ffiDestroy(ffi)
		dropSlot(id)
		return nil, err
	}
	return &Session{ffi: ffi, slot: id}, nil
}

// Close destroys key handles, the ffi, and the password slot. The purego
// trampoline stays allocated for the process; the slot and passphrase do not.
func (s *Session) Close() error {
	if inCallback.Load() {
		return ErrReenter
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	apiMu.Lock()
	defer apiMu.Unlock()
	if s.primary != 0 {
		bound.keyDestroy(s.primary)
		s.primary = 0
	}
	if s.encKey != 0 {
		bound.keyDestroy(s.encKey)
		s.encKey = 0
	}
	if s.ffi != 0 {
		bound.ffiDestroy(s.ffi)
		s.ffi = 0
	}
	dropSlot(s.slot)
	s.slot = 0
	return nil
}

// Do runs fn on the caller's goroutine while holding the session. Call it
// from a worker, not from the MyGo UI thread. The password callback is
// synchronous on this same OS thread.
func (s *Session) Do(ctx context.Context, fn func(context.Context) error) error {
	if inCallback.Load() {
		return ErrReenter
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	s.enteredTID = currentTID()
	apiMu.Lock()
	defer apiMu.Unlock()
	return fn(ctx)
}

// Go starts Do on another goroutine and returns before fn finishes.
// The UI thread uses this so a librnp call does not block the window.
func (s *Session) Go(ctx context.Context, fn func(context.Context) error) <-chan error {
	ch := make(chan error, 1)
	go func() {
		ch <- s.Do(ctx, fn)
	}()
	return ch
}

func (s *Session) Version(ctx context.Context) (string, error) {
	var v string
	err := s.Do(ctx, func(context.Context) error {
		v = bound.version()
		return nil
	})
	return v, err
}

// SetPassphrase replaces the slot's copy. It does not log pass.
func (s *Session) SetPassphrase(pass []byte) error {
	if inCallback.Load() {
		return ErrReenter
	}
	if len(pass) == 0 || len(pass) > maxPass {
		return ErrPass
	}
	sl := slotByID(s.slot)
	if sl == nil {
		return ErrClosed
	}
	sl.mu.Lock()
	defer sl.mu.Unlock()
	wipe(sl.pass)
	sl.pass = append([]byte(nil), pass...)
	sl.cancel = false
	return nil
}

// SetPassCancel makes the callback refuse without writing a passphrase.
func (s *Session) SetPassCancel(on bool) error {
	if inCallback.Load() {
		return ErrReenter
	}
	sl := slotByID(s.slot)
	if sl == nil {
		return ErrClosed
	}
	sl.mu.Lock()
	sl.cancel = on
	sl.mu.Unlock()
	return nil
}

func (s *Session) PasswordCalls() int {
	sl := slotByID(s.slot)
	if sl == nil {
		return 0
	}
	sl.mu.Lock()
	n := sl.calls
	sl.mu.Unlock()
	return n
}

func (s *Session) callbackTID() int {
	sl := slotByID(s.slot)
	if sl == nil {
		return 0
	}
	sl.mu.Lock()
	n := sl.tid
	sl.mu.Unlock()
	return n
}

// RequestPassword asks librnp to invoke the provider and checks that the
// returned buffer matches the slot. The bytes are wiped and not logged.
func (s *Session) RequestPassword(ctx context.Context) error {
	return s.Do(ctx, func(context.Context) error {
		return s.requestPassword()
	})
}

func (s *Session) requestPassword() error {
	var p uintptr
	if err := bound.check("request_password", bound.requestPass(s.ffi, 0, "decrypt", &p)); err != nil {
		if p != 0 {
			bound.bufClear(p, uintptr(cStringLen(p)))
			bound.bufDestroy(p)
		}
		return err
	}
	if p == 0 {
		return ErrPass
	}
	got := append([]byte(nil), readCString(p, maxPass)...)
	n := uintptr(len(got))
	bound.bufClear(p, n+1)
	bound.bufDestroy(p)
	sl := slotByID(s.slot)
	if sl == nil {
		wipe(got)
		return ErrClosed
	}
	sl.mu.Lock()
	same := len(got) == len(sl.pass) && subtleEqual(got, sl.pass)
	sl.mu.Unlock()
	wipe(got)
	if !same {
		return ErrPass
	}
	if s.callbackTID() != s.enteredTID {
		return fmt.Errorf("password callback thread %d, caller thread %d", s.callbackTID(), s.enteredTID)
	}
	return nil
}

func cStringLen(p uintptr) int {
	return len(readCString(p, maxPass+1))
}

func subtleEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var d byte
	for i := range a {
		d |= a[i] ^ b[i]
	}
	return d == 0
}

// Burn runs rnp_calculate_iterations on the session thread. It is the
// stand-in for a long librnp call: cancellation is observed only after
// the call returns, and nothing is written.
func (s *Session) Burn(ctx context.Context, msec int) error {
	return s.Do(ctx, func(ctx context.Context) error {
		var n uintptr
		if err := bound.check("calculate_iterations", bound.calcIter("SHA256", uintptr(msec), &n)); err != nil {
			return err
		}
		return ctx.Err()
	})
}
