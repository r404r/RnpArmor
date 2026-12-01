// Package mailpgp defines the contract for processing locally saved OpenPGP
// mail without giving the UI direct access to native cryptographic operations.
package mailpgp

import "context"

type Stage string

const (
	StageParse       Stage = "parse"
	StageMatch       Stage = "match"
	StageDecrypt     Stage = "decrypt"
	StageVerify      Stage = "verify"
	StageAttachments Stage = "attachments"
)

type Protection string

const (
	ProtectionPlain           Protection = "plain"
	ProtectionSigned          Protection = "signed"
	ProtectionEncrypted       Protection = "encrypted"
	ProtectionEncryptedSigned Protection = "encrypted-signed"
)

type SignatureStatus string

const (
	SignatureValid      SignatureStatus = "valid"
	SignatureInvalid    SignatureStatus = "invalid"
	SignatureMissingKey SignatureStatus = "missing-key"
	SignatureExpiredKey SignatureStatus = "expired-key"
	SignatureRevokedKey SignatureStatus = "revoked-key"
	SignatureUnchecked  SignatureStatus = "unchecked"
	// SignatureNotYetValid is a signature whose creation time is still in the future.
	// It is not a valid signature and not a signature-expiry flag.
	SignatureNotYetValid SignatureStatus = "not-yet-valid"
)

type Header struct {
	From, To, Date, Subject string
	// Fields records where each display string came from.
	Fields HeaderFields `json:"fields,omitempty"`
}

// HeaderOrigin is the source of one displayed field.
// message is this layer's own header block.
// outer is a fillHeader copy from an enclosing message.
// outlook is a nominal MAPI property (sent-representing, recipient, subject, or submit time)
// used when the transport field is missing or unusable.
// sender is only the actual sending agent. It is not a known From.
type HeaderOrigin string

const (
	HeaderOriginMessage HeaderOrigin = "message"
	HeaderOriginOuter   HeaderOrigin = "outer"
	HeaderOriginOutlook HeaderOrigin = "outlook"
	HeaderOriginSender  HeaderOrigin = "sender"
)

// HeaderField is one displayed header value.
// Covered is true only when Value comes from header bytes inside this layer's signed entity.
type HeaderField struct {
	Value   string       `json:"value,omitempty"`
	Origin  HeaderOrigin `json:"origin,omitempty"`
	Covered bool         `json:"covered"`
	Damaged bool         `json:"damaged,omitempty"`
}

// HeaderFields is the per-field source the UI reads beside the display strings.
type HeaderFields struct {
	From    HeaderField `json:"from,omitempty"`
	To      HeaderField `json:"to,omitempty"`
	Date    HeaderField `json:"date,omitempty"`
	Subject HeaderField `json:"subject,omitempty"`
}

type Key struct {
	// PacketID may name an encryption or signing subkey.
	PacketID           string
	Fingerprint        string
	PrimaryFingerprint string
	PrimaryKeyID       string
	UserID             string
	Protected          bool
}

type Signature struct {
	Status          SignatureStatus
	Signer          Key
	CreatedUnix     uint64
	Algorithm       string
	SignatureExpiry bool
}

type Attachment struct {
	// Name is the filename parsed from the message, unchanged.
	// Save-time rules belong to the UI: separators, controls, reserved names, length, collisions.
	Name, MediaType string
	// Bytes belongs to the result owner. It must not be persisted implicitly.
	Bytes []byte
}

type Layer struct {
	Path       []int
	Subject    string
	Protection Protection
}

type Request struct {
	Path, Workspace, LibraryPath string
	DefaultFingerprint           string
	SelectedFingerprint          string
	// SourceSHA and LayerSHA are the digests Process returned for the mail
	// that is already open. Preview, confirm, and a later check refuse a
	// different file or layer instead of treating it as that open.
	SourceSHA string
	LayerSHA  string
	// limits is the job-wide budget for one Process call.
	// Transport armor and presentable bytes are counted apart.
	limits *jobLimit
	Layer  []int
}

type Progress struct {
	Stage       Stage
	Done, Total int64 // Total is zero when the operation has no measurable units.
}

type Callbacks struct {
	Progress func(Progress)
	// Passphrase hands ownership of the returned bytes to the processor.
	Passphrase func(context.Context, Key) ([]byte, error)
}

type Result struct {
	Header                 Header
	Protection             Protection
	PlainText, HTML        []byte
	Attachments            []Attachment
	Signatures             []Signature
	Recipients, Candidates []Key
	UsedKey                *Key
	Layers                 []Layer
	// SourceSHA is the mail file that was read. LayerSHA is the selected
	// stored layer, including a ciphertext layer, not its plaintext.
	SourceSHA string
	LayerSHA  string
}

// Processor may return structured recipient or layer information along with
// an error. It runs off the UI thread and honors cancellation.
type Processor func(context.Context, Request, Callbacks) (Result, error)

type ErrorCode string

const (
	ErrFileType      ErrorCode = "file-type"
	ErrMalformed     ErrorCode = "malformed"
	ErrTooLarge      ErrorCode = "too-large"
	ErrLossyMSG      ErrorCode = "lossy-msg"
	ErrMissingSecret ErrorCode = "missing-secret"
	ErrBadPassphrase ErrorCode = "bad-passphrase"
	ErrDecrypt       ErrorCode = "decrypt"
	ErrChooseLayer   ErrorCode = "choose-layer"
	// ErrKeyring means a key ring file exists but cannot be read.
	// An empty workspace is not this error.
	ErrKeyring ErrorCode = "keyring"
	// ErrKeyringTooLarge means a public or secret ring is over the ring size cap.
	// It is not the mail message size limit.
	ErrKeyringTooLarge ErrorCode = "keyring-too-large"
	// ErrNoPublicKey means a chosen file has no OpenPGP public key.
	ErrNoPublicKey ErrorCode = "no-public-key"
	// ErrKeyMaterial means a key blob is secret, damaged, or over the cap.
	// It is not a failed signature.
	ErrKeyMaterial ErrorCode = "key-material"
	// ErrKeyStale means a key preview no longer matches the mail, layer, or workspace.
	ErrKeyStale ErrorCode = "key-stale"
	// ErrSourceChanged means the open mail file or selected layer changed.
	// The caller opens the file again. It is not a signature result.
	ErrSourceChanged ErrorCode = "source-changed"
)

func (e ErrorCode) Error() string { return string(e) }

// Clear releases owned body and attachment bytes on cancellation and replacement.
func (r *Result) Clear() {
	clear(r.PlainText)
	clear(r.HTML)
	for _, attachment := range r.Attachments {
		clear(attachment.Bytes)
	}
	*r = Result{}
}
