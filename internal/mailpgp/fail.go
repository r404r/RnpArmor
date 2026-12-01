package mailpgp

import "errors"

type failure struct {
	code   ErrorCode
	detail string
}

// Error returns only the stable code. Detail stays inside the process
// and is not printed, logged, or sent on the worker pipe.
func (f *failure) Error() string {
	return string(f.code)
}

func (f *failure) Unwrap() error { return f.code }

func fail(code ErrorCode, detail string) error {
	return &failure{code: code, detail: detail}
}

func isCode(err error, code ErrorCode) bool {
	return errors.Is(err, code)
}
