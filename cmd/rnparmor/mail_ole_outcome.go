package main

const (
	mailWinCopy   = 1
	mailWinCancel = 0x00040101 // DRAGDROP_S_CANCEL
)

type mailOLEOutcome uint8

const (
	mailOLEUnconfirmed mailOLEOutcome = iota
	mailOLECopied
	mailOLECanceled
	mailOLEFailed
)

// EndOperation supplies an extraction result. Its effect is primarily for
// optimized moves, so S_OK without a COPY bit does not confirm a file copy.
func mailOLECompletion(hr, effects uint32) mailOLEOutcome {
	const (
		comAbort             = 0x80004004 // E_ABORT
		operationAborted     = 0x800703e3 // HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED)
		userCanceled         = 0x800704c7 // HRESULT_FROM_WIN32(ERROR_CANCELLED)
		copyEngineUserCancel = 0x80270000 // COPYENGINE_E_USER_CANCELLED
		copyEngineCancel     = 0x80270001 // COPYENGINE_E_CANCELLED
	)
	switch hr {
	case mailWinCancel, comAbort, operationAborted, userCanceled, copyEngineUserCancel, copyEngineCancel:
		return mailOLECanceled
	case 0: // S_OK
		if effects&mailWinCopy != 0 {
			return mailOLECopied
		}
	default:
		if int32(hr) < 0 {
			return mailOLEFailed
		}
	}
	return mailOLEUnconfirmed
}
