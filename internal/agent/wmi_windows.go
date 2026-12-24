package agent

import (
	"errors"

	"github.com/go-ole/go-ole"
)

// WMI error codes (WbemErrorEnum).
const (
	wbemNotSupported     = 0x8004100C
	wbemInvalidNamespace = 0x8004100E
)

// wmiErrorCode returns the code of a failed WMI query, 0 if there is none.
// The message follows the Windows display language, so it must not be
// compared. Scripting errors arrive as "exception occurred" with the WMI
// code in the details.
func wmiErrorCode(err error) uint32 {
	var oe *ole.OleError
	if !errors.As(err, &oe) {
		return 0
	}
	if e, ok := oe.SubError().(ole.EXCEPINFO); ok && e.SCODE() != 0 {
		return e.SCODE()
	}
	return uint32(oe.Code())
}
