package rand

import (
	"io"

	"github.com/xtaci/xlib-go/sys"
)

const reseedInterval = 1 << 24

var Reader io.Reader = New()

func New() io.Reader {
	if sys.HasAESHardwareSupport() {
		return NewAES()
	}

	return NewChacha8()
}
