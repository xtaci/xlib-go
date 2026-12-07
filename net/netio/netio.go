package netio

import (
	"errors"
	"io"
	"net"

	liberrors "github.com/xtaci/xlib-go/net/errors"
)

// errInvalidWrite means that a write returned an impossible count.
var errInvalidWrite = errors.New("invalid write result")

func Copy(dst, src net.Conn) (written int64, err error) {
	defer src.Close()
	defer dst.Close()

	// If the reader has a WriteTo method, use it to do the copy.
	// Avoids an allocation and a copy.
	if wt, ok := src.(io.WriterTo); ok {
		return wt.WriteTo(dst)
	}
	// Similarly, if the writer has a ReadFrom method, use it to do the copy.
	if rf, ok := dst.(io.ReaderFrom); ok {
		return rf.ReadFrom(src)
	}

	buf := make([]byte, 4096)
	for {
		nr, er := src.Read(buf)
		if nr > 0 {
		write_retry:
			nw, ew := dst.Write(buf[0:nr])
			if nw < 0 || nr < nw {
				nw = 0
				if ew == nil {
					ew = errInvalidWrite
				}
			}
			if liberrors.WriteRetryable(ew) {
				if nw != 0 {
					err = errInvalidWrite
					break
				}
				goto write_retry
			}
			written += int64(nw)
			if ew != nil {
				err = ew
				break
			}
			if nr != nw {
				err = io.ErrShortWrite
				break
			}
		}
		if !liberrors.ReadRetryable(er) {
			if er != io.EOF {
				err = er
			}
			break
		}
	}
	return written, err
}
