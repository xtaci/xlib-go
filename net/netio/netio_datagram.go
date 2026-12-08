package netio

import (
	"io"
	"net"
	"time"

	liberrors "github.com/xtaci/xlib-go/net/errors"
)

func ReadRetry(r io.Reader, buf []byte) (n int, err error) {
	for {
		n, err = r.Read(buf)
		if !liberrors.ReadRetryable(err) {
			break
		}
	}
	return n, err
}

func WriteRetry(w io.Writer, buf []byte) (n int, err error) {
	const maxRetry = 36 // ~2s
	const maxBackoff = 64 * time.Millisecond
	backoff := time.Millisecond

	var count int
	for {
		n, err = w.Write(buf)
		if !liberrors.WriteRetryable(err) {
			break
		}

		count++
		if count >= maxRetry {
			// We have retried enough, return with the error.
			break
		}

		time.Sleep(backoff)
		if backoff >= maxBackoff {
			continue
		}
		backoff *= 2
	}
	return n, err
}

// CopyDatagram copies from src to dst until EOF on src, a read error
// that ReadRetry does not retry, or a write error that is not
// ignorable after WriteRetry has exhausted its bounded retries.
//
// It is intended for datagram-oriented sockets. Per-datagram errors
// classified as ignorable (e.g. ENOBUFS, WSAEMSGSIZE) drop the current
// datagram and the copy continues; any other error aborts it. Datagrams
// that were dropped are not counted in written.
//
// The io.ReaderFrom / io.WriterTo fast paths are deliberately not used
// here: datagram sockets may not support them, and they cannot drop
// individual datagrams the way this loop does.
//
// mss is the receive buffer size, sized by the caller for the largest
// datagram expected on the link (e.g. 1472 for a 1500-byte MTU, or
// close to 8972 for a jumbo frame). CopyDatagram closes both src and
// dst on return, including the error paths.
func CopyDatagram(dst, src net.Conn, mss int) (written int64, err error) {
	defer src.Close()
	defer dst.Close()

	buf := make([]byte, mss)
	for {
		nr, er := ReadRetry(src, buf)
		if nr > 0 {
			nw, ew := WriteRetry(dst, buf[0:nr])
			if nw < 0 || nr < nw {
				nw = 0
				if ew == nil {
					ew = errInvalidWrite
				}
			}
			if liberrors.WriteIgnoreable(ew) {
				if nw != 0 {
					err = errInvalidWrite
					break
				}
				continue
			}
			written += int64(nw)
			if ew != nil {
				err = ew
				break
			}
		}
		if er != nil {
			if er != io.EOF {
				err = er
			}
			break
		}
	}
	return written, err
}
