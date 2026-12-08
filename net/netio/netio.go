package netio

import (
	"errors"
	"io"
	"net"
)

// errInvalidWrite means that a write returned an impossible count.
var errInvalidWrite = errors.New("invalid write result")

// Copy copies from src to dst until EOF on src or a non-ignorable error.
//
// It is intended for stream-oriented sockets (TCP, DTLS stream): the
// first error aborts the copy, and the io.WriterTo / io.ReaderFrom fast
// paths are used when available to avoid an allocation and a copy.
// Datagram sockets should use CopyDatagram instead, which drops
// per-datagram errors and cannot use those fast paths.
//
// Copy closes both src and dst on return, including the error paths.
// It returns the number of bytes copied and the first error encountered,
// if any.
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

	return io.Copy(dst, src)
}
