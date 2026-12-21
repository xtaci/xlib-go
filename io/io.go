package io

import (
	"errors"
	"io"

	exio "gitlab.com/go-extension/io"
)

// ErrShortWrite means that a write accepted fewer bytes than requested
// but failed to return an explicit error.
var ErrShortWrite = io.ErrShortWrite

// ErrInvalidWrite means that a write returned an impossible count.
var ErrInvalidWrite = errors.New("invalid write result")

// ErrShortBuffer means that a read required a longer buffer than was provided.
var ErrShortBuffer = io.ErrShortBuffer

// EOF is the error returned by Read when no more input is available.
// (Read must return EOF itself, not an error wrapping EOF,
// because callers will test for EOF using ==.)
// Functions should return EOF only to signal a graceful end of input.
// If the EOF occurs unexpectedly in a structured data stream,
// the appropriate error is either [ErrUnexpectedEOF] or some other error
// giving more detail.
var EOF = io.EOF

// ErrUnexpectedEOF means that EOF was encountered in the
// middle of reading a fixed-size block or data structure.
var ErrUnexpectedEOF = io.ErrUnexpectedEOF

// ErrNoProgress is returned by some clients of a [Reader] when
// many calls to Read have failed to return any data or error,
// usually the sign of a broken [Reader] implementation.
var ErrNoProgress = io.ErrNoProgress

// ErrWriteLimitExceeded is returned by LimitedWriter when the write limit is exceeded.
var ErrWriteLimitExceeded = exio.ErrWriteLimitExceeded

func LimitReader(r io.Reader, n int64) io.Reader {
	return io.LimitReader(r, n)
}

type LimitedReader = io.LimitedReader

// LimitWriter returns a Writer that reads from r
// but stops with EOF after n bytes.
// The underlying implementation is a *LimitedWriter.
func LimitWriter(w io.Writer, n int64) io.Writer {
	return exio.LimitWriter(w, n)
}

// A LimitedWriter reads from R but limits the amount of
// data returned to just N bytes. Each call to Read
// updates N to reflect the new amount remaining.
// Read returns EOF when N <= 0 or when the underlying R returns EOF.
type LimitedWriter = exio.LimitedWriter
