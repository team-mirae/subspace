// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"errors"
	"io"
	"net/http"
	"os"
	"time"
)

// ErrBodyTooLarge and ErrBodyTimeout are ReadBody's two refusals.
var (
	ErrBodyTooLarge = errors.New("request body too large")
	ErrBodyTimeout  = errors.New("request body not received in time")
)

// ReadBody reads a request body of at most max bytes, giving the client
// within to send all of it.
//
// The public server has no ReadTimeout: it would cut the long-polls. So
// without this a client could send its headers and then nothing, and hold
// a handler (one of many per HTTP/2 connection) for as long as it liked
// (finding #41). The deadline is for this read only: once the body is in,
// it is cleared, so a handler that goes on to wait (a long-poll) isn't
// cancelled by it.
func ReadBody(w http.ResponseWriter, r *http.Request, max int64, within time.Duration) ([]byte, error) {
	rc := http.NewResponseController(w)
	// Not every ResponseWriter can (a test recorder, a wrapper that hides
	// the connection): then the server's own timeouts are all there is.
	rc.SetReadDeadline(time.Now().Add(within))
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	if err == nil || r.ProtoMajor >= 2 {
		// On HTTP/2 the deadline is the stream's, and until it has passed
		// the server keeps even a stream that the client gave up, with all
		// that came with the request.
		rc.SetReadDeadline(time.Time{})
	}
	var tooLarge *http.MaxBytesError
	switch {
	case err == nil:
		return b, nil
	// On HTTP/1.1 the deadline stays after a failure, already passed:
	// before it sends the answer, the server tries to read the rest of the
	// body off the connection, and without a deadline that read would wait
	// for the stalled client as the handler no longer does. It fails at
	// once instead, and the server closes the connection after answering.
	case errors.As(err, &tooLarge):
		return nil, ErrBodyTooLarge
	case errors.Is(err, os.ErrDeadlineExceeded):
		return nil, ErrBodyTimeout
	}
	return nil, err
}
