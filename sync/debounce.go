package sync

import (
	"sync/atomic"
	"time"
)

// Debounce coalesces bursts of Trigger calls. Each Trigger blocks until
// either the quiet period d elapses with no newer Trigger or Stop, or it is
// superseded by one.
//
// It is safe for concurrent use.
type Debounce struct {
	cancel atomic.Pointer[chan struct{}]
	d      time.Duration
}

// NewDebounce returns a Debounce with quiet period duration.
// It panics if duration <= 0.
func NewDebounce(duration time.Duration) *Debounce {
	if duration <= 0 {
		panic("lib/sync: debounce duration must be greater than 0")
	}

	return &Debounce{d: duration}
}

// Stop cancels the current round, if any. The pending Trigger, if there is
// one, returns false.
//
// It reports whether a pending Trigger was cancelled. It returns false if
// nothing was pending, including when the pending Trigger is already returning
// true.
func (d *Debounce) Stop() bool {
	cancel := d.cancel.Swap(nil)
	if cancel == nil {
		return false
	}

	close(*cancel)
	return true
}

// Trigger (re)starts the quiet period and blocks until it resolves.
//
// It returns true if the full period d elapsed without a newer Trigger or
// Stop, which makes this call the winner of its burst. It returns false if a
// later Trigger or Stop superseded it.
func (d *Debounce) Trigger() bool {
	cancel := make(chan struct{})
	if cancel := d.cancel.Swap(&cancel); cancel != nil {
		close(*cancel)
	}

	timer := time.NewTimer(d.d)
	defer timer.Stop()

	select {
	case <-timer.C:
	case <-cancel:
		return false
	}

	return d.cancel.CompareAndSwap(&cancel, nil)
}
