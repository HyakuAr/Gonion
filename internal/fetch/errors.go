package fetch

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"

	"gonion/internal/socks5"
)

// permanentError marks failures that another circuit cannot fix (the
// server refused us, or the remote file changed), so retries stop at once.
type permanentError struct{ err error }

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

func permanent(err error) error { return &permanentError{err} }

func IsPermanent(err error) bool {
	var pe *permanentError
	if errors.As(err, &pe) {
		return true
	}
	var re *socks5.ReplyError
	return errors.As(err, &re) && re.Permanent()
}

// backoff is jittered exponential: 2s, 4s, 8s... capped at 60s, each
// scaled by a random factor in [0.5, 1) so workers don't retry in lockstep.
// Jitter is not security-sensitive, so math/rand is fine here.
func backoff(attempt int) time.Duration {
	d := 2 * time.Second << min(attempt-1, 5)
	d = min(d, 60*time.Second)
	return time.Duration(float64(d) * (0.5 + rand.Float64()/2))
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-t.C:
		return nil
	}
}
