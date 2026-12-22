package session

import "context"

type keepSessionKey struct{}

// ContextWithKeepSession returns a context whose stream keeps its session for
// the next stream even while the pool is suspended: the session is pooled when
// the stream ends, and the next stream takes it, then closes it as usual when
// it ends. A latency test warms a session this way and then times a stream on
// it. A kept session no stream takes is closed by maintenance after
// keptIdleGrace. Without suspension it changes nothing.
func ContextWithKeepSession(ctx context.Context) context.Context {
	return context.WithValue(ctx, keepSessionKey{}, true)
}

func keepSessionFromContext(ctx context.Context) bool {
	keep, _ := ctx.Value(keepSessionKey{}).(bool)
	return keep
}
