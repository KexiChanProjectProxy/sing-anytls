package anytls

import (
	"context"

	M "github.com/sagernet/sing/common/metadata"
)

type forwardedSourceKey struct{}

// ContextWithForwardedSource returns ctx carrying the source address a client
// sent for a stream, see ServiceConfig.AcceptForwardedSource.
func ContextWithForwardedSource(ctx context.Context, source M.Socksaddr) context.Context {
	return context.WithValue(ctx, forwardedSourceKey{}, source)
}

// ForwardedSourceFromContext returns the source address the client sent for
// the stream whose handler got ctx. The client claims it, so it is only as
// trustworthy as the client.
func ForwardedSourceFromContext(ctx context.Context) (M.Socksaddr, bool) {
	source, ok := ctx.Value(forwardedSourceKey{}).(M.Socksaddr)
	return source, ok && source.IsValid()
}
