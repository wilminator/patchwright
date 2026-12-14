package transport

import (
	"context"
	"fmt"
	"log/slog"
)

type noticeKey struct{}

// WithNotice returns ctx carrying logf, which a transport uses to say what
// it did on its own, such as trying again. A job passes its job log here.
// A connection keeps the function it was dialed with.
func WithNotice(ctx context.Context, logf func(format string, args ...any)) context.Context {
	return context.WithValue(ctx, noticeKey{}, logf)
}

// Notices returns the function set by WithNotice, or else one that writes
// to the server log.
func Notices(ctx context.Context) func(format string, args ...any) {
	if f, ok := ctx.Value(noticeKey{}).(func(string, ...any)); ok {
		return f
	}
	return func(format string, args ...any) { slog.Warn(fmt.Sprintf(format, args...)) }
}
