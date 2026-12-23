package server

import (
	"context"
	"io"
	"log/slog"

	"github.com/clbi/SelfImprovingWAF/internal/config"
)

func newLogger(cfg config.Log, w io.Writer) *slog.Logger {
	var level slog.Level
	// The level was validated when the configuration was read.
	_ = level.UnmarshalText([]byte(cfg.Level))
	opts := &slog.HandlerOptions{Level: level}
	if cfg.Format == "text" {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}

// liveLogger returns a logger that always follows the current configuration,
// for parts that outlive a reload.
func (s *Server) liveLogger() *slog.Logger {
	return slog.New(liveHandler{server: s, with: func(h slog.Handler) slog.Handler { return h }})
}

type liveHandler struct {
	server *Server
	with   func(slog.Handler) slog.Handler // adds attributes and groups
}

func (h liveHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.server.Log().Handler().Enabled(ctx, level)
}

func (h liveHandler) Handle(ctx context.Context, r slog.Record) error {
	return h.with(h.server.Log().Handler()).Handle(ctx, r)
}

func (h liveHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	with := h.with
	h.with = func(base slog.Handler) slog.Handler { return with(base).WithAttrs(attrs) }
	return h
}

func (h liveHandler) WithGroup(name string) slog.Handler {
	with := h.with
	h.with = func(base slog.Handler) slog.Handler { return with(base).WithGroup(name) }
	return h
}
