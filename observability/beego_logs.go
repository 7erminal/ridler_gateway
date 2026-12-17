package observability

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/beego/beego/v2/core/logs"
)

// BridgeBeegoLogs routes Beego's own log output (startup banner, warnings)
// into the slog JSON stream, so there is one log format. It also raises
// Beego's level to Informational, which silences the extra access-style debug
// line Beego prints per request when runmode=dev.
func BridgeBeegoLogs() {
	logs.Register("slog_bridge", func() logs.Logger { return &beegoBridge{} })
	if err := logs.SetLogger("slog_bridge"); err != nil {
		slog.Default().Warn("beego_log_bridge_failed", "error", err.Error())
		return
	}
	// Remove the default colored console adapter if it was already added.
	_ = logs.GetBeeLogger().DelLogger(logs.AdapterConsole)
	logs.SetLevel(logs.LevelInformational)
}

type beegoBridge struct{}

func (b *beegoBridge) Init(string) error                { return nil }
func (b *beegoBridge) Destroy()                         {}
func (b *beegoBridge) Flush()                           {}
func (b *beegoBridge) SetFormatter(_ logs.LogFormatter) {}

func (b *beegoBridge) WriteMsg(lm *logs.LogMsg) error {
	msg := lm.Msg
	if len(lm.Args) > 0 {
		msg = fmt.Sprintf(lm.Msg, lm.Args...)
	}
	var level slog.Level
	switch {
	case lm.Level <= logs.LevelError:
		level = slog.LevelError
	case lm.Level == logs.LevelWarn:
		level = slog.LevelWarn
	case lm.Level == logs.LevelDebug:
		level = slog.LevelDebug
	default:
		level = slog.LevelInfo
	}
	slog.Default().Log(context.Background(), level, msg, "source", "beego")
	return nil
}
