// Command sentinel runs the Sentinel API gateway.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/kunju004/Sentinel/internal/config"
	"github.com/kunju004/Sentinel/internal/server"
)

func main() {
	path := flag.String("config", "configs/sentinel.yaml", "path to the YAML config")
	check := flag.Bool("check", false, "validate the config and exit")
	flag.Parse()

	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid config:\n%v\n", err)
		os.Exit(2)
	}
	if *check {
		fmt.Println("config ok")
		return
	}

	var level slog.Level
	_ = level.UnmarshalText([]byte(cfg.Log.Level)) // validated in config
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := server.Run(ctx, cfg, log); err != nil {
		log.Error("fatal", "error", err)
		os.Exit(1)
	}
}
