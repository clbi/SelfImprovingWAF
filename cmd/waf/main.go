// Command waf is a reverse proxy and web application firewall that learns the
// applications it protects.
//
// Send it SIGHUP to reload the configuration file without downtime.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/config"
	"github.com/clbi/SelfImprovingWAF/internal/server"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// shutdownTimeout is below the 10 seconds that Docker waits before it kills.
const shutdownTimeout = 8 * time.Second

func main() {
	path := flag.String("config", "/etc/waf/waf.yaml", "path of the configuration file")
	check := flag.Bool("check", false, "check the configuration file and exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}
	if err := run(*path, *check); err != nil {
		fmt.Fprintln(os.Stderr, "waf:", err)
		os.Exit(1)
	}
}

func run(path string, check bool) error {
	// Registered first, so that an early SIGHUP does not end the process.
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	stop, cancelStop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancelStop()

	cfg, err := config.Load(path)
	if err != nil || check {
		return err
	}
	srv := server.New(os.Stdout)
	if err := srv.Apply(cfg); err != nil {
		return err
	}

	for stop.Err() == nil {
		select {
		case <-stop.Done():
		case <-reload:
			cfg, err := config.Load(path)
			if err == nil {
				err = srv.Apply(cfg)
			}
			if err != nil {
				srv.Log().Error("reload failed, keeping the previous configuration", "error", err)
			}
		}
	}

	srv.Log().Info("shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	return srv.Shutdown(ctx)
}
