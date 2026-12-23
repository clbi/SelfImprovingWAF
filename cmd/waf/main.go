// Command waf is a reverse proxy and web application firewall that learns the
// applications it protects.
//
// "waf api PATH" calls the admin API of a running WAF. "waf sbom" lists what
// the binary is built from. "waf compare" checks that the WAF answers like the
// proxy it is going to replace. Send SIGHUP to reload the configuration file without downtime.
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

const defaultConfig = "/etc/waf/waf.yaml"

// shutdownTimeout is below the 10 seconds that Docker waits before it kills.
const shutdownTimeout = 8 * time.Second

func main() {
	if len(os.Args) > 1 && os.Args[1] == "api" {
		if err := callAPI(os.Args[2:], os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "waf api:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "sbom" {
		if err := writeSBOM(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "waf sbom:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "compare" {
		if err := compare(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "waf compare:", err)
			os.Exit(1)
		}
		return
	}
	path := flag.String("config", defaultConfig, "path of the configuration file")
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

	if check {
		_, err := config.Load(path)
		return err
	}
	srv := server.New(path, version, os.Stdout)
	if err := srv.Reload(stop); err != nil {
		return err
	}

	for stop.Err() == nil {
		select {
		case <-stop.Done():
		case <-reload:
			if err := srv.Reload(stop); err != nil {
				srv.Log().Error("reload failed, keeping the previous configuration", "error", err)
			}
		}
	}

	srv.Log().Info("shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	return srv.Shutdown(ctx)
}
