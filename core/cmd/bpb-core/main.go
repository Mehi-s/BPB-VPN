// Command bpb-core is the native BPB engine for desktop platforms. The Flutter app
// starts it as a child process and connects over a reverse localhost TCP channel
// (the app listens, the core dials back), so the whole native side — Xray-core, its
// TUN, the scanner and the DNS checker — runs outside Dart.
//
// On Windows the tun inbound of the Xray build used here creates a Wintun adapter and
// sets the routes, DNS and WFP leak filters by itself (proxy/tun/tun_windows.go in
// xray-core). Creating the adapter, routes and filters needs administrator rights,
// which the packaged app requests in its manifest (windows/runner/runner.exe.manifest).
package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"bpb/core/xray"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("bpb-core: ")

	addr := flag.String("addr", "", "control server address (host:port) to dial back")
	token := flag.String("token", "", "shared token for the control handshake")
	dataDir := flag.String("data-dir", "", "directory for geo data, logs and tunnel state")
	flag.Parse()

	if *addr == "" {
		log.Fatal("--addr is required")
	}
	dir := *dataDir
	if dir == "" {
		exe, err := os.Executable()
		if err != nil {
			log.Fatalf("locate executable: %v", err)
		}
		dir = filepath.Join(filepath.Dir(exe), "data")
	}
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o755); err != nil {
		log.Fatalf("create data dir: %v", err)
	}

	// Xray reads geoip.dat / geosite.dat from here.
	xray.InitEnv(dir)

	srv := newServer(*addr, *token, dir)

	// A killed app must not leave the tunnel up: stop the core on a signal too.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		srv.close()
	}()

	if err := srv.serve(); err != nil {
		log.Printf("control: %v", err)
	}
	srv.stopCore()
}
