// labsiem-agent tails a log file and ships new lines to the LabSIEM engine.
//
//	labsiem-agent -file /var/log/auth.log -server http://<siem-lab-ip>:8514
//
// The shared token is read from the LABSIEM_TOKEN environment variable so it
// doesn't show up in the process list.
package main

import (
	"flag"
	"log"
	"os"
	"time"
)

// maxBuffer caps how many unsent lines we hold while the engine is down,
// so a long outage can't eat all the agent's memory.
const maxBuffer = 50000

func main() {
	file := flag.String("file", "/var/log/auth.log", "log file to tail")
	source := flag.String("source", "auth.log", "parser name the engine should use")
	server := flag.String("server", "http://127.0.0.1:8514", "LabSIEM engine URL")
	interval := flag.Duration("interval", 2*time.Second, "how often to check for new lines")
	batch := flag.Int("batch", 500, "max lines per request")
	fromStart := flag.Bool("from-start", false, "send the whole file, not just new lines")
	flag.Parse()

	token := os.Getenv("LABSIEM_TOKEN")
	if token == "" {
		log.Fatal("set LABSIEM_TOKEN to the engine's shared token")
	}

	tailer, err := NewTailer(*file, *fromStart)
	if err != nil {
		log.Fatalf("open %s: %v", *file, err)
	}
	shipper := NewShipper(*server, token, *source)
	log.Printf("tailing %s -> %s", *file, *server)

	var pending []string
	for range time.Tick(*interval) {
		lines, err := tailer.Poll()
		if err != nil {
			log.Printf("read: %v", err)
		}
		pending = append(pending, lines...)
		if len(pending) > maxBuffer {
			log.Printf("buffer full, dropping %d oldest lines", len(pending)-maxBuffer)
			pending = pending[len(pending)-maxBuffer:]
		}

		// Ship in batches. On failure keep the lines and retry next tick.
		// TODO (Phase 3 exercise): exponential backoff, and a disk buffer so
		// lines survive an agent restart.
		for len(pending) > 0 {
			n := min(*batch, len(pending))
			resp, err := shipper.Send(pending[:n])
			if err != nil {
				log.Printf("ship: %v (will retry)", err)
				break
			}
			if resp.Alerts > 0 {
				log.Printf("sent %d lines, engine raised %d alerts", n, resp.Alerts)
			}
			pending = pending[n:]
		}
	}
}
