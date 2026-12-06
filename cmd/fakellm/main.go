// fakellm is a pretend LLM server for the relay lab.
// POST /v1/messages replays a scripted Anthropic-style SSE stream.
// Optional ?stall=5s waits that long before sending the first byte.
package main

import (
	"fmt"
	"log"
	"net/http"
	"time"
)

type event struct {
	name string
	data string
}

// The same sequence as Module 01, chapter 03.
var events = []event{
	{"message_start", `{"type":"message_start","message":{"id":"msg_01fake","role":"assistant","usage":{"input_tokens":12,"cache_read_input_tokens":18450,"cache_creation_input_tokens":310,"output_tokens":1}}}`},
	{"content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`},
	{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"The build fails because "}}`},
	{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"go.sum is missing "}}`},
	{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"an entry for zap."}}`},
	{"content_block_stop", `{"type":"content_block_stop","index":0}`},
	{"message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":14}}`},
	{"message_stop", `{"type":"message_stop"}`},
}

func handler(w http.ResponseWriter, r *http.Request) {
	// Read ?stall first, so a bad value can still get a normal error reply.
	var stall time.Duration
	if s := r.URL.Query().Get("stall"); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil {
			http.Error(w, "bad stall value (try 5s or 300ms): "+err.Error(), http.StatusBadRequest)
			return
		}
		stall = d
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")

	//print key received
	log.Printf("received X-Api-Key=%q", r.Header.Get("X-Api-Key"))
	log.Printf("traceparent=%s", r.Header.Get("traceparent"))
	// Nothing has been written yet, so the client sees no bytes at all
	// during the stall: this delays time to first byte.
	select {
	case <-time.After(stall):
	//	stall finished: fall through to the loop below
	case <-r.Context().Done():
		log.Println("cancelled during stall:", r.Context().Err())
	}

	for i, e := range events {
		// SSE format: event line, data line, blank line ends the event.
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", e.name, e.data)
		flusher.Flush() // push this event out now instead of buffering

		if r.Context().Err() != nil {
			log.Println("client went away, stopping:", r.Context().Err())
			return
		}

		if i < len(events)-1 { // no pause after the last event
			time.Sleep(300 * time.Millisecond)
		}
	}

}

func main() {
	http.HandleFunc("/v1/messages", handler)
	http.HandleFunc("/model/", handler)

	addr := "127.0.0.1:9000"
	log.Printf("fakellm listening on %s", addr)
	// ListenAndServe only returns on failure (for example, port in use).
	log.Fatal(http.ListenAndServe(addr, nil))
}
