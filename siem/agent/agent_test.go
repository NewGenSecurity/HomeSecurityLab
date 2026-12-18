package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func appendTo(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

func TestTailerReadsOnlyNewCompleteLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.log")
	appendTo(t, path, "old line\n")

	tl, err := NewTailer(path, false)
	if err != nil {
		t.Fatal(err)
	}
	appendTo(t, path, "one\ntw")
	got, _ := tl.Poll()
	if !reflect.DeepEqual(got, []string{"one"}) {
		t.Fatalf("got %q, want [one]", got)
	}
	appendTo(t, path, "o\n")
	got, _ = tl.Poll()
	if !reflect.DeepEqual(got, []string{"two"}) {
		t.Fatalf("got %q, want [two]", got)
	}
}

func TestTailerHandlesTruncation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.log")
	appendTo(t, path, "a\nb\nc\n")
	tl, _ := NewTailer(path, true)
	tl.Poll()

	os.WriteFile(path, []byte("new\n"), 0o644) // simulate logrotate copytruncate
	got, _ := tl.Poll()
	if !reflect.DeepEqual(got, []string{"new"}) {
		t.Fatalf("got %q, want [new]", got)
	}
}

func TestShipperSendsTokenAndLines(t *testing.T) {
	var gotAuth string
	var gotBody ingestRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		json.NewDecoder(r.Body).Decode(&gotBody)
		json.NewEncoder(w).Encode(ingestResponse{Received: 2, Parsed: 2, Alerts: 1})
	}))
	defer srv.Close()

	resp, err := NewShipper(srv.URL, "s3cret", "auth.log").Send([]string{"x", "y"})
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer s3cret" || gotBody.Source != "auth.log" || len(gotBody.Lines) != 2 {
		t.Fatalf("unexpected request: auth=%q body=%+v", gotAuth, gotBody)
	}
	if resp.Alerts != 1 {
		t.Fatalf("alerts = %d, want 1", resp.Alerts)
	}
}

func TestShipperReportsRejectedToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	if _, err := NewShipper(srv.URL, "bad", "auth.log").Send([]string{"x"}); err == nil {
		t.Fatal("expected an error for 401")
	}
}
