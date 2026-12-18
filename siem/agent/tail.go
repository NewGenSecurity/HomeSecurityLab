package main

import (
	"bufio"
	"io"
	"os"
	"strings"
)

// Tailer reads new lines from a log file each time Poll is called, the way
// `tail -f` does. It remembers its byte offset between polls.
type Tailer struct {
	Path    string
	offset  int64
	partial string // text after the last newline, kept until the line is complete
}

// NewTailer starts at the end of the file unless fromStart is true, so a
// fresh agent doesn't resend months of old logs.
func NewTailer(path string, fromStart bool) (*Tailer, error) {
	t := &Tailer{Path: path}
	if !fromStart {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		t.offset = info.Size()
	}
	return t, nil
}

// Poll returns every complete line written since the last call.
func (t *Tailer) Poll() ([]string, error) {
	f, err := os.Open(t.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	// The file got smaller: it was truncated or rotated. Start over.
	// TODO (Phase 3 exercise): also detect rotation where the new file is
	// already bigger than our offset, by comparing inode numbers.
	if info.Size() < t.offset {
		t.offset, t.partial = 0, ""
	}
	if _, err := f.Seek(t.offset, io.SeekStart); err != nil {
		return nil, err
	}

	var lines []string
	r := bufio.NewReader(f)
	for {
		chunk, err := r.ReadString('\n')
		t.offset += int64(len(chunk))
		if err == io.EOF {
			t.partial += chunk // incomplete last line, finish it next poll
			break
		}
		if err != nil {
			return lines, err
		}
		lines = append(lines, strings.TrimRight(t.partial+chunk, "\r\n"))
		t.partial = ""
	}
	return lines, nil
}
