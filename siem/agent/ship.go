package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Shipper sends batches of lines to the Python engine's /ingest endpoint.
type Shipper struct {
	URL    string
	Token  string
	Source string
	Client *http.Client
}

type ingestRequest struct {
	Source string   `json:"source"`
	Lines  []string `json:"lines"`
}

type ingestResponse struct {
	Received int `json:"received"`
	Parsed   int `json:"parsed"`
	Alerts   int `json:"alerts"`
}

func NewShipper(url, token, source string) *Shipper {
	return &Shipper{URL: url, Token: token, Source: source,
		Client: &http.Client{Timeout: 10 * time.Second}}
}

func (s *Shipper) Send(lines []string) (*ingestResponse, error) {
	body, err := json.Marshal(ingestRequest{Source: s.Source, Lines: lines})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, s.URL+"/ingest", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.Token)

	resp, err := s.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("engine returned %s", resp.Status)
	}
	var out ingestResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}
