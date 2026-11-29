// Command skill-echo is a pure-Go WASI skill compiled via:
//
//	GOOS=wasip1 GOARCH=wasm go build -o skill-echo.wasm .
package main

import (
	"encoding/json"
	"io"
	"os"
)

type inputPayload struct {
	Host     string `json:"host"`
	Severity string `json:"severity"`
}

type outputPayload struct {
	Contained bool   `json:"contained"`
	Host      string `json:"host"`
	Skill     string `json:"skill"`
}

func main() {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(2)
	}
	var in inputPayload
	if err := json.Unmarshal(raw, &in); err != nil {
		os.Exit(3)
	}
	out := outputPayload{
		Contained: true,
		Host:      in.Host,
		Skill:     "cloud-sentinel-contain",
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		os.Exit(4)
	}
}
