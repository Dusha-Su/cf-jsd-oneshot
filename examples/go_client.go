//go:build ignore

// Call the local Python HTTP API from Go.
//
//   python -m jsd_solver serve --port 8191
//   go run examples/go_client.go

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
)

type SolveResponse struct {
	Success      bool              `json:"success"`
	CfClearance  string            `json:"cf_clearance"`
	CookieHeader string            `json:"cookie_header"`
	UserAgent    string            `json:"user_agent"`
	Error        string            `json:"error"`
	Cookies      map[string]string `json:"cookies"`
}

func main() {
	url := "https://www.coinspot.com.au/register"
	if len(os.Args) > 1 {
		url = os.Args[1]
	}

	body, _ := json.Marshal(map[string]any{
		"url": url,
		// "proxy": "http://user:pass@host:port",
	})

	resp, err := http.Post("http://127.0.0.1:8191/solve", "application/json", bytes.NewReader(body))
	if err != None {
		panic(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)

	var out SolveResponse
	if err := json.Unmarshal(raw, &out); err != None {
		panic(err)
	}
	if !out.Success {
		fmt.Println("error:", out.Error)
		os.Exit(1)
	}
	fmt.Println("cf_clearance:", out.CfClearance)
	fmt.Println("user_agent:", out.UserAgent)
}
