// Command encryptionclient is the client program of interop/encryption/contract.md.
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/client"
	clientstream "github.com/PHPCraftdream/mcp-jack/client/stream"
)

func fail(err error) {
	fmt.Fprintf(os.Stderr, "encryptionclient: %v\n", err)
	os.Exit(1)
}

type operation struct {
	Op      string      `json:"op"`
	Headers [][2]string `json:"headers"`
	Body    string      `json:"body"`
}

func failure(err error) map[string]any {
	code := "error"
	var refused *jack.Error
	var stream *clientstream.Error
	switch {
	case errors.As(err, &refused):
		code = refused.Code
	case errors.As(err, &stream):
		code = string(stream.Code)
	}
	fmt.Fprintf(os.Stderr, "encryptionclient: %v\n", err)
	return map[string]any{"status": nil, "code": code}
}

func answer(status int, header http.Header, body []byte) map[string]any {
	var code, session any
	if status >= 400 {
		var refusal struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if json.Unmarshal(body, &refusal) == nil {
			code = refusal.Error.Code
		}
	}
	if values := header.Values("Mcp-Session-Id"); len(values) > 0 {
		session = values[0]
	}
	return map[string]any{"status": status, "code": code, "body": string(body), "session": session}
}

func run(transport *client.Transport, url string, op operation) map[string]any {
	method := http.MethodPost
	if op.Op == "get" {
		method = http.MethodGet
	}
	request, err := http.NewRequest(method, url, strings.NewReader(op.Body))
	if err != nil {
		return failure(err)
	}
	for _, pair := range op.Headers {
		request.Header.Set(pair[0], pair[1])
	}
	if op.Op != "stream" {
		response, err := transport.RoundTrip(request)
		if err != nil {
			return failure(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			return failure(err)
		}
		return answer(response.StatusCode, response.Header, body)
	}
	stream, verified, err := transport.OpenStream(request)
	if err != nil {
		return failure(err)
	}
	if stream == nil {
		return answer(verified.Status, verified.Header, verified.Body)
	}
	defer stream.Close()
	messages := []string{}
	for {
		data, err := stream.Next()
		if err == nil {
			messages = append(messages, data)
			continue
		}
		var code any
		if !errors.Is(err, io.EOF) {
			code = failure(err)["code"]
		}
		return map[string]any{"status": http.StatusOK, "code": code, "messages": messages}
	}
}

func main() {
	url := flag.String("url", "", "endpoint")
	aud := flag.String("aud", "", "audience")
	seedHex := flag.String("seed-hex", "", "client seed")
	serverKey := flag.String("server-public-key", "", "pinned server key")
	mode := flag.String("encryption", "off", "off, optional or required")
	flag.Parse()

	seed, err := hex.DecodeString(*seedHex)
	if err != nil {
		fail(err)
	}
	signer, err := client.NewInMemorySigner(seed)
	if err != nil {
		fail(err)
	}
	pin, err := jack.DecodeBase64URLFixed(*serverKey, 32)
	if err != nil {
		fail(err)
	}
	modes := map[string]client.Encryption{
		"off": client.EncryptionOff, "optional": client.EncryptionOptional, "required": client.EncryptionRequired,
	}
	encryption, known := modes[*mode]
	if !known {
		fail(fmt.Errorf("unknown --encryption %q", *mode))
	}
	transport := client.NewTransport(nil, *aud, signer, pin)
	transport.Encryption = encryption

	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
		var op operation
		if err := json.Unmarshal(lines.Bytes(), &op); err != nil {
			fail(err)
		}
		line, err := json.Marshal(run(transport, *url, op))
		if err != nil {
			fail(err)
		}
		fmt.Println(string(line))
	}
	if err := lines.Err(); err != nil {
		fail(err)
	}
}
