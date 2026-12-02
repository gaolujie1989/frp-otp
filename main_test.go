package main

import (
	"bytes"
	"context"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp"
)

func TestCLIRejectsPositionalStart(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"start", "-c", "missing.json"}, &out, &out); err == nil {
		t.Fatal("unsupported start command accepted")
	}
}

func TestGenerateKeyWithoutConfig(t *testing.T) {
	for _, tc := range []struct {
		flag string
		want otp.Algorithm
	}{
		{"", otp.AlgorithmSHA512},
		{"SHA1", otp.AlgorithmSHA1},
		{"sha-256", otp.AlgorithmSHA256},
		{"SHA512", otp.AlgorithmSHA512},
	} {
		t.Run(tc.want.String()+"/"+tc.flag, func(t *testing.T) {
			var out bytes.Buffer
			args := []string{"-e", "key", "-c", "missing.json"}
			if tc.flag != "" {
				args = append(args, "-algorithm", tc.flag)
			}
			if err := run(context.Background(), args, &out, &out); err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			uri := lines[len(lines)-1]
			parsed, err := url.Parse(uri)
			if err != nil {
				t.Fatal(err)
			}
			key, err := otp.NewKeyFromURL(uri)
			if err != nil {
				t.Fatal(err)
			}
			if parsed.Query().Get("algorithm") != tc.want.String() || key.Period() != 30 || key.Digits() != otp.DigitsSix {
				t.Fatal("generated URI does not match requested TOTP settings")
			}
			cfg := Config{Secret: key.Secret(), Algorithm: tc.flag}
			if err := cfg.validate(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestGenerateKeyRejectsUnsupportedAlgorithm(t *testing.T) {
	var out bytes.Buffer
	err := run(context.Background(), []string{"-e", "key", "-algorithm", "MD5"}, &out, &out)
	if err == nil || out.Len() != 0 {
		t.Fatal("unsupported algorithm produced a key")
	}
}

func TestRunReturnsBindErrorPromptly(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	s, err := NewServer(&Config{BindAddress: listener.Addr().String(), Secret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	started := time.Now()
	if err := s.Run(ctx); err == nil {
		t.Fatal("occupied port accepted")
	}
	if time.Since(started) > 500*time.Millisecond {
		t.Fatal("bind error blocked until cancellation")
	}
}
