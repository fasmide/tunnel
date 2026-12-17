package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPTranslationHostAndTrustedForwarding(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 || r.ProtoMinor != 1 {
			t.Errorf("backend protocol %s", r.Proto)
		}
		if r.Host != "public.example.com" || r.URL.RequestURI() != "/path?q=1" {
			t.Errorf("host/url %s %s", r.Host, r.URL)
		}
		if r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-For") != "192.0.2.1" || r.Header.Get("X-Forwarded-Host") != "public.example.com" || r.Header.Get("X-Forwarded-Proto") != "https" {
			t.Errorf("forwarding headers %v", r.Header)
		}
		for _, key := range []string{"X-Real-Ip", "True-Client-Ip"} {
			if values := r.Header.Values(key); len(values) != 0 {
				t.Errorf("untrusted %s forwarded: %v", key, values)
			}
		}
		if values := r.Header.Values("X-Forwarded-For"); len(values) != 1 {
			t.Errorf("expected one generated X-Forwarded-For, got %v", values)
		}
		if r.Header.Get("X-Hop") != "" {
			t.Error("hop-by-hop header forwarded")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "payload" {
			t.Errorf("body %s %v", body, err)
		}
		w.Header().Set("Trailer", "X-End")
		_, _ = io.WriteString(w, "translated")
		w.Header().Set("X-End", "done")
	}))
	defer backend.Close()
	proxy, transport := newHTTPProxy("tcp", []string{backend.Listener.Addr().String()}, time.Second, time.Minute)
	defer transport.CloseIdleConnections()
	request := httptest.NewRequest(http.MethodPost, "https://public.example.com/path?q=1", strings.NewReader("payload"))
	request.RemoteAddr = "192.0.2.1:1234"
	request.Header.Set("Forwarded", "for=spoof")
	request.Header.Add("X-Forwarded-For", "spoof")
	request.Header.Add("X-Forwarded-For", "198.51.100.1, 198.51.100.2")
	for _, key := range []string{"X-Real-Ip", "True-Client-Ip"} {
		request.Header.Add(key, "198.51.100.3")
		request.Header.Add(key, "198.51.100.4")
	}
	request.Header.Set("X-Forwarded-Host", "evil")
	request.Header.Set("X-Forwarded-Proto", "http")
	request.Header.Set("Connection", "X-Hop")
	request.Header.Set("X-Hop", "secret")
	result := httptest.NewRecorder()
	proxy.ServeHTTP(result, request)
	response := result.Result()
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "translated" || response.Trailer.Get("X-End") != "done" {
		t.Fatalf("response %s %v trailer %v", body, err, response.Trailer)
	}
}

func TestHTTPUpgradeBidirectionalRelay(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" {
			http.Error(w, "missing upgrade", http.StatusBadRequest)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = rw.Flush()
		_, _ = io.Copy(conn, rw)
	}))
	defer backend.Close()
	proxy, transport := newHTTPProxy("tcp", []string{backend.Listener.Addr().String()}, time.Second, time.Minute)
	defer transport.CloseIdleConnections()
	auth, err := parseBasicAuth("user:secret")
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(auth.wrap(proxy))
	defer front.Close()
	denied, err := http.Get(front.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = denied.Body.Close()
	if denied.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated upgrade status %d", denied.StatusCode)
	}
	conn, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: public.example.com\r\nAuthorization: Basic dXNlcjpzZWNyZXQ=\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade %v", response)
	}
	if _, err := conn.Write([]byte("echo")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(reader, got); err != nil || string(got) != "echo" {
		t.Fatalf("upgrade data %s %v", got, err)
	}
}
func TestHTTPBackendFailureReturns502(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	_ = l.Close()
	proxy, transport := newHTTPProxy("tcp", []string{address}, time.Second, time.Minute)
	defer transport.CloseIdleConnections()
	result := httptest.NewRecorder()
	proxy.ServeHTTP(result, httptest.NewRequest(http.MethodGet, "http://public.example.com/", nil))
	if result.Code != 502 {
		t.Fatalf("backend failure status %d", result.Code)
	}
	// Dial addresses are pinned; request URL/Host cannot redirect the target.
	_, err = transport.DialContext(context.Background(), "tcp", "attacker.invalid:80")
	if err == nil {
		t.Fatal("unexpected backend connection")
	}
}

// --target-response-timeout bounds only the wait for response headers. A target
// that computes for longer must still be served when the deadline is raised or
// disabled; when it does fire, the aborted target request is what upstream logs
// as a vanished client.
func TestTargetResponseTimeoutBoundsHeaderWait(t *testing.T) {
	const delay = 300 * time.Millisecond
	newBackend := func(aborted *atomic.Bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				aborted.Store(true)
				return
			}
			_, _ = io.WriteString(w, "eventually")
		}))
	}

	t.Run("deadline aborts and cancels the target", func(t *testing.T) {
		var aborted atomic.Bool
		backend := newBackend(&aborted)
		defer backend.Close()
		var logs bytes.Buffer
		proxy, transport := newHTTPProxy("tcp", []string{backend.Listener.Addr().String()}, time.Second, 20*time.Millisecond)
		proxy.ErrorLog = log.New(&logs, "", 0)
		defer transport.CloseIdleConnections()
		result := httptest.NewRecorder()
		proxy.ServeHTTP(result, httptest.NewRequest(http.MethodGet, "http://public.example.com/", nil))
		if result.Code != http.StatusBadGateway {
			t.Fatalf("slow target status %d, want 502", result.Code)
		}
		deadline := time.Now().Add(2 * time.Second)
		for !aborted.Load() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if !aborted.Load() {
			t.Fatal("target request was not cancelled when the header deadline fired")
		}
		if !strings.Contains(logs.String(), "timeout awaiting response headers") {
			t.Errorf("proxy error log %q, want response-header timeout", logs.String())
		}
	})

	t.Run("zero disables the deadline", func(t *testing.T) {
		var aborted atomic.Bool
		backend := newBackend(&aborted)
		defer backend.Close()
		proxy, transport := newHTTPProxy("tcp", []string{backend.Listener.Addr().String()}, time.Second, 0)
		defer transport.CloseIdleConnections()
		result := httptest.NewRecorder()
		proxy.ServeHTTP(result, httptest.NewRequest(http.MethodGet, "http://public.example.com/", nil))
		if result.Code != http.StatusOK {
			t.Fatalf("slow target status %d, want 200", result.Code)
		}
		if body := result.Body.String(); body != "eventually" {
			t.Fatalf("body %q", body)
		}
		if aborted.Load() {
			t.Error("target request cancelled although the deadline is disabled")
		}
	})
}

// Once headers arrive nothing in the proxy bounds the body: no write deadline,
// no per-stream deadline. A dribbling response must survive far longer than the
// header deadline, otherwise slow downloads and streams would silently truncate.
func TestTargetResponseBodyStreamsBeyondHeaderDeadline(t *testing.T) {
	const chunks, gap = 20, 50 * time.Millisecond
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("target has no Flusher")
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()
		for range chunks {
			if _, err := io.WriteString(w, "chunk;"); err != nil {
				return
			}
			flusher.Flush()
			time.Sleep(gap)
		}
	}))
	defer backend.Close()
	proxy, transport := newHTTPProxy("tcp", []string{backend.Listener.Addr().String()}, time.Second, 10*time.Millisecond)
	defer transport.CloseIdleConnections()
	result := httptest.NewRecorder()
	proxy.ServeHTTP(result, httptest.NewRequest(http.MethodGet, "http://public.example.com/", nil))
	if result.Code != http.StatusOK {
		t.Fatalf("streaming status %d, want 200", result.Code)
	}
	if body := result.Body.String(); body != strings.Repeat("chunk;", chunks) {
		t.Fatalf("streamed body %q, want %d chunks", body, chunks)
	}
}
