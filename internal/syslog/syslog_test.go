package syslog

import (
	"context"
	"net"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 16, 21, 0, 0, 0, time.UTC)

func TestRFC3164(t *testing.T) {
	m, err := Parse([]byte("<189>Dec 16 20:58:01 Switch-07 %LINK-3-UPDOWN: Interface Gi0/12, changed state to down"), now)
	if err != nil {
		t.Fatal(err)
	}
	if m.Facility != 23 || m.Severity != 5 || m.Host != "Switch-07" || m.App != "%LINK-3-UPDOWN" {
		t.Fatalf("%+v", m)
	}
	if m.Text != "Interface Gi0/12, changed state to down" || m.Time.Year() != 2026 || m.Time.Hour() != 20 {
		t.Fatalf("%+v", m)
	}
}

func TestRFC3164DecemberInJanuary(t *testing.T) {
	jan := time.Date(2027, 1, 1, 0, 5, 0, 0, time.UTC)
	m, _ := Parse([]byte("<13>Dec 31 23:59:00 fw01 kernel: drop"), jan)
	if m.Time.Year() != 2026 {
		t.Fatalf("year %d", m.Time.Year())
	}
}

func TestRFC5424(t *testing.T) {
	raw := `<165>1 2026-12-16T20:58:01.003Z router1 sshd 4242 ID47 [exampleSDID@32473 iut="3" eventSource="App"] Accepted publickey for admin`
	m, err := Parse([]byte(raw), now)
	if err != nil {
		t.Fatal(err)
	}
	if m.Severity != 5 || m.Host != "router1" || m.App != "sshd" || m.Text != "Accepted publickey for admin" {
		t.Fatalf("%+v", m)
	}
	if m.Time.Nanosecond() != 3_000_000 {
		t.Fatalf("time %v", m.Time)
	}
}

func TestRFC5424NilFields(t *testing.T) {
	m, err := Parse([]byte("<14>1 - - - - - - hello"), now)
	if err != nil || m.Host != "" || m.Text != "hello" || !m.Time.Equal(now) {
		t.Fatalf("%+v %v", m, err)
	}
}

func TestRejectsGarbage(t *testing.T) {
	for _, s := range []string{"", "hello", "<>x", "<999>x", "<abc>x"} {
		if _, err := Parse([]byte(s), now); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
}

func TestListenFiltersPeers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	addr := pc.LocalAddr().String()
	pc.Close()

	out := make(chan Message, 4)
	go func() { _ = Listen(ctx, addr, map[string]bool{"127.0.0.1": true}, out) }()
	time.Sleep(50 * time.Millisecond)

	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("<11>Dec 16 20:00:00 sw1 test: ok"))

	select {
	case m := <-out:
		if m.PeerIP != "127.0.0.1" || m.Text != "ok" {
			t.Fatalf("%+v", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no message")
	}
}
