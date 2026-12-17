// Package syslog receives and parses syslog messages (RFC 3164 and RFC 5424)
// from network equipment. Standard library only.
package syslog

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
)

// Message is a parsed syslog record.
type Message struct {
	Time     time.Time
	Facility int
	Severity int // 0 emergency ... 7 debug (RFC 5424)
	Host     string
	App      string
	Text     string
	PeerIP   string
}

// ErrNoPriority is returned when the message lacks the <PRI> header.
var ErrNoPriority = errors.New("syslog: missing <PRI>")

// Parse decodes one datagram. Unknown formats keep the raw text with the
// receive time, so nothing an operator might need is dropped.
func Parse(raw []byte, now time.Time) (Message, error) {
	s := strings.TrimRight(string(raw), "\r\n\x00")
	if !strings.HasPrefix(s, "<") {
		return Message{}, ErrNoPriority
	}
	end := strings.IndexByte(s, '>')
	if end < 2 || end > 4 {
		return Message{}, ErrNoPriority
	}
	pri, err := strconv.Atoi(s[1:end])
	if err != nil || pri < 0 || pri > 191 {
		return Message{}, ErrNoPriority
	}
	m := Message{Facility: pri / 8, Severity: pri % 8, Time: now}
	rest := s[end+1:]

	// RFC 5424: "<PRI>1 TIMESTAMP HOST APP PROCID MSGID SD MSG"
	if strings.HasPrefix(rest, "1 ") {
		f := strings.SplitN(rest[2:], " ", 6)
		if len(f) >= 5 {
			if t, err := time.Parse(time.RFC3339Nano, f[0]); err == nil {
				m.Time = t
			}
			m.Host, m.App = nil5424(f[1]), nil5424(f[2])
			if len(f) == 6 {
				m.Text = stripStructuredData(f[5])
			}
			return m, nil
		}
	}

	// RFC 3164: "<PRI>Mmm dd hh:mm:ss HOST TAG: MSG"
	if len(rest) >= 16 {
		if t, err := time.Parse(time.Stamp, rest[:15]); err == nil {
			t = t.AddDate(now.Year(), 0, 0)
			if t.After(now.Add(24 * time.Hour)) { // December message received in January
				t = t.AddDate(-1, 0, 0)
			}
			m.Time = t
			rest = rest[16:]
			if sp := strings.IndexByte(rest, ' '); sp > 0 {
				m.Host, rest = rest[:sp], rest[sp+1:]
			}
		}
	}
	if colon := strings.Index(rest, ": "); colon > 0 && colon < 48 && !strings.Contains(rest[:colon], " ") {
		m.App = strings.SplitN(rest[:colon], "[", 2)[0]
		rest = rest[colon+2:]
	}
	m.Text = rest
	return m, nil
}

func nil5424(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

func stripStructuredData(s string) string {
	if strings.HasPrefix(s, "- ") {
		return s[2:]
	}
	if s == "-" {
		return ""
	}
	if strings.HasPrefix(s, "[") {
		depth := 0
		for i, r := range s {
			switch r {
			case '[':
				depth++
			case ']':
				depth--
				if depth == 0 && (i+1 == len(s) || s[i+1] != '[') {
					return strings.TrimPrefix(s[i+1:], " ")
				}
			}
		}
	}
	return s
}

// Listen receives UDP syslog on addr and sends parsed messages to out until
// ctx is cancelled. Only datagrams from allowed peers are accepted when
// allowed is non-empty (the declared targets).
func Listen(ctx context.Context, addr string, allowed map[string]bool, out chan<- Message) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); _ = pc.Close() }()
	buf := make([]byte, 8192)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		ip, _, _ := net.SplitHostPort(from.String())
		if len(allowed) > 0 && !allowed[ip] {
			continue
		}
		m, err := Parse(buf[:n], time.Now().UTC())
		if err != nil {
			continue
		}
		m.PeerIP = ip
		select {
		case out <- m:
		default: // back-pressure: drop rather than block the socket; counted in v0.2
		}
	}
}
