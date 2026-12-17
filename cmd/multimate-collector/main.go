// Command multimate-collector polls declared network equipment (SNMPv3, LLDP)
// and receives their syslog, then reports to the server over mutual TLS.
//
//	multimate-collector enroll -config /etc/multimate/collector.json -token-env MULTIMATE_ENROLL_TOKEN
//	multimate-collector run -config /etc/multimate/collector.json
//
// It polls only the targets the server returns from GetTargets, which are the
// ranges and devices an administrator declared.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/types/known/timestamppb"

	collectorv1 "github.com/M-ultimate/multimate-contracts/gen/go/multimate/collector/v1"
	commonv1 "github.com/M-ultimate/multimate-contracts/gen/go/multimate/common/v1"
	enrollmentv1 "github.com/M-ultimate/multimate-contracts/gen/go/multimate/enrollment/v1"

	"github.com/M-ultimate/multimate-collector/internal/snmp"
	"github.com/M-ultimate/multimate-collector/internal/syslog"
)

var version = "0.1.0-dev"

// Config is the collector's local configuration file.
type Config struct {
	Server        string `json:"server"`
	EnrollPort    int    `json:"enroll_port"`
	AgentPort     int    `json:"agent_port"`
	StateDir      string `json:"state_dir"`
	SyslogListen  string `json:"syslog_listen"` // e.g. ":5514"; empty disables
	CAFile        string `json:"ca_file"`
	CAFingerprint string `json:"ca_fingerprint"`
	// Credential profiles referenced by targets. Passphrases are read from the
	// named environment variables, never stored in this file.
	Credentials map[string]struct {
		User        string `json:"user"`
		AuthPassEnv string `json:"auth_pass_env"`
		PrivPassEnv string `json:"priv_pass_env"`
	} `json:"credentials"`
}

const usageText = `M-Ultimate Eye of God agentless collector (SNMPv3, Syslog, LLDP)

usage: multimate-collector <command> [options]

commands:
  enroll    enroll this collector with a one-time token
  run       poll the declared targets and forward syslog
  version   print the version
  help      show this help

options:
  -config string      config file (default "/etc/multimate/collector.json")
  -token-env string   env var holding the one-time token (enroll only) (default "MULTIMATE_ENROLL_TOKEN")

Only targets returned by the server are polled. SNMPv3 authPriv only.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usageText)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "help", "-h", "--help":
		fmt.Print(usageText)
		return
	case "version":
		fmt.Println("multimate-collector", version)
		return
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/multimate/collector.json", "config file")
	tokenEnv := fs.String("token-env", "MULTIMATE_ENROLL_TOKEN", "env var holding the one-time token")
	_ = fs.Parse(os.Args[2:])

	cfg, err := loadConfig(*cfgPath)
	if err == nil {
		switch os.Args[1] {
		case "enroll":
			err = enroll(cfg, os.Getenv(*tokenEnv))
		case "run":
			err = run(cfg)
		default:
			err = fmt.Errorf("unknown command %q", os.Args[1])
		}
	}
	if err != nil {
		slog.Error("fatal", "error", err)
		os.Exit(1)
	}
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{EnrollPort: 8444, AgentPort: 8445, StateDir: "/var/lib/multimate-collector"}
	return c, json.Unmarshal(b, c)
}

func trustedCA(cfg *Config) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("CA file is not PEM")
	}
	sum := sha256.Sum256(block.Bytes)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(cfg.CAFingerprint)) {
		return nil, errors.New("CA fingerprint mismatch: refusing to trust this CA")
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemBytes)
	return pool, nil
}

func enroll(cfg *Config, token string) error {
	if token == "" {
		return errors.New("enrollment token missing")
	}
	if _, err := os.Stat(filepath.Join(cfg.StateDir, "collector.crt")); err == nil {
		return errors.New("already enrolled")
	}
	pool, err := trustedCA(cfg)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: host}}, key)
	if err != nil {
		return err
	}
	conn, err := grpc.NewClient(fmt.Sprintf("%s:%d", cfg.Server, cfg.EnrollPort),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool, ServerName: cfg.Server, MinVersion: tls.VersionTLS13})))
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := enrollmentv1.NewEnrollmentServiceClient(conn).Enroll(ctx, &enrollmentv1.EnrollRequest{
		Token:            token,
		CsrPem:           string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		Component:        enrollmentv1.ComponentKind_COMPONENT_KIND_COLLECTOR,
		ComponentVersion: version,
		Facts:            &commonv1.AssetFacts{Hostname: host},
	})
	if err != nil {
		return fmt.Errorf("enrollment refused: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(cfg.StateDir, "collector.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(cfg.StateDir, "ca.crt"), []byte(resp.CaChainPem), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(cfg.StateDir, "collector.crt"), []byte(resp.CertificatePem), 0o644); err != nil {
		return err
	}
	fmt.Println("enrolled as", resp.ComponentId)
	return nil
}

func dial(cfg *Config) (*grpc.ClientConn, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(cfg.StateDir, "collector.crt"), filepath.Join(cfg.StateDir, "collector.key"))
	if err != nil {
		return nil, fmt.Errorf("not enrolled: %w", err)
	}
	caPEM, err := os.ReadFile(filepath.Join(cfg.StateDir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	return grpc.NewClient(fmt.Sprintf("%s:%d", cfg.Server, cfg.AgentPort),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			Certificates: []tls.Certificate{cert}, RootCAs: pool, ServerName: cfg.Server, MinVersion: tls.VersionTLS13,
		})))
}

func run(cfg *Config) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	conn, err := dial(cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	client := collectorv1.NewCollectorServiceClient(conn)

	var wg sync.WaitGroup
	if cfg.SyslogListen != "" {
		wg.Add(1)
		go func() { defer wg.Done(); forwardSyslog(ctx, cfg, client) }()
	}

	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		pollAll(ctx, cfg, client)
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil
		case <-ticker.C:
		}
	}
}

func pollAll(ctx context.Context, cfg *Config, client collectorv1.CollectorServiceClient) {
	tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	targets, err := client.GetTargets(tctx, &collectorv1.GetTargetsRequest{})
	cancel()
	if err != nil {
		slog.Warn("cannot fetch targets", "error", err)
		return
	}
	sem := make(chan struct{}, 8) // at most 8 devices polled at once
	var wg sync.WaitGroup
	for _, t := range targets.Targets {
		cred, ok := cfg.Credentials[t.CredentialProfile]
		if !ok {
			slog.Warn("unknown credential profile", "target", t.TargetId, "profile", t.CredentialProfile)
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(t *collectorv1.Target) {
			defer wg.Done()
			defer func() { <-sem }()
			port := uint16(t.SnmpPort)
			if port == 0 {
				port = 161
			}
			res, err := snmp.Poll(t.Address, port, snmp.Credentials{
				User: cred.User, AuthPass: os.Getenv(cred.AuthPassEnv), PrivPass: os.Getenv(cred.PrivPassEnv),
			}, 5*time.Second)
			if err != nil {
				slog.Warn("poll failed", "target", t.Address, "error", err)
				return
			}
			report(ctx, client, t.TargetId, res)
		}(t)
	}
	wg.Wait()
}

func report(ctx context.Context, client collectorv1.CollectorServiceClient, targetID string, r *snmp.Result) {
	facts := &commonv1.AssetFacts{
		Kind:     commonv1.AssetKind_ASSET_KIND_OTHER_NETWORK,
		Hostname: r.System.Name,
		Attributes: map[string]string{
			"snmp.sysDescr": r.System.Descr, "snmp.sysObjectID": r.System.ObjectID, "snmp.sysLocation": r.System.Location,
		},
	}
	if r.System.Name != "" {
		facts.Identifiers = append(facts.Identifiers, &commonv1.AssetIdentifier{Kind: commonv1.AssetIdentifier_KIND_SYS_NAME, Value: r.System.Name})
	}
	var ifs []*commonv1.NetworkInterface
	for _, i := range r.Interfaces {
		ifs = append(ifs, &commonv1.NetworkInterface{IfIndex: i.Index, Name: i.Name, Mac: i.MAC, SpeedBps: i.SpeedBps, AdminUp: i.AdminUp, OperUp: i.OperUp})
	}
	metrics := []*commonv1.Metric{{Name: "system.uptime_seconds", Value: r.System.UptimeSeconds, Time: timestamppb.Now()}}

	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if _, err := client.ReportDevice(cctx, &collectorv1.DeviceReport{TargetId: targetID, Facts: facts, Interfaces: ifs, Metrics: metrics}); err != nil {
		slog.Warn("report device", "target", targetID, "error", err)
		return
	}
	var nbs []*collectorv1.Neighbor
	for _, n := range r.Neighbors {
		nbs = append(nbs, &collectorv1.Neighbor{LocalIfIndex: n.LocalPort, RemoteChassisId: n.RemoteChassis, RemotePortId: n.RemotePort, RemoteSysName: n.RemoteSysName})
	}
	if len(nbs) > 0 {
		if _, err := client.ReportNeighbors(cctx, &collectorv1.NeighborReport{TargetId: targetID, Neighbors: nbs}); err != nil {
			slog.Warn("report neighbors", "target", targetID, "error", err)
		}
	}
}

func forwardSyslog(ctx context.Context, cfg *Config, client collectorv1.CollectorServiceClient) {
	msgs := make(chan syslog.Message, 4096)
	go func() {
		if err := syslog.Listen(ctx, cfg.SyslogListen, nil, msgs); err != nil {
			slog.Error("syslog listener stopped", "error", err)
		}
	}()
	flush := time.NewTicker(2 * time.Second)
	defer flush.Stop()
	var batch []*commonv1.LogRecord
	send := func() {
		if len(batch) == 0 {
			return
		}
		sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		stream, err := client.PushLogs(sctx)
		if err == nil {
			err = stream.Send(&collectorv1.SyslogBatch{Records: batch})
		}
		if err == nil {
			_, err = stream.CloseAndRecv()
		}
		if err != nil {
			slog.Warn("push logs", "error", err, "dropped", len(batch))
		}
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			send()
			return
		case m := <-msgs:
			batch = append(batch, &commonv1.LogRecord{
				Time:       timestamppb.New(m.Time),
				Severity:   severity(m.Severity),
				Source:     "syslog:" + m.App,
				Message:    m.Text,
				Attributes: map[string]string{"net.peer.ip": m.PeerIP, "host.name": m.Host},
			})
			if len(batch) >= 500 {
				send()
			}
		case <-flush.C:
			send()
		}
	}
}

// severity maps RFC 5424 levels (0 emergency .. 7 debug) to the contract enum.
func severity(s int) commonv1.LogRecord_Severity {
	switch {
	case s <= 2:
		return commonv1.LogRecord_SEVERITY_CRITICAL
	case s == 3:
		return commonv1.LogRecord_SEVERITY_ERROR
	case s == 4:
		return commonv1.LogRecord_SEVERITY_WARNING
	case s == 5:
		return commonv1.LogRecord_SEVERITY_NOTICE
	case s == 6:
		return commonv1.LogRecord_SEVERITY_INFO
	default:
		return commonv1.LogRecord_SEVERITY_DEBUG
	}
}
