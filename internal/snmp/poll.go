// Package snmp polls network equipment with SNMPv3 (authPriv, read-only).
// SNMPv1/v2c community strings are deliberately not supported.
package snmp

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
)

// Standard OIDs (SNMPv2-MIB, IF-MIB, LLDP-MIB).
const (
	oidSysDescr    = "1.3.6.1.2.1.1.1.0"
	oidSysObjectID = "1.3.6.1.2.1.1.2.0"
	oidSysUpTime   = "1.3.6.1.2.1.1.3.0"
	oidSysName     = "1.3.6.1.2.1.1.5.0"
	oidSysLocation = "1.3.6.1.2.1.1.6.0"

	oidIfDescr       = "1.3.6.1.2.1.2.2.1.2"
	oidIfPhysAddress = "1.3.6.1.2.1.2.2.1.6"
	oidIfAdminStatus = "1.3.6.1.2.1.2.2.1.7"
	oidIfOperStatus  = "1.3.6.1.2.1.2.2.1.8"
	oidIfHighSpeed   = "1.3.6.1.2.1.31.1.1.1.15" // Mb/s
	oidIfName        = "1.3.6.1.2.1.31.1.1.1.1"

	oidLldpRemChassisID = "1.0.8802.1.1.2.1.4.1.1.5"
	oidLldpRemPortID    = "1.0.8802.1.1.2.1.4.1.1.7"
	oidLldpRemSysName   = "1.0.8802.1.1.2.1.4.1.1.9"
)

// Credentials for one SNMPv3 user. Passphrases come from the encrypted local
// config (v0.1) or the server vault (v0.2); never from the command line.
type Credentials struct {
	User     string
	AuthPass string
	PrivPass string
}

// System holds SNMPv2-MIB system group values.
type System struct {
	Descr, ObjectID, Name, Location string
	UptimeSeconds                   float64
}

// Interface is one IF-MIB row.
type Interface struct {
	Index    uint32
	Name     string
	MAC      string
	SpeedBps uint64
	AdminUp  bool
	OperUp   bool
}

// Neighbor is one LLDP remote entry.
type Neighbor struct {
	LocalPort     uint32
	RemoteChassis string
	RemotePort    string
	RemoteSysName string
}

// Result of one poll.
type Result struct {
	System     System
	Interfaces []Interface
	Neighbors  []Neighbor
}

// Poll connects to address:port and reads system, interfaces and LLDP.
func Poll(address string, port uint16, c Credentials, timeout time.Duration) (*Result, error) {
	g := &gosnmp.GoSNMP{
		Target:         address,
		Port:           port,
		Version:        gosnmp.Version3,
		Timeout:        timeout,
		Retries:        1,
		MaxRepetitions: 25,
		SecurityModel:  gosnmp.UserSecurityModel,
		MsgFlags:       gosnmp.AuthPriv,
		SecurityParameters: &gosnmp.UsmSecurityParameters{
			UserName:                 c.User,
			AuthenticationProtocol:   gosnmp.SHA256,
			AuthenticationPassphrase: c.AuthPass,
			PrivacyProtocol:          gosnmp.AES,
			PrivacyPassphrase:        c.PrivPass,
		},
	}
	if err := g.Connect(); err != nil {
		return nil, fmt.Errorf("snmp connect %s: %w", address, err)
	}
	defer g.Conn.Close()

	res := &Result{}
	pkt, err := g.Get([]string{oidSysDescr, oidSysObjectID, oidSysUpTime, oidSysName, oidSysLocation})
	if err != nil {
		return nil, fmt.Errorf("snmp get system: %w", err)
	}
	for _, v := range pkt.Variables {
		switch strings.TrimPrefix(v.Name, ".") {
		case oidSysDescr:
			res.System.Descr = str(v)
		case oidSysObjectID:
			res.System.ObjectID = str(v)
		case oidSysUpTime:
			res.System.UptimeSeconds = float64(gosnmp.ToBigInt(v.Value).Uint64()) / 100
		case oidSysName:
			res.System.Name = str(v)
		case oidSysLocation:
			res.System.Location = str(v)
		}
	}

	ifs := map[uint32]*Interface{}
	get := func(idx uint32) *Interface {
		if ifs[idx] == nil {
			ifs[idx] = &Interface{Index: idx}
		}
		return ifs[idx]
	}
	walk := func(root string, f func(idx uint32, v gosnmp.SnmpPDU)) error {
		return g.BulkWalk(root, func(v gosnmp.SnmpPDU) error {
			if idx, ok := lastIndex(v.Name); ok {
				f(idx, v)
			}
			return nil
		})
	}
	steps := []struct {
		oid string
		f   func(uint32, gosnmp.SnmpPDU)
	}{
		{oidIfDescr, func(i uint32, v gosnmp.SnmpPDU) {
			if get(i).Name == "" {
				get(i).Name = str(v)
			}
		}},
		{oidIfName, func(i uint32, v gosnmp.SnmpPDU) { get(i).Name = str(v) }},
		{oidIfPhysAddress, func(i uint32, v gosnmp.SnmpPDU) { get(i).MAC = mac(v) }},
		{oidIfAdminStatus, func(i uint32, v gosnmp.SnmpPDU) { get(i).AdminUp = gosnmp.ToBigInt(v.Value).Int64() == 1 }},
		{oidIfOperStatus, func(i uint32, v gosnmp.SnmpPDU) { get(i).OperUp = gosnmp.ToBigInt(v.Value).Int64() == 1 }},
		{oidIfHighSpeed, func(i uint32, v gosnmp.SnmpPDU) { get(i).SpeedBps = gosnmp.ToBigInt(v.Value).Uint64() * 1_000_000 }},
	}
	for _, s := range steps {
		if err := walk(s.oid, s.f); err != nil {
			return nil, fmt.Errorf("snmp walk %s: %w", s.oid, err)
		}
	}
	for _, i := range ifs {
		res.Interfaces = append(res.Interfaces, *i)
	}

	// lldpRemTable index: timeMark.localPortNum.remIndex
	nb := map[string]*Neighbor{}
	lldp := func(root string, f func(n *Neighbor, v gosnmp.SnmpPDU)) {
		_ = g.BulkWalk(root, func(v gosnmp.SnmpPDU) error {
			parts := strings.Split(strings.TrimPrefix(strings.TrimPrefix(v.Name, "."), root+"."), ".")
			if len(parts) != 3 {
				return nil
			}
			key := parts[1] + "." + parts[2]
			if nb[key] == nil {
				port, _ := strconv.ParseUint(parts[1], 10, 32)
				nb[key] = &Neighbor{LocalPort: uint32(port)}
			}
			f(nb[key], v)
			return nil
		})
	}
	// LLDP is optional on many devices: errors are ignored, not fatal.
	lldp(oidLldpRemChassisID, func(n *Neighbor, v gosnmp.SnmpPDU) { n.RemoteChassis = mac(v) })
	lldp(oidLldpRemPortID, func(n *Neighbor, v gosnmp.SnmpPDU) { n.RemotePort = str(v) })
	lldp(oidLldpRemSysName, func(n *Neighbor, v gosnmp.SnmpPDU) { n.RemoteSysName = str(v) })
	for _, n := range nb {
		res.Neighbors = append(res.Neighbors, *n)
	}
	return res, nil
}

func lastIndex(oid string) (uint32, bool) {
	i := strings.LastIndexByte(oid, '.')
	if i < 0 {
		return 0, false
	}
	n, err := strconv.ParseUint(oid[i+1:], 10, 32)
	return uint32(n), err == nil
}

func str(v gosnmp.SnmpPDU) string {
	switch b := v.Value.(type) {
	case []byte:
		return string(b)
	case string:
		return b
	default:
		return fmt.Sprint(b)
	}
}

func mac(v gosnmp.SnmpPDU) string {
	b, ok := v.Value.([]byte)
	if !ok || len(b) != 6 {
		return str(v)
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}
