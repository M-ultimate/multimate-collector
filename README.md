# multimate-collector

Agentless collector of **M-Ultimate Eye of God** for network equipment.

- **SNMPv3 authPriv only** (SHA-256 + AES), read-only: system group, IF-MIB, LLDP neighbours.
  SNMPv1/v2c communities are deliberately unsupported.
- **Syslog** receiver (RFC 3164 and 5424) that accepts only declared devices.
- Reports to `multimate-core` over mutual TLS; polls **only** the targets the server returns,
  i.e. the ranges and devices an administrator declared.
- Credentials come from environment variables named in the config file, never from the file itself.

```bash
MULTIMATE_ENROLL_TOKEN=<token> multimate-collector enroll -config /etc/multimate/collector.json
multimate-collector run -config /etc/multimate/collector.json
```

Status: the Syslog parser is tested; the SNMP and gRPC parts compile in CI against the Go stubs of
`multimate-contracts`. The server side of `CollectorService` lands in milestone M2. Licence: Apache-2.0.
