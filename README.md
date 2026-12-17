<div align="center">

<img src=".github/assets/banner.svg" alt="M-Ultimate Eye of God — COLLECTOR" width="100%">

<img alt="status: v0.1-dev" src="https://img.shields.io/badge/status-v0.1--dev-00ff9c?style=for-the-badge&labelColor=0a0e14"> <img alt="licence: Apache-2.0" src="https://img.shields.io/badge/licence-Apache--2.0-5fafff?style=for-the-badge&labelColor=0a0e14"> <img alt="lang: Go" src="https://img.shields.io/badge/lang-Go-30363d?style=for-the-badge&labelColor=0a0e14&logo=go&logoColor=white"> <a href="https://github.com/M-ultimate/multimate-collector/actions"><img alt="ci" src="https://img.shields.io/github/actions/workflow/status/M-ultimate/multimate-collector/ci.yml?branch=main&style=for-the-badge&labelColor=0a0e14&label=ci"></a>

</div>

# multimate-collector

multimate-collector polls the network equipment an administrator declared (SNMPv3 authPriv only, IF-MIB, LLDP neighbours), receives its syslog (RFC 3164 and 5424) and reports to multimate-server over mutual TLS. It never scans a network on its own: only targets returned by the server are polled.

- [Homepage](https://github.com/M-ultimate) | [Source Code Repository](https://github.com/M-ultimate/multimate-collector) | [Documentation](https://github.com/M-ultimate/multimate-docs) | [Issues](https://github.com/M-ultimate/multimate-collector/issues) | [Edit this page](https://github.com/M-ultimate/multimate-docs/blob/main/tools/readme_kit.py)

## Packages & Binaries

- [multimate-collector](#multimate-collector)
  - [multimate-collector](#multimate-collector-1)

---

## multimate-collector

Agentless collector for routers, switches, firewalls and access points.

**Installed size:** `built by CI (not measured)`  
**How to install:**

```bash
git clone https://github.com/M-ultimate/multimate-contracts
git clone https://github.com/M-ultimate/multimate-collector && cd multimate-collector && make build
```

<details>
<summary><b>Dependencies:</b></summary>

- libc6
- golang >= 1.22 (build)
- github.com/gosnmp/gosnmp
- google.golang.org/grpc

</details>

### multimate-collector

M-Ultimate Eye of God agentless collector

```console
root@kali:~# multimate-collector -h
M-Ultimate Eye of God agentless collector (SNMPv3, Syslog, LLDP)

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
```

---

## Ecosystem

| | repository | role |
|---|---|---|
| 🟢 | [`multimate-contracts`](https://github.com/M-ultimate/multimate-contracts) | Single source of truth for every interface |
| 🟢 | [`multimate-core`](https://github.com/M-ultimate/multimate-core) | Control plane: PKI, mTLS, RBAC, hash-chained audit |
| 🟢 | [`multimate-agent`](https://github.com/M-ultimate/multimate-agent) | Zero-shell Linux agent over mutual TLS |
| ◀ | [`multimate-collector`](https://github.com/M-ultimate/multimate-collector) | Agentless SNMPv3, Syslog and LLDP collection |
| 🟢 | [`multimate-console`](https://github.com/M-ultimate/multimate-console) | Web command center |
| 🟢 | [`multimate-cli`](https://github.com/M-ultimate/multimate-cli) | Command line for operators |
| 🟢 | [`multimate-plugin-sdk`](https://github.com/M-ultimate/multimate-plugin-sdk) | Build, sign and verify plugins |
| 🟢 | [`multimate-plugins-community`](https://github.com/M-ultimate/multimate-plugins-community) | Community plugins and examples |
| 🟢 | [`multimate-docs`](https://github.com/M-ultimate/multimate-docs) | Specification, decisions, diagrams |
| 🟢 | [`multimate-deployment`](https://github.com/M-ultimate/multimate-deployment) | Install, lab and end-to-end test |

## Responsible use

> [!WARNING]
> M-Ultimate Eye of God is a **governance and administration platform for infrastructure you own or are explicitly authorised to manage**. Discovery only targets declared ranges; every action is authenticated, approved and recorded in a hash-chained audit log. Using it against systems without authorisation is illegal and outside the scope of this project.

## Contributing

```text
[1] read CONTRIBUTING.md        [2] make check must pass
[3] sign the CLA (bot asks)    [4] vulnerabilities → SECURITY.md, never public issues
```

<div align="center"><sub><code>M-ULTIMATE // EYE OF GOD</code> · Apache-2.0 · <a href="https://github.com/M-ultimate">github.com/M-ultimate</a></sub></div>
