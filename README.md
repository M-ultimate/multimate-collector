<div align="center">

<img src=".github/assets/banner.svg" alt="M-Ultimate Eye of God — COLLECTOR" width="100%">

<img alt="status v0.1-dev" src="https://img.shields.io/badge/status-v0.1--dev-00ff9c?style=for-the-badge&labelColor=0a0e14"> <img alt="licence Apache--2.0" src="https://img.shields.io/badge/licence-Apache--2.0-5fafff?style=for-the-badge&labelColor=0a0e14"> <img alt="lang Go" src="https://img.shields.io/badge/lang-Go-30363d?style=for-the-badge&labelColor=0a0e14&logo=go&logoColor=white"> <a href="https://github.com/M-ultimate/multimate-collector/actions"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/M-ultimate/multimate-collector/ci.yml?branch=main&style=for-the-badge&labelColor=0a0e14&label=ci"></a>

**`multimate-collector`** · Agentless SNMPv3, Syslog and LLDP collection

</div>

---

```console
┌──(root㉿eog)-[~/multimate-collector]
└─# multimate-collector run -config collector.json
[*] targets from server: 20 declared devices
[+] Switch-07  SNMPv3 authPriv  48 ifaces  3 LLDP neighbours
[+] fw01       SNMPv3 authPriv  12 ifaces
[+] syslog :5514  1 024 msg/s accepted
[-] 10.0.9.4   not declared: datagram dropped
```

## ⟦ about ⟧

Polls network equipment that an administrator declared, receives its syslog, and reports to the core over mutual TLS.

## ⟦ features ⟧

| | |
|---|---|
| **`SNMPv3`** | authPriv only (SHA-256 + AES); v1/v2c communities deliberately unsupported |
| **`IF-MIB`** | Interfaces, MAC, speed, admin and oper status |
| **`LLDP`** | Neighbours feed the topology graph |
| **`Syslog`** | RFC 3164 + 5424 parser; datagrams from undeclared peers dropped |
| **`Scope`** | Polls only targets returned by the server, never a free network scan |
| **`Secrets`** | Credentials read from environment variables named in the config |

## ⟦ install ⟧

```bash
git clone https://github.com/M-ultimate/multimate-contracts
git clone https://github.com/M-ultimate/multimate-collector && cd multimate-collector
make build
```

## ⟦ usage ⟧

**[+]** Enroll

```bash
MULTIMATE_ENROLL_TOKEN=… multimate-collector enroll -config /etc/multimate/collector.json
```

**[+]** Run

```bash
multimate-collector run -config /etc/multimate/collector.json
```

## ⟦ layout ⟧

```text
cmd/multimate-collector   main
internal/snmp             SNMPv3 poller
internal/syslog           RFC 3164/5424 receiver
```

> [!NOTE]
> The server side of `CollectorService` lands in milestone M2.

## ⟦ ecosystem ⟧

| repo | role | |
|---|---|---|
| 🟢 [`multimate-contracts`](https://github.com/M-ultimate/multimate-contracts) | Single source of truth for every interface |  |
| 🟢 [`multimate-core`](https://github.com/M-ultimate/multimate-core) | Control plane: PKI, mTLS, RBAC, hash-chained audit |  |
| 🟢 [`multimate-agent`](https://github.com/M-ultimate/multimate-agent) | Zero-shell Linux agent over mutual TLS |  |
| 🟢 [`multimate-collector`](https://github.com/M-ultimate/multimate-collector) | Agentless SNMPv3, Syslog and LLDP collection |  ◀ you are here |
| 🟢 [`multimate-console`](https://github.com/M-ultimate/multimate-console) | Web command center |  |
| 🟢 [`multimate-cli`](https://github.com/M-ultimate/multimate-cli) | Command line for operators |  |
| 🟢 [`multimate-plugin-sdk`](https://github.com/M-ultimate/multimate-plugin-sdk) | Build, sign and verify plugins |  |
| 🟢 [`multimate-plugins-community`](https://github.com/M-ultimate/multimate-plugins-community) | Community plugins and examples |  |
| 🟢 [`multimate-docs`](https://github.com/M-ultimate/multimate-docs) | Specification, decisions, diagrams |  |
| 🟢 [`multimate-deployment`](https://github.com/M-ultimate/multimate-deployment) | Install, lab and end-to-end test |  |

## ⟦ responsible use ⟧

> [!WARNING]
> M-Ultimate Eye of God is a **governance and administration platform for infrastructure you own or are explicitly authorised to manage**. Discovery only targets declared ranges, every action is authenticated, approved and recorded in a hash-chained audit log. Using it against systems without authorisation is illegal and outside the scope of this project.

## ⟦ contribute ⟧

```text
[1] read CONTRIBUTING.md        [2] make check must pass
[3] sign the CLA (bot asks)    [4] security issues → SECURITY.md, never public issues
```

<div align="center">

<sub><code>M-ULTIMATE // EYE OF GOD</code> · Apache-2.0 · <a href="https://github.com/M-ultimate">github.com/M-ultimate</a></sub>

</div>
