# Campus Network Security Lab

[![CI](https://github.com/SaTliX/campus-network-security-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/SaTliX/campus-network-security-lab/actions/workflows/ci.yml)
![Cisco IOS](https://img.shields.io/badge/Cisco-IOS%20%2F%20IOSv-1BA0D7?logo=cisco&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Two Cisco labs built during my master's degree (CCNP ENCOR level), published as
**sanitized configurations**, a **critical design review** of my own work, and
a small **Python audit tool** that checks the configs against a security
baseline in CI.

| Lab | Focus | Devices |
|---|---|---|
| [Lab 1 — Campus switching](tp1-campus/configs) | Layer 2 design and access-layer security | 6 multilayer switches (IOU L2) |
| [Lab 2 — Routing and WAN edge](tp2-routing/configs) | OSPF, EIGRP, HSRP, eBGP and their security | 4 routers (IOSv) + 1 switch |

What this repository shows:

- **Design**: redundant campus with deterministic STP roots, LACP, first-hop
  redundancy, multi-protocol routing and a filtered Internet edge.
- **Security**: access-layer protections (DHCP snooping, DAI, port security,
  BPDU Guard, blackhole VLAN) and routing-protocol protections (OSPF/EIGRP/BGP
  authentication, ACL, prefix filtering, max-prefix).
- **Self-review**: [docs/design-review.md](docs/design-review.md) lists 21
  weaknesses I found in my own configs, with severity and fixes.
- **Automation**: [`tools/audit.py`](tools/audit.py) detects most of them and
  blocks the publication of any secret left in a config.

## Lab 1 — Campus switching

```mermaid
graph TB
    subgraph Core
        SW1["AS-SW1<br/>STP root VLAN 10,20"]
        SW2["AS-SW2<br/>STP root VLAN 30,40"]
    end
    subgraph Distribution
        SW3[AS-SW3]
        SW4[AS-SW4]
    end
    subgraph Access
        SW5[AS-SW5]
        SW6[AS-SW6]
    end
    SW1 ===|"Po1 LACP"| SW3
    SW1 ===|"Po2 LACP"| SW4
    SW2 ===|"Po3 LACP"| SW3
    SW2 ===|"Po4 LACP"| SW4
    SW3 --- SW5
    SW3 --- SW6
    SW4 --- SW5
    SW4 --- SW6
    SW5 --- ADM["Admin / user PCs<br/>VLAN 10"]
    SW5 --- MON["Srv-Monitor 192.168.99.10<br/>VLAN 99"]
    SW6 --- PC2["PC-2<br/>VLAN 20"]
```

| VLAN | Role | Notes |
|---|---|---|
| 10, 20, 30, 40 | User VLANs | DHCP snooping + DAI enabled |
| 99 | Management | SVIs `192.168.99.1`–`.6` (SW1–SW6), monitoring server `.10` |
| 999 | Blackhole | Every unused port, administratively down |

| Feature | Implementation |
|---|---|
| Spanning tree | Rapid PVST+, SW1 priority 4096 for VLANs 10/20 and 8192 for 30/40, SW2 the opposite |
| Link aggregation | 4 LACP EtherChannels (`mode active`) between core and distribution |
| Trunks | 802.1Q, explicit allowed-VLAN list, native VLAN 99 (see review L1-1) |
| Access security | Port security sticky max 2 (`restrict`), BPDU Guard, PortFast edge, errdisable recovery |
| Anti-spoofing | DHCP snooping, Dynamic ARP Inspection, trust on uplinks only |
| Visibility | NetFlow v9, syslog and SNMPv3 to `192.168.99.10` |

## Lab 2 — Routing and WAN edge

```mermaid
graph LR
    R3["AS-R3<br/>Lo 3.3.3.3"] ---|"EIGRP 100 · MD5<br/>10.0.1.0/30"| R1["AS-R1<br/>HSRP active"]
    R1 ---|"OSPF area 0 · MD5<br/>10.0.0.0/30"| R2["AS-R2<br/>AS 65001"]
    R2 ---|"eBGP · MD5 · ACL<br/>10.0.2.0/30"| R4["AS-R4 (ISP)<br/>AS 65002 · 8.8.8.8"]
    R1 ---|"802.1Q"| SW[AS-SW]
    R2 ---|"802.1Q"| SW
    SW --- PC10["PC VLAN 10<br/>192.168.10.0/24"]
    SW --- PC20["PC VLAN 20<br/>192.168.20.0/24"]
```

| Feature | Implementation |
|---|---|
| First-hop redundancy | HSRP groups 10 and 20, VIP `.254`, R1 priority 120 with tracking of its core link (−30), R2 priority 110, preemption |
| OSPF | Area 0 on the core with MD5; LAN subnets in areas 10 and 20 |
| EIGRP | AS 100 towards R3, MD5 key chain, `passive-interface default` |
| Redistribution | EIGRP ↔ OSPF on R1, filtered by prefix-list from EIGRP into OSPF |
| eBGP edge | R2 (AS 65001) ↔ ISP R4 (AS 65002): TCP MD5, inbound ACL for TCP/179, export prefix-list (internal LANs only), `maximum-prefix 50`, dampening |
| Internet route | Only `8.8.8.8/32` redistributed from BGP into OSPF, through a route-map |

## Security baseline audit

`tools/audit.py` parses IOS configs and reports:

| Check | What it looks for |
|---|---|
| `SEC-01` (error) | Any password, key or community left in clear text |
| `SEC-02` | Type 5 (MD5) secrets instead of type 9 |
| `MGMT-01..06` | HTTP server, Telnet on VTY, `login local` without users, console without login or timeout, clear-text line passwords |
| `L2-01..09` | Legacy STP, useless UplinkFast/BackboneFast, native VLAN 1 or = management VLAN, unpruned trunks, inconsistent DHCP snooping trust, access ports without BPDU Guard or port security, unused ports left up |
| `RT-01..04` | HSRP without authentication, eBGP without GTSM or MD5, local-preference sent towards an eBGP peer |

```bash
python tools/audit.py tp1-campus/configs tp2-routing/configs --markdown reports/baseline-audit.md
python -m unittest discover -s tests -t .
```

Only `ERROR` findings make the command fail: CI blocks the publication of a
config that still contains a secret, and reports the other findings in the job
summary. The current result is in [reports/baseline-audit.md](reports/baseline-audit.md).

## How the configs were published

Raw `show running-config` captures were cleaned by
[`tools/sanitize.py`](tools/sanitize.py): CLI prompts, duplicate captures and
licence banners removed, and every secret (enable/user hashes, OSPF and EIGRP
keys, BGP password, line passwords, SNMP communities) replaced with
`<REDACTED>`. Descriptions are kept in French, as typed in the lab.

## Reproduce

The labs ran on IOSv and IOU L2 images in a classroom emulator. Any of
**EVE-NG**, **Cisco CML** or **GNS3** works:

1. Build the topology from the diagrams above (interface names are in each
   config's `description` lines).
2. Paste each `.cfg`, then replace every `<REDACTED>` with your own values
   (the same key on both ends of each OSPF, EIGRP and BGP link).
3. Check with `show spanning-tree root`, `show etherchannel summary`,
   `show ip dhcp snooping binding`, `show standby brief`,
   `show ip ospf neighbor`, `show ip eigrp neighbors` and `show ip bgp summary`.

## Repository layout

```text
tp1-campus/configs/     Lab 1 switch configs (AS-SW1..6)
tp2-routing/configs/    Lab 2 router and switch configs
docs/design-review.md   Findings and fixes
reports/                Generated audit report
tools/                  sanitize.py, audit.py
tests/                  Unit tests (standard library only)
```

## License

[MIT](LICENSE). The configurations are my own work on course assignments;
no course material (lab guides, slides) is included.
