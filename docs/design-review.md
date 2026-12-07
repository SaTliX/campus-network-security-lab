# Design and security review

A critical second look at my own lab configurations, written after the labs
were graded. Each finding says what is wrong, why it matters, and the fix I
would apply in production. Findings marked *(audit)* are also detected
automatically by [`tools/audit.py`](../tools/audit.py); the full output is in
[`reports/baseline-audit.md`](../reports/baseline-audit.md).

Severity: **High** = directly exploitable from a user port or the WAN,
**Medium** = weakens a control or the recovery path, **Low** = hygiene or
dead configuration.

## Lab 1 — Campus switching

### What works well

- Unused access ports are shut down and parked in blackhole VLAN 999.
- DHCP snooping and Dynamic ARP Inspection on every user VLAN (10–40), with
  trust only on uplinks.
- Port security (sticky, maximum 2 MAC addresses, `restrict`) and BPDU Guard on
  user ports; PortFast only on edge ports.
- Trunks prune VLANs explicitly (`allowed vlan 10,20,30,40,99`) and never use
  VLAN 1 as native VLAN.
- STP root placement is deterministic and load-balanced: SW1 is root for VLANs
  10/20 and backup for 30/40, SW2 the opposite.
- Telemetry goes to a dedicated monitoring server: NetFlow v9, syslog and an
  SNMPv3 `priv` group.

### Findings

| # | Severity | Finding | Fix |
|---|---|---|---|
| L1-1 | High | **Native VLAN = management VLAN 99** on every trunk *(audit L2-04)*. Management traffic travels untagged, and any port that ends up untagged in VLAN 99 (misconfiguration, double-tagging from a trunk peer) lands in the management network. | Use a dedicated, unused native VLAN (e.g. 998) with no SVI, or `vlan dot1q tag native`. Keep VLAN 99 tagged. |
| L1-2 | High | **Telnet accepted on VTY lines** on 5 of 6 switches *(audit MGMT-02)*; credentials would cross the network in clear text. | `transport input ssh`, `ip ssh version 2`, an `access-class` restricting VTY to VLAN 99. |
| L1-3 | Medium | **`ip http server` enabled** on all switches *(audit MGMT-01)*. Unused attack surface on the management plane. | `no ip http server` and `no ip http secure-server`. |
| L1-4 | Medium | **SW3 does not trust its core uplinks** (Po1 to SW1, Po3 to SW2) for DHCP snooping and DAI, while SW4 does *(audit L2-06)*. DHCP offers and ARP replies coming from the core are dropped as soon as a DHCP server sits behind the core. | `ip dhcp snooping trust` and `ip arp inspection trust` on Po1/Po3, same as SW4. |
| L1-5 | Medium | **Console without login, privilege 15 and no timeout** *(audit MGMT-04/05)*. Anyone with physical access gets full control, and sessions stay open forever. | `login local`, `exec-timeout 10 0`, AAA with a local fallback account. |
| L1-6 | Medium | **`login local` on VTY but no local user** on SW1 *(audit MGMT-03)*: remote management is impossible, which pushes admins back to the console. | Create a local admin account (`username ... secret 9`), or use AAA (TACACS+/RADIUS). |
| L1-7 | Medium | **No Root Guard** on the distribution/access trunks. Nothing prevents a rogue or misconfigured switch with a lower priority from becoming root and pulling traffic through itself. | `spanning-tree guard root` on the core ports facing SW3/SW4 and on distribution ports facing access switches. |
| L1-8 | Low | **SNMPv3 group without users** — the group is defined but no `snmp-server user` exists, so monitoring silently does not work. | Add a user with `auth sha` and `priv aes 128`, and restrict it with an ACL. |
| L1-9 | Low | **Type 5 (MD5) secrets** *(audit SEC-02)*. MD5-crypt is fast to brute-force with GPUs. | `enable algorithm-type scrypt secret ...` (type 9). |
| L1-10 | Low | **UplinkFast/BackboneFast with Rapid PVST+** *(audit L2-02)*. Both are built into RSTP and do nothing here; UplinkFast also belongs on access switches, not on the core. | Remove them. |
| L1-11 | Low | **No `errdisable recovery` on SW6** (SW5 has it). A port shut by BPDU Guard on SW6 stays down until manual action. | Same `errdisable recovery cause bpduguard` / `psecure-violation` policy on every access switch. |

## Lab 2 — Routing and WAN edge

### What works well

- OSPF area 0 between R1 and R2 with MD5 authentication; EIGRP between R1 and
  R3 with an MD5 key chain and `passive-interface default`.
- HSRP for the user and server VLANs (VIP `.254`), R1 active with priority 120
  and **tracking of its core link** (`decrement 30`), preemption on both routers.
- Mutual redistribution between EIGRP and OSPF, filtered with a prefix-list on
  the EIGRP → OSPF side to avoid routing loops.
- The eBGP session to the ISP is protected by a TCP MD5 password, an inbound
  ACL that only accepts BGP from the ISP address, an **export prefix-list**
  (only the two internal LANs are announced), `maximum-prefix 50` and
  dampening. Only the ISP's `8.8.8.8/32` is redistributed into OSPF.
- Telnet disabled on routers (`transport input none`), HTTP server disabled,
  CDP disabled.

### Findings

| # | Severity | Finding | Fix |
|---|---|---|---|
| L2-1 | High | **OSPF runs on the user VLANs** (`network 192.168.10.0` / `192.168.20.0`) without passive interfaces. A host in VLAN 10 or 20 can form an adjacency and inject routes. Areas 10 and 20 are not authenticated. | `passive-interface default` under OSPF, `no passive-interface` only on the core link; area authentication everywhere. |
| L2-2 | Medium | **No GTSM on the eBGP session** *(audit RT-02)*. The MD5 password protects the session, but spoofed packets still reach the BGP process from far away and consume CPU. | `neighbor 10.0.2.2 ttl-security hops 1` on both sides. |
| L2-3 | Medium | **`set local-preference` on the outbound route-map to the ISP** *(audit RT-04)*. Local preference is never sent to eBGP neighbours, so this line has no effect. | Use AS-path prepending or MED to influence inbound traffic; set local-preference on inbound routes. |
| L2-4 | Medium | **HSRP without authentication** *(audit RT-01)*. A host in the VLAN can send HSRP hellos with priority 255 and become the default gateway (man-in-the-middle). | `standby 10 authentication md5 key-chain ...` (and HSRPv2). |
| L2-5 | Medium | **R2 does not track its ISP uplink.** If the eBGP link fails, R1 (HSRP active) keeps forwarding traffic towards R2, which has no Internet route any more. | IP SLA towards the ISP next hop on R2 tracked by HSRP and a conditional default route, or advertise the default route from the router that has it only. |
| L2-6 | Low | **OSPF → EIGRP redistribution is not filtered**, only EIGRP → OSPF is. With more than one redistribution point this would create loops. | Route-map with a prefix-list or tags on both directions. |
| L2-7 | Low | **Summaries broader than the real networks**: `192.168.0.0/16` (`area 10 range` and EIGRP summary) while only two /24 exist. The router attracts traffic for every 192.168.x.x destination and discards it. | Summarize to the actual block, e.g. `192.168.0.0/19`, with an addressing plan that allows it. |
| L2-8 | Low | **Line passwords stored in clear text** (`no service password-encryption`, `password ...` on console/aux) *(audit MGMT-06)*. | Local users with type 9 secrets and `login local`; `service password-encryption` as a minimum. |
| L2-10 | Low | **The lab switch `AS-SW` is left at defaults** (native VLAN 1, legacy PVST+, no BPDU Guard, unused ports enabled) *(audit L2-01/03/07/09)*. It was only a helper for this routing lab, but the Lab 1 baseline should apply to every switch. | Reuse the Lab 1 access-switch template. |
| L2-9 | Low | **Remote management disabled** (`transport input none`) and no out-of-band access: secure, but routers can only be managed from the console. | SSH from a management VLAN with `access-class`, AAA and logging. |

## What I would change next

1. Rebuild both labs in **Containerlab** with the fixes applied, so the
   topology itself is code and can be started with one command.
2. Push configurations with **Ansible** (`cisco.ios`) from templates and a
   variables file, instead of typing them in the CLI.
3. Add **Batfish** tests to prove properties of the network (no OSPF on user
   VLANs, no route leak to the ISP, HSRP gateway reachable) in CI.
