"""Security baseline audit for Cisco IOS configurations.

Parses each config into top-level blocks and runs checks covering secrets,
management plane, Layer 2 security and routing protocol security.

Usage:
    python tools/audit.py CONFIG_DIR [CONFIG_DIR ...] [--markdown REPORT.md]

Exit code is 1 if any ERROR is found (e.g. a secret left in clear text),
so CI can block a publication; WARN and INFO findings are reported only.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

ERROR, WARN, INFO = "ERROR", "WARN", "INFO"


@dataclass
class Finding:
    device: str
    check: str
    severity: str
    message: str


@dataclass
class Block:
    header: str
    children: list[str]

    def has(self, pattern: str) -> bool:
        return any(re.search(pattern, line) for line in self.children)

    def value(self, pattern: str) -> str | None:
        for line in self.children:
            match = re.search(pattern, line)
            if match:
                return match.group(1)
        return None


def parse(text: str) -> list[Block]:
    blocks: list[Block] = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line == "!":
            continue
        if line.startswith(" ") and blocks:
            blocks[-1].children.append(line.strip())
        else:
            blocks.append(Block(line, []))
    return blocks


class Config:
    def __init__(self, name: str, text: str):
        self.name = name
        self.text = text
        self.blocks = parse(text)
        self.globals = {b.header for b in self.blocks}

    def interfaces(self) -> list[Block]:
        return [b for b in self.blocks if b.header.startswith("interface ")]

    def blocks_starting(self, prefix: str) -> list[Block]:
        return [b for b in self.blocks if b.header.startswith(prefix)]

    def has_global(self, pattern: str) -> bool:
        return any(re.match(pattern, header) for header in self.globals)


def is_physical(intf: Block) -> bool:
    return re.match(r"interface (Ethernet|GigabitEthernet|FastEthernet)\d", intf.header) is not None and "." not in intf.header


def is_trunk(intf: Block) -> bool:
    return intf.has(r"^switchport mode trunk")


def is_access(intf: Block) -> bool:
    return intf.has(r"^switchport mode access")


def check_secrets(cfg: Config) -> list[Finding]:
    findings = []
    patterns = [
        r"secret \d (?!<REDACTED>)\S+",
        r"key-string (?!<REDACTED>)\S+",
        r"md5 (?!<REDACTED>)\S+$",
        r"neighbor \S+ password (?!<REDACTED>)\S+",
        r"^\s*password (?!<REDACTED>)\S+",
        r"snmp-server community (?!<REDACTED>)\S+",
    ]
    for number, line in enumerate(cfg.text.splitlines(), 1):
        if any(re.search(p, line) for p in patterns):
            findings.append(Finding(cfg.name, "SEC-01", ERROR, f"line {number}: secret in clear text"))
    if re.search(r"secret 5 ", cfg.text):
        findings.append(Finding(cfg.name, "SEC-02", WARN,
                                "type 5 (MD5) secrets: use type 9 (scrypt) with `algorithm-type scrypt`"))
    return findings


def check_management(cfg: Config) -> list[Finding]:
    findings = []
    if cfg.has_global(r"^ip http server$"):
        findings.append(Finding(cfg.name, "MGMT-01", WARN, "HTTP management server enabled (`ip http server`)"))

    for vty in cfg.blocks_starting("line vty"):
        transport = vty.value(r"^transport input (.+)$")
        if transport is None or "telnet" in transport or transport == "all":
            findings.append(Finding(cfg.name, "MGMT-02", WARN,
                                    f"`{vty.header}` accepts Telnet: add `transport input ssh`"))
        if vty.has(r"^login local$") and not cfg.has_global(r"^username "):
            findings.append(Finding(cfg.name, "MGMT-03", WARN,
                                    f"`{vty.header}` uses `login local` but no local user exists (no remote access)"))

    for con in cfg.blocks_starting("line con"):
        if con.has(r"^exec-timeout 0 0$"):
            findings.append(Finding(cfg.name, "MGMT-04", WARN, "console session never times out (`exec-timeout 0 0`)"))
        if not con.has(r"^(login|password)") and con.has(r"^privilege level 15$"):
            findings.append(Finding(cfg.name, "MGMT-05", WARN, "console gives privilege 15 without any login"))

    if cfg.has_global(r"^no service password-encryption$") and re.search(r"password <REDACTED>", cfg.text):
        findings.append(Finding(cfg.name, "MGMT-06", INFO,
                                "line/BGP passwords were stored in clear text (`no service password-encryption`)"))
    return findings


def check_layer2(cfg: Config) -> list[Finding]:
    findings = []
    interfaces = cfg.interfaces()
    svi_vlans = {m.group(1) for b in interfaces if (m := re.match(r"interface Vlan(\d+)", b.header)) and b.has(r"^ip address \d")}
    dhcp_snooping = cfg.has_global(r"^ip dhcp snooping$")
    rapid = cfg.has_global(r"^spanning-tree mode rapid-pvst$")

    if cfg.has_global(r"^spanning-tree mode pvst$"):
        findings.append(Finding(cfg.name, "L2-01", INFO, "legacy PVST+: prefer Rapid PVST+ or MST"))
    if rapid and (cfg.has_global(r"^spanning-tree uplinkfast$") or cfg.has_global(r"^spanning-tree backbonefast$")):
        findings.append(Finding(cfg.name, "L2-02", INFO,
                                "UplinkFast/BackboneFast have no effect with Rapid PVST+ (built into RSTP)"))

    # Physical members of an EtherChannel inherit the port-channel settings:
    # check the logical interface only, and group repeated trunk findings.
    native_mgmt: dict[str, list[str]] = {}
    untrusted: list[str] = []
    trunks = [i for i in interfaces if is_trunk(i) and not i.has(r"^channel-group ")]
    trusted_somewhere = any(i.has(r"^ip dhcp snooping trust$") for i in trunks)

    for intf in interfaces:
        name = intf.header.split()[1]
        if is_trunk(intf):
            if intf not in trunks:
                continue
            native = intf.value(r"^switchport trunk native vlan (\d+)$") or "1"
            if native == "1":
                findings.append(Finding(cfg.name, "L2-03", WARN, f"{name}: trunk uses native VLAN 1"))
            elif native in svi_vlans:
                native_mgmt.setdefault(native, []).append(name)
            if not intf.has(r"^switchport trunk allowed vlan"):
                findings.append(Finding(cfg.name, "L2-05", WARN, f"{name}: trunk allows all VLANs"))
            if dhcp_snooping and trusted_somewhere and not intf.has(r"^ip dhcp snooping trust$"):
                untrusted.append(name)
        elif is_access(intf) and not intf.has(r"^shutdown$"):
            if not intf.has(r"^spanning-tree bpduguard enable$"):
                findings.append(Finding(cfg.name, "L2-07", WARN, f"{name}: access port without BPDU Guard"))
            if not intf.has(r"^switchport port-security$") and dhcp_snooping:
                findings.append(Finding(cfg.name, "L2-08", INFO, f"{name}: access port without port security"))

        if is_physical(intf) and not is_trunk(intf) and not is_access(intf) \
                and not intf.has(r"^shutdown$") and not intf.has(r"^ip address") \
                and not intf.has(r"^channel-group") and not intf.has(r"^no ip address$"):
            findings.append(Finding(cfg.name, "L2-09", WARN,
                                    f"{name}: unused port left enabled (shut it and park it in a blackhole VLAN)"))

    for vlan, names in native_mgmt.items():
        findings.append(Finding(cfg.name, "L2-04", WARN,
                                f"native VLAN {vlan} is also the management VLAN on {', '.join(names)} "
                                "(management traffic sent untagged)"))
    if untrusted:
        findings.append(Finding(cfg.name, "L2-06", WARN,
                                f"uplinks {', '.join(untrusted)} not trusted for DHCP snooping/DAI "
                                "while other uplinks are (DHCP offers from that side are dropped, ARP is inspected)"))
    return findings


def check_routing(cfg: Config) -> list[Finding]:
    findings = []
    for intf in cfg.interfaces():
        groups = {m.group(1) for line in intf.children if (m := re.match(r"standby (\d+) ip ", line))}
        for group in sorted(groups):
            if not intf.has(rf"^standby {group} authentication"):
                findings.append(Finding(cfg.name, "RT-01", WARN,
                                        f"{intf.header.split()[1]}: HSRP group {group} without authentication"))

    for bgp in cfg.blocks_starting("router bgp"):
        local_as = bgp.header.split()[2]
        neighbors = {m.group(1): m.group(2) for line in bgp.children
                     if (m := re.match(r"neighbor (\S+) remote-as (\d+)", line))}
        for peer, remote_as in neighbors.items():
            if remote_as == local_as:
                continue
            if not bgp.has(rf"^neighbor {re.escape(peer)} ttl-security"):
                findings.append(Finding(cfg.name, "RT-02", WARN,
                                        f"eBGP peer {peer}: no GTSM (`neighbor {peer} ttl-security hops 1`)"))
            if not bgp.has(rf"^neighbor {re.escape(peer)} password"):
                findings.append(Finding(cfg.name, "RT-03", WARN, f"eBGP peer {peer}: no TCP MD5 authentication"))
            out_map = bgp.value(rf"^neighbor {re.escape(peer)} route-map (\S+) out$")
            if out_map:
                for rmap in cfg.blocks_starting(f"route-map {out_map} "):
                    if rmap.has(r"^set local-preference"):
                        findings.append(Finding(cfg.name, "RT-04", WARN,
                                                f"route-map {out_map} sets local-preference towards eBGP peer {peer}: "
                                                "not sent to eBGP neighbours, use AS-path prepend or MED"))
    return findings


CHECKS = [check_secrets, check_management, check_layer2, check_routing]


def audit_file(path: Path) -> list[Finding]:
    cfg = Config(path.stem, path.read_text(encoding="utf-8"))
    findings: list[Finding] = []
    for check in CHECKS:
        findings.extend(check(cfg))
    return findings


def to_markdown(results: dict[str, list[Finding]]) -> str:
    lines = ["# Baseline audit report", "",
             "Generated by `tools/audit.py`. Do not edit by hand.", "",
             "| Device | Check | Severity | Finding |", "|---|---|---|---|"]
    for findings in results.values():
        for f in findings:
            lines.append(f"| {f.device} | {f.check} | {f.severity} | {f.message.replace('|', '/')} |")
    totals = {s: sum(f.severity == s for fs in results.values() for f in fs) for s in (ERROR, WARN, INFO)}
    lines += ["", f"**Total:** {totals[ERROR]} error(s), {totals[WARN]} warning(s), {totals[INFO]} info.", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dirs", nargs="+", type=Path)
    parser.add_argument("--markdown", type=Path, help="write a Markdown report")
    args = parser.parse_args(argv)

    results: dict[str, list[Finding]] = {}
    for directory in args.dirs:
        for path in sorted(directory.glob("*.cfg")):
            results[str(path)] = audit_file(path)

    for path, findings in results.items():
        for f in findings:
            print(f"{f.severity:5} {f.check:7} {f.device:7} {f.message}")

    if args.markdown:
        args.markdown.write_text(to_markdown(results), encoding="utf-8", newline="\n")

    errors = sum(f.severity == ERROR for fs in results.values() for f in fs)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
