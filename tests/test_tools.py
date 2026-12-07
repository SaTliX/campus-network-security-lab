import unittest
from pathlib import Path

from tools.audit import ERROR, Config, audit_file, check_layer2, check_management, check_routing, check_secrets
from tools.sanitize import sanitize

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIRS = [ROOT / "tp1-campus" / "configs", ROOT / "tp2-routing" / "configs"]


def checks(findings):
    return {f.check for f in findings}


class SanitizeTests(unittest.TestCase):
    RAW = "\n".join([
        "AS-R1#show running-config",
        "Building configuration...",
        "Current configuration : 1234 bytes",
        "!",
        "hostname AS-R1",
        "enable secret 5 $1$abcd$hashhashhash",
        "username admin privilege 15 secret 5 $1$efgh$hashhash",
        "key chain EIGRP",
        " key 1",
        "  key-string SuperSecret",
        "interface Gi0/0",
        " ip ospf message-digest-key 1 md5 OspfKey",
        "router bgp 65001",
        " neighbor 10.0.2.2 password BgpKey",
        "snmp-server community public RO",
        "banner exec ^C",
        "IOSv licence text",
        "^C",
        "banner motd ^C Authorized access only ^C",
        "line vty 0 4",
        " password cisco",
        "!",
        "!",
        "end",
        "AS-R1#",
    ])

    def test_removes_every_secret(self):
        out = sanitize(self.RAW)
        for secret in ("hashhash", "SuperSecret", "OspfKey", "BgpKey", "public", "cisco"):
            self.assertNotIn(secret, out)
        self.assertEqual(out.count("<REDACTED>"), 7)

    def test_removes_prompts_and_licence_banner_keeps_motd(self):
        out = sanitize(self.RAW)
        self.assertNotIn("AS-R1#", out)
        self.assertNotIn("Building configuration", out)
        self.assertNotIn("IOSv licence", out)
        self.assertIn("banner motd", out)
        self.assertNotIn("!\n!", out)

    def test_keeps_last_capture_only(self):
        raw = "SW#show running-config\nhostname OLD\nSW#show running-config\nhostname NEW\n"
        out = sanitize(raw)
        self.assertIn("hostname NEW", out)
        self.assertNotIn("hostname OLD", out)

    def test_output_passes_secret_gate(self):
        self.assertEqual([f for f in check_secrets(Config("R", sanitize(self.RAW))) if f.severity == ERROR], [])


class AuditTests(unittest.TestCase):
    def test_secret_gate_flags_clear_text(self):
        cfg = Config("R", "enable secret 9 $9$abc\nline vty 0 4\n password cisco\n")
        self.assertEqual(sum(f.severity == ERROR for f in check_secrets(cfg)), 2)

    def test_management_plane(self):
        cfg = Config("SW", "ip http server\nline con 0\n exec-timeout 0 0\n privilege level 15\n"
                           "line vty 0 4\n login local\n transport input telnet ssh\n")
        self.assertEqual(checks(check_management(cfg)), {"MGMT-01", "MGMT-02", "MGMT-03", "MGMT-04", "MGMT-05"})

    def test_hardened_vty_is_clean(self):
        cfg = Config("SW", "username admin privilege 15 secret 9 <REDACTED>\n"
                           "line vty 0 4\n login local\n transport input ssh\n")
        self.assertEqual(check_management(cfg), [])

    def test_native_vlan_equal_to_management_vlan(self):
        cfg = Config("SW", "interface Port-channel1\n switchport trunk allowed vlan 10,99\n"
                           " switchport trunk native vlan 99\n switchport mode trunk\n"
                           "interface Vlan99\n ip address 192.168.99.2 255.255.255.0\n")
        self.assertIn("L2-04", checks(check_layer2(cfg)))

    def test_channel_members_are_not_reported_twice(self):
        cfg = Config("SW", "interface Ethernet0/0\n switchport trunk native vlan 1\n"
                           " switchport mode trunk\n channel-group 1 mode active\n")
        self.assertEqual(check_layer2(cfg), [])

    def test_inconsistent_dhcp_snooping_trust(self):
        cfg = Config("SW", "ip dhcp snooping\n"
                           "interface Port-channel1\n switchport trunk allowed vlan 10\n"
                           " switchport trunk native vlan 999\n switchport mode trunk\n"
                           "interface Ethernet0/2\n switchport trunk allowed vlan 10\n"
                           " switchport trunk native vlan 999\n switchport mode trunk\n ip dhcp snooping trust\n")
        findings = [f for f in check_layer2(cfg) if f.check == "L2-06"]
        self.assertEqual(len(findings), 1)
        self.assertIn("Port-channel1", findings[0].message)

    def test_access_and_unused_ports(self):
        cfg = Config("SW", "interface GigabitEthernet0/2\n switchport mode access\n"
                           "interface GigabitEthernet0/3\n switchport mode access\n spanning-tree bpduguard enable\n"
                           "interface GigabitEthernet1/0\n"
                           "interface GigabitEthernet1/1\n shutdown\n")
        found = [(f.check, f.message.split(":")[0]) for f in check_layer2(cfg)]
        self.assertEqual(found, [("L2-07", "GigabitEthernet0/2"), ("L2-09", "GigabitEthernet1/0")])

    def test_routing_protocol_security(self):
        cfg = Config("R", "interface Gi0/2.10\n standby 10 ip 192.168.10.254\n"
                          "router bgp 65001\n neighbor 10.0.2.2 remote-as 65002\n"
                          " neighbor 10.0.2.2 route-map OUT out\n"
                          "route-map OUT permit 10\n set local-preference 200\n")
        self.assertEqual(checks(check_routing(cfg)), {"RT-01", "RT-02", "RT-03", "RT-04"})

    def test_ibgp_peer_is_ignored(self):
        cfg = Config("R", "router bgp 65001\n neighbor 10.0.0.2 remote-as 65001\n")
        self.assertEqual(check_routing(cfg), [])


class PublishedConfigsTests(unittest.TestCase):
    def test_no_secret_in_published_configs(self):
        paths = [p for d in CONFIG_DIRS for p in d.glob("*.cfg")]
        self.assertEqual(len(paths), 11)
        for path in paths:
            errors = [f for f in audit_file(path) if f.severity == ERROR]
            self.assertEqual(errors, [], path.name)


if __name__ == "__main__":
    unittest.main()
