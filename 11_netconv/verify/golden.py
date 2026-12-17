"""Hand-written expected outcomes (ground truth independent of the converter code).

Each entry: (ingress nameif, packet, expected)
expected: ('deny',) | ('allow', egress, new_src|None, new_dst|None, new_dport|None)
new_src may be ('lo','hi') for a dynamic pool.  None = don't care.
"""


def P(proto, src, dst, dport=None, sport=40000, itype=None, icode=0):
    from netconv.common import ip2int
    pr = {"tcp": 6, "udp": 17, "icmp": 1, "gre": 47}.get(proto, proto)
    return {"proto": pr, "src": ip2int(src), "dst": ip2int(dst), "dport": dport, "sport": sport,
            "itype": itype, "icode": icode}


GOLDEN = {
    # Cisco TechNote 115904 - behaviour described in the article
    "01_cisco_dmz.cfg": [
        ("outside", P("tcp", "203.0.113.9", "198.51.100.101", 80),
         ("allow", "dmz", "203.0.113.9", "192.168.1.100", 80)),          # published web server
        ("outside", P("tcp", "203.0.113.9", "198.51.100.101", 443), ("deny",)),
        ("outside", P("tcp", "203.0.113.9", "192.168.0.10", 445), ("deny",)),
        ("inside", P("tcp", "192.168.0.10", "8.8.8.8", 443),
         ("allow", "outside", "198.51.100.100", "8.8.8.8", 443)),         # PAT to interface
        ("inside", P("tcp", "192.168.0.10", "192.168.1.100", 22),
         ("allow", "dmz", "192.168.0.10", "192.168.1.100", 22)),          # 100 -> 50 implicit
        ("dmz", P("udp", "192.168.1.20", "192.168.0.53", 53),
         ("allow", "inside", "192.168.1.20", "192.168.0.53", 53)),        # DNS exception
        ("dmz", P("tcp", "192.168.1.20", "192.168.0.10", 445), ("deny",)),  # dmz->inside blocked
        ("dmz", P("tcp", "192.168.1.20", "8.8.8.8", 80),
         ("allow", "outside", "198.51.100.100", "8.8.8.8", 80)),
        ("dmz", P("tcp", "192.168.1.100", "1.1.1.1", 25),
         ("allow", "outside", "198.51.100.100", None, 25)),               # static PAT only for sport 80
    ],
    "02_forum_composite.cfg": [
        ("WAN", P("tcp", "8.8.4.4", "192.168.1.11", 2222),
         ("allow", "tel", "8.8.4.4", "172.16.40.10", 22)),               # static PAT ssh 2222->22
        ("WAN", P("udp", "8.8.4.4", "192.168.1.11", 5060),
         ("allow", "tel", "8.8.4.4", "172.16.40.10", 5060)),
        ("WAN", P("tcp", "8.8.4.4", "192.168.1.11", 443),
         ("allow", "tel", "8.8.4.4", "172.16.40.10", 443)),
        ("WAN", P("tcp", "82.111.186.146", "10.10.20.100", 3389),
         ("allow", "inside", "82.111.186.146", "10.10.20.100", 3389)),
        ("WAN", P("tcp", "82.111.186.147", "10.10.20.100", 3389), ("deny",)),
        ("WAN", P("tcp", "10.10.60.7", "10.10.50.10", 5480),
         ("allow", "ASA-SERVERS", "10.10.60.7", "10.10.50.10", 5480)),   # vCenter_Ports from VPN pool
        ("WAN", P("tcp", "10.10.60.7", "10.10.50.10", 22), ("deny",)),
        ("WAN", P("icmp", "192.168.1.30", "10.10.60.9", itype=8), ("deny",)),  # WAN->WAN hairpin
        ("inside", P("tcp", "10.10.20.50", "8.8.8.8", 443),
         ("allow", "WAN", ("192.168.1.200", "192.168.1.210"), "8.8.8.8", 443)),  # dynamic NAT to range
        ("inside", P("tcp", "10.10.20.50", "10.10.60.5", 22),
         ("allow", "WAN", "10.10.20.50", "10.10.60.5", 22)),              # identity NAT to VPN pool
        ("inside", P("tcp", "10.10.20.5", "192.168.1.50", 80),
         ("allow", "ASA-SERVERS", "10.10.50.100", "10.10.50.5", 80)),     # twice NAT src+dst
        ("mail", P("tcp", "10.10.1.25", "8.8.8.8", 25),
         ("allow", "WAN", "192.168.1.11", "8.8.8.8", 25)),                # after-auto PAT
        ("mail", P("tcp", "10.10.1.25", "8.8.8.8", 80), ("deny",)),
        ("ASA-SERVERS", P("tcp", "10.10.50.7", "1.1.1.1", 443),
         ("allow", "WAN", "192.168.1.11", "1.1.1.1", 443)),
        ("ASA-SERVERS", P("tcp", "10.10.50.7", "10.10.20.9", 443),
         ("allow", "inside", "10.10.50.7", "10.10.20.9", 443)),           # ACL 'any eq https' (also inside!)
        ("ASA-SERVERS", P("tcp", "10.10.50.7", "10.10.20.9", 22), ("deny",)),
    ],
    "03_edge_cases.cfg": [
        ("outside", P("tcp", "8.8.8.8", "203.0.113.15", 443),
         ("allow", "servers", "8.8.8.8", "10.2.1.15", 443)),              # range static NAT
        ("outside", P("tcp", "8.8.8.8", "203.0.113.15", 8085),
         ("allow", "servers", "8.8.8.8", "10.2.1.15", 8085)),
        ("outside", P("tcp", "8.8.8.8", "203.0.113.15", 22), ("deny",)),
        ("outside", P("tcp", "8.8.8.8", "198.18.0.7", 22),
         ("allow", "servers", "8.8.8.8", "10.2.128.7", 22)),              # subnet static, neq telnet
        ("outside", P("tcp", "8.8.8.8", "198.18.0.7", 23), ("deny",)),
        ("outside", P("icmp", "8.8.8.8", "10.1.10.5", itype=8),
         ("allow", "users", "8.8.8.8", "10.1.10.5", None)),
        ("outside", P("icmp", "8.8.8.8", "10.1.10.5", itype=13), ("deny",)),
        ("outside", P("udp", "8.8.8.8", "10.2.0.9", 161), ("deny",)),    # inactive line
        ("outside", P("tcp", "8.8.8.8", "10.2.5.5", 22, sport=2000),
         ("allow", "servers", "8.8.8.8", "10.2.5.5", 22)),                # source-port service obj
        ("outside", P("tcp", "8.8.8.8", "10.2.5.5", 22, sport=1000), ("deny",)),
        ("users", P("tcp", "10.1.10.5", "8.8.8.8", 80),
         ("allow", "outside", ("203.0.113.100", "203.0.113.110"), "8.8.8.8", 80)),
        ("users", P("tcp", "10.1.10.5", "10.1.20.9", 5060), ("deny",)),
        ("users", P("tcp", "10.1.10.5", "10.1.20.9", 80),
         ("allow", "voice", "10.1.10.5", "10.1.20.9", 80)),                # same-security inter
        ("voice", P("udp", "10.1.20.9", "10.2.0.53", 53),
         ("allow", "servers", "10.1.20.9", "10.2.0.53", 53)),              # global ACL
        ("voice", P("tcp", "10.1.20.9", "10.2.0.10", 80), ("deny",)),     # global deny (no seclevel)
        ("voice", P("tcp", "10.1.20.9", "8.8.8.8", 80), ("deny",)),
        ("servers", P("tcp", "10.2.0.10", "8.8.8.8", 443), ("deny",)),
        # --- added after vendor-doc review ---
        ("outside", P("udp", "8.8.8.8", "10.2.0.88", 750),
         ("allow", "servers", "8.8.8.8", "10.2.0.88", 750)),             # ASA 'kerberos' literal = 750
        ("outside", P("udp", "8.8.8.8", "10.2.0.88", 88), ("deny",)),
        ("outside", P("tcp", "8.8.8.8", "203.0.113.77", 8080),
         ("allow", "servers", "8.8.8.8", "10.2.7.7", 80)),               # twice NAT 'service real mapped' (source ports)
        ("outside", P("tcp", "8.8.8.8", "203.0.113.77", 80), ("deny",)),
        ("servers", P("tcp", "10.2.1.12", "8.8.8.8", 443),
         ("allow", "outside", "203.0.113.12", "8.8.8.8", 443)),          # range static NAT: exact 1:1 outbound
        ("servers", P("tcp", "10.2.1.20", "8.8.8.8", 443),
         ("allow", "outside", "203.0.113.20", "8.8.8.8", 443)),
    ],
}


# Mismatches that correspond to a conversion note the tool already prints (documented limits).
KNOWN_LIMITS = {
    "03_edge_cases.cfg": [
        ("reverse direction of port-translating twice NAT (partner, sport=8022)",
         lambda ing, p: ing == "outside" and p["dst"] == 3405803831 and p["sport"] == 8022),
    ],
}

# ---------------------------------------------------------------------------------------------
# Samples generated from the Cisco Community (JP) "ネットワーク構成別の設定例・テンプレート" pages.
# Expected outcomes follow each document's stated intent (通信構成 tables, show nat / packet-tracer).
# ("ifaddr", nameif) = address of a DHCP/PPPoE interface (not known offline).
GOLDEN.update({
    "04_jp_inetfw_static.cfg": [
        ("inside", P("tcp", "192.168.0.10", "8.8.8.8", 80), ("allow", "outside", "172.16.0.1", "8.8.8.8", 80)),
        ("inside", P("tcp", "192.168.0.10", "8.8.8.8", 443), ("allow", "outside", "172.16.0.1", "8.8.8.8", 443)),
        ("inside", P("udp", "192.168.0.10", "8.8.8.8", 53), ("allow", "outside", "172.16.0.1", "8.8.8.8", 53)),
        ("inside", P("udp", "192.168.0.10", "8.8.8.8", 123), ("allow", "outside", "172.16.0.1", "8.8.8.8", 123)),
        ("inside", P("icmp", "192.168.0.10", "8.8.8.8", itype=8), ("allow", "outside", "172.16.0.1", "8.8.8.8", None)),
        ("inside", P("tcp", "192.168.0.10", "8.8.8.8", 25), ("deny",)),
        ("outside", P("tcp", "8.8.8.8", "192.168.0.10", 80), ("deny",)),
    ],
    "05_jp_inetfw_pppoe.cfg": [
        ("inside", P("tcp", "192.168.0.10", "8.8.8.8", 443), ("allow", "outside", ("ifaddr", "outside"), "8.8.8.8", 443)),
        ("inside", P("udp", "192.168.0.10", "8.8.8.8", 53), ("allow", "outside", ("ifaddr", "outside"), "8.8.8.8", 53)),
        ("inside", P("tcp", "192.168.0.10", "8.8.8.8", 25), ("deny",)),
        ("outside", P("tcp", "8.8.8.8", "192.168.0.10", 80), ("deny",)),
    ],
    "06_jp_inetfw_ha.cfg": [
        ("inside", P("tcp", "192.168.10.5", "8.8.8.8", 443), ("allow", "outside", "172.16.0.1", "8.8.8.8", 443)),
        ("inside", P("udp", "192.168.20.9", "8.8.8.8", 123), ("allow", "outside", "172.16.0.1", "8.8.8.8", 123)),
        ("inside", P("icmp", "192.168.90.1", "8.8.8.8", itype=8), ("allow", "outside", "172.16.0.1", "8.8.8.8", None)),
        ("inside", P("tcp", "192.168.30.5", "8.8.8.8", 443), ("deny",)),        # not in OBJG-TRUSTED
        ("inside", P("tcp", "192.168.10.5", "8.8.8.8", 22), ("deny",)),
        ("outside", P("tcp", "8.8.8.8", "192.168.10.5", 80), ("deny",)),
    ],
    "07_jp_nat_sections.cfg": [
        ("outside", P("tcp", "8.8.8.8", "1.0.0.1", 80), ("allow", "dmz", "8.8.8.8", "192.168.1.1", 80)),
        ("outside", P("tcp", "8.8.8.8", "1.0.0.1", 443), ("allow", "dmz", "8.8.8.8", "192.168.1.2", 443)),
        ("outside", P("tcp", "8.8.8.8", "1.0.0.1", 22), ("deny",)),
        ("dmz", P("tcp", "192.168.1.50", "8.8.8.8", 80), ("allow", "outside", "1.0.0.7", "8.8.8.8", 80)),
        ("dmz", P("tcp", "192.168.5.5", "8.8.8.8", 80), ("allow", "outside", "1.0.0.7", "8.8.8.8", 80)),   # after-auto
        ("dmz", P("tcp", "192.168.1.1", "8.8.8.8", 80), ("allow", "outside", "1.0.0.7", "8.8.8.8", 80)),   # sport!=80
    ],
    "08_jp_nat_patpool_line.cfg": [
        ("dmz", P("tcp", "192.168.1.1", "1.0.0.101", 80), ("allow", "outside", "1.0.0.2", "1.0.0.101", 80)),
        ("dmz", P("tcp", "192.168.1.1", "1.0.0.102", 80), ("allow", "outside", "1.0.0.3", "1.0.0.102", 80)),  # line 2
        ("dmz", P("tcp", "192.168.1.1", "1.0.0.150", 80), ("allow", "outside", "1.0.0.7", "1.0.0.150", 80)),
    ],
    "09_jp_nat_autosort.cfg": [
        ("dmz", P("tcp", "192.168.1.4", "1.0.0.101", 80, sport=1234), ("allow", "outside", "1.1.1.4", "1.0.0.101", 80)),
        ("dmz", P("tcp", "192.168.1.1", "1.0.0.101", 80), ("allow", "outside", "1.1.2.1", "1.0.0.101", 80)),
        ("inside", P("tcp", "10.1.1.5", "192.168.1.20", 80), ("allow", "dmz", "192.168.3.5", "192.168.1.20", 80)),
        ("outside", P("tcp", "1.0.0.101", "1.1.2.1", 80), ("deny",)),
    ],
    "10_jp_acl_scenarios.cfg": [
        ("outside", P("tcp", "8.8.8.8", "10.105.130.27", 80), ("allow", "dmz", "8.8.8.8", "172.30.0.10", 80)),
        ("outside", P("tcp", "8.8.8.8", "10.105.130.27", 443), ("allow", "dmz", "8.8.8.8", "172.30.0.10", 443)),
        ("outside", P("tcp", "8.8.8.8", "10.105.130.27", 22), ("deny",)),
        ("outside", P("tcp", "10.65.63.155", "10.105.130.27", 80),
         ("allow", "dmz", "10.65.63.155", "172.30.0.10", 80)),          # control-plane ACL must not filter transit
        ("inside", P("tcp", "10.10.10.3", "8.8.8.8", 80), ("deny",)),
        ("dmz", P("tcp", "172.30.0.10", "10.10.10.2", 80), ("deny",)),
    ],
    "11_jp_interfaces_showacl.cfg": [
        ("inside", P("tcp", "192.168.0.5", "8.8.8.8", 443), ("allow", "outside1", "10.10.0.254", "8.8.8.8", 443)),
        ("dmz", P("udp", "192.168.100.5", "8.8.8.8", 53), ("allow", "outside1", "10.10.0.254", "8.8.8.8", 53)),
        ("dmz", P("icmp", "192.168.100.5", "8.8.8.8", itype=8), ("allow", "outside1", "10.10.0.254", "8.8.8.8", None)),
        ("dmz", P("tcp", "192.168.100.5", "8.8.8.8", 22), ("deny",)),
        ("inside", P("tcp", "192.168.0.5", "192.168.100.5", 80), ("allow", "dmz", "192.168.0.5", "192.168.100.5", 80)),
    ],
})

# ---------------------------------------------------------------------------------------------
# Session timeouts (6th element = idle timeout in seconds of the allowed session).
GOLDEN.update({
    # Cisco TechNote 222075 (ja_jp): DNS idle timeout 37 min; 'show conn long' 2m0s before / 37m0s after
    "13_jp_dns_timeout.cfg": [
        ("MNG", P("udp", "10.10.10.30", "192.168.1.1", 53), ("allow", "OUT", "10.10.10.30", "192.168.1.1", 53, 2220)),
        # other UDP: ASA default udp 0:02:00 (the article's "before" value) - PAN default is 30s,
        # Forti 180s, so the converter must set it explicitly
        ("MNG", P("udp", "10.10.10.30", "192.168.1.1", 123), ("allow", "OUT", "10.10.10.30", "192.168.1.1", 123, 120)),
        # ACL is udp only -> TCP/53 keeps the default conn 1:00:00
        ("MNG", P("tcp", "10.10.10.30", "192.168.1.1", 53), ("allow", "OUT", "10.10.10.30", "192.168.1.1", 53, 3600)),
        # ICMP default 0:00:02 (PAN default 6s, Forti 60s)
        ("MNG", P("icmp", "10.10.10.30", "192.168.1.1", itype=8), ("allow", "OUT", "10.10.10.30", "192.168.1.1", None, 2)),
        ("OUT", P("udp", "192.168.1.1", "10.10.10.30", 53), ("deny",)),
    ],
    # per-port classes (FortiOS session-ttl port entries), never, <300 s, interface class without idle
    "15_ttl_port_classes.cfg": [
        ("inside", P("udp", "10.20.0.5", "8.8.8.8", 5060), ("allow", "outside", "203.0.113.10", "8.8.8.8", 5060, 3600)),
        ("inside", P("tcp", "10.20.0.5", "8.8.8.8", 8050), ("allow", "outside", "203.0.113.10", "8.8.8.8", 8050, 0)),
        ("inside", P("tcp", "10.20.0.5", "8.8.8.8", 22), ("allow", "outside", "203.0.113.10", "8.8.8.8", 22, 120)),
        ("inside", P("tcp", "10.20.0.5", "8.8.8.8", 3306), ("allow", "outside", "203.0.113.10", "8.8.8.8", 3306, 900)),
        # DCD-HOST (interface policy, no idle) is the matching connection-settings class -> global conn,
        # NOT the global SSH class
        ("inside", P("tcp", "10.20.0.10", "8.8.8.8", 22), ("allow", "outside", "203.0.113.10", "8.8.8.8", 22, 7200)),
        ("inside", P("tcp", "10.20.0.10", "8.8.8.8", 443), ("allow", "outside", "203.0.113.10", "8.8.8.8", 443, 7200)),
        ("inside", P("udp", "10.20.0.5", "8.8.8.8", 53), ("allow", "outside", "203.0.113.10", "8.8.8.8", 53, 180)),
        ("inside", P("icmp", "10.20.0.5", "8.8.8.8", itype=8), ("allow", "outside", "203.0.113.10", "8.8.8.8", None, 2)),
    ],
    # one keyword per line - half-closed itself is checked by the timer checks (not a packet property)
    "16_timeout_halfclosed.cfg": [
        ("inside", P("tcp", "10.30.0.5", "8.8.8.8", 443), ("allow", "outside", "203.0.113.20", "8.8.8.8", 443, 3600)),
        ("inside", P("udp", "10.30.0.5", "8.8.8.8", 53), ("allow", "outside", "203.0.113.20", "8.8.8.8", 53, 120)),
    ],
    # abbreviated keywords: co -> conn 9000s, ud -> udp 240s, ic -> icmp 5s (half -> half-closed 1500s)
    "17_timeout_abbrev.cfg": [
        ("inside", P("tcp", "10.30.0.5", "8.8.8.8", 443), ("allow", "outside", "203.0.113.20", "8.8.8.8", 443, 9000)),
        ("inside", P("udp", "10.30.0.5", "8.8.8.8", 53), ("allow", "outside", "203.0.113.20", "8.8.8.8", 53, 240)),
        ("inside", P("icmp", "10.30.0.5", "8.8.8.8", itype=8), ("allow", "outside", "203.0.113.20", "8.8.8.8", None, 5)),
    ],
    # inspected control connections use 'timeout sip' / 'timeout h225' instead of udp / conn
    "18_inspect_timers.cfg": [
        ("inside", P("udp", "10.40.0.5", "8.8.8.8", 5060), ("allow", "outside", "203.0.113.30", "8.8.8.8", 5060, 2700)),
        ("inside", P("tcp", "10.40.0.5", "8.8.8.8", 5060), ("allow", "outside", "203.0.113.30", "8.8.8.8", 5060, 2700)),
        ("inside", P("tcp", "10.40.0.5", "8.8.8.8", 1720), ("allow", "outside", "203.0.113.30", "8.8.8.8", 1720, 7200)),
        ("inside", P("tcp", "10.40.0.5", "8.8.8.8", 443), ("allow", "outside", "203.0.113.30", "8.8.8.8", 443, 3600)),
        ("inside", P("udp", "10.40.0.5", "8.8.8.8", 53), ("allow", "outside", "203.0.113.30", "8.8.8.8", 53, 120)),
        ("inside", P(132, "10.40.0.5", "8.8.8.8", 2905), ("allow", "outside", "203.0.113.30", "8.8.8.8", None, 180)),
    ],
    # conn 0 = never (FortiOS session-ttl default never), udp above the PAN-OS limit, sctp
    "19_timewait_dns_tcp.cfg": [
        ("inside", P("tcp", "10.50.0.5", "8.8.8.8", 443), ("allow", "outside", "203.0.113.40", "8.8.8.8", 443, 0)),
        ("inside", P("udp", "10.50.0.5", "8.8.8.8", 123), ("allow", "outside", "203.0.113.40", "8.8.8.8", 123, 1800000)),
        ("inside", P(132, "10.50.0.5", "8.8.8.8", 2905), ("allow", "outside", "203.0.113.40", "8.8.8.8", None, 300)),
    ],
    "12_timeouts_mpf.cfg": [
        # 10.1.1.0/27 leaving via outside -> class CONNS_TMO of the outside interface policy (2h)
        ("inside", P("tcp", "10.1.1.5", "8.8.8.8", 443), ("allow", "outside", "203.0.113.1", "8.8.8.8", 443, 7200)),
        # interface policy overrides the global policy -> still CONNS_TMO for RDP from the /27
        ("inside", P("tcp", "10.1.1.5", "8.8.8.8", 3389), ("allow", "outside", "203.0.113.1", "8.8.8.8", 3389, 7200)),
        # outside the /27: global timeout conn 1:30:00
        ("inside", P("tcp", "10.1.1.40", "8.8.8.8", 443), ("allow", "outside", "203.0.113.1", "8.8.8.8", 443, 5400)),
        # outside the /27, RDP: no class of the outside interface policy matches, so the global
        # policy is consulted (interface policy first, then global) -> RDP class 8h
        ("inside", P("tcp", "10.1.1.40", "8.8.8.8", 3389), ("allow", "outside", "203.0.113.1", "8.8.8.8", 3389, 28800)),
        # UDP: global timeout udp 0:05:00
        ("inside", P("udp", "10.1.1.40", "8.8.8.8", 53), ("allow", "outside", "203.0.113.1", "8.8.8.8", 53, 300)),
        ("outside", P("tcp", "8.8.8.8", "10.1.1.5", 22), ("deny",)),
    ],
})


# ALG expectations (key, proto, port, ALG applied?) - from the inspection policy of each sample
GOLDEN_ALG = {
    "14_inspect_policy.cfg": [
        ("ftp", 6, 21, True), ("ftp", 6, 2121, True),            # class FTP-2121 -> FortiOS extra ftp helper
        ("sip", 17, 5060, False), ("sip", 6, 5060, False),       # no inspect sip
        ("skinny", 6, 2000, True),                               # SCCP kept -> VoIP profile sip disable only
        ("tftp", 17, 69, True), ("rtsp", 6, 554, True),
        ("rtsp", 6, 7070, False),                                # FortiOS factory helper, not an ASA port
        ("pptp", 6, 1723, False), ("dcerpc", 6, 135, False),     # not in the ASA default policy
        ("h323", 6, 1720, True), ("ras", 17, 1718, True), ("ras", 17, 1719, True),
        ("rsh", 6, 514, True), ("rsh", 6, 512, False), ("dns", 17, 53, True),
    ],
    "13_jp_dns_timeout.cfg": [                                   # global_policy inspects dns + ftp only
        ("dns", 17, 53, True), ("ftp", 6, 21, True), ("sip", 17, 5060, False), ("skinny", 6, 2000, False),
        ("tftp", 17, 69, False), ("h323", 6, 1720, False),
    ],
    "19_timewait_dns_tcp.cfg": [                                 # DNS map with tcp-inspection -> TCP/53 too
        ("dns", 17, 53, True), ("dns", 6, 53, True), ("dcerpc", 6, 135, True), ("ftp", 6, 21, True),
        ("sip", 17, 5060, True),
    ],
    "01_cisco_dmz.cfg": [                                        # no policy in the input -> ASA factory policy
        ("sip", 17, 5060, True), ("ftp", 6, 21, True), ("pptp", 6, 1723, False), ("mgcp", 17, 2427, False),
    ],
}
