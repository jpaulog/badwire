# SPDX-License-Identifier: MIT OR Apache-2.0
"""Writes the committed seed corpus of the badwire-packet fuzz targets.

Run from crates/badwire-packet/fuzz (Python 3.9 or later):

    python -I gen_seeds.py seeds

It reuses the packet builders of ../tests/common/gen_vectors.py.
"""
import contextlib
import io
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tests", "common"))
with contextlib.redirect_stdout(io.StringIO()):
    import gen_vectors as v  # noqa: E402

out_root = sys.argv[1]
seeds = {t: {} for t in ["ip_packet", "ipv4", "ipv6", "tcp", "udp", "icmp", "dns"]}
P = v.vectors
A4, B4, A6, B6 = v.A4, v.B4, v.A6, v.B6

for name, data in P.items():
    seeds["ip_packet"][name.lower()] = data
    if data[0] >> 4 == 4:
        seeds["ipv4"][name.lower()] = data
    else:
        seeds["ipv6"][name.lower()] = data

# TCP segments with assorted options.
ts = bytes([1, 1, 8, 10]) + struct.pack("!II", 12345, 678)
sack = bytes([1, 1, 5, 18]) + struct.pack("!IIII", 1, 2, 3, 4)
for name, opts, flags in [
    ("syn_mss_ws_sackp", bytes.fromhex("020405b4" "01030308" "01010402"), 0x02),
    ("ack_timestamps", ts, 0x10),
    ("ack_sack", sack, 0x10),
    ("synack_nop_mss", bytes.fromhex("01020405" "b4010101"), 0x12),
    ("fin_ack_no_options", b"", 0x11),
    ("rst", b"", 0x04),
]:
    seg = v.tcp(1234, 80, 7, 9, flags, 100, opts, b"data", lambda n: v.pseudo4(A4, B4, 6, n))
    seeds["tcp"][name] = seg
    seeds["ip_packet"]["v4_tcp_" + name] = v.ipv4(A4, B4, 6, seg)
    seg6 = v.tcp(1234, 80, 7, 9, flags, 100, opts, b"data", lambda n: v.pseudo6(A6, B6, 6, n))
    seeds["ip_packet"]["v6_tcp_" + name] = v.ipv6(A6, B6, 6, seg6)

# UDP datagrams.
for name, payload in [("empty", b""), ("dns", v.dns_query(1, "example.org", 28)), ("odd", b"abc")]:
    seg = v.udp(5000, 53, payload, lambda n: v.pseudo4(A4, B4, 17, n))
    seeds["udp"][name] = seg
    seeds["udp"][name + "_v6"] = v.udp(5000, 53, payload, lambda n: v.pseudo6(A6, B6, 17, n))
    seeds["ip_packet"]["v4_udp_" + name] = v.ipv4(A4, B4, 17, seg)

# ICMP and ICMPv6 messages, errors quoting a packet included.
quoted4 = P["IPV4_UDP_DNS_QUERY"]
quoted6 = P["IPV6_TCP_PSH_ACK"]
icmp_msgs = {
    "echo": v.icmp4(8, 0, struct.pack("!HH", 1, 2), b"ping"),
    "port_unreachable": v.icmp4(3, 3, bytes(4), quoted4),
    "frag_needed": v.icmp4(3, 4, struct.pack("!HH", 0, 1400), quoted4[:28]),
    "time_exceeded": v.icmp4(11, 0, bytes(4), quoted4[:28]),
    "echo_reply_all_zero": v.icmp4(0, 0, bytes(4), bytes(4)),
}
for name, m in icmp_msgs.items():
    seeds["icmp"][name] = m
    seeds["ip_packet"]["v4_icmp_" + name] = v.ipv4(B4, A4, 1, m)
icmp6_msgs = {
    "echo6": v.icmp6(128, 0, struct.pack("!HH", 1, 2), b"ping", A6, B6),
    "ptb6": v.icmp6(2, 0, struct.pack("!I", 1280), quoted6, A6, B6),
    "unreachable6": v.icmp6(1, 4, bytes(4), quoted6, A6, B6),
}
for name, m in icmp6_msgs.items():
    seeds["icmp"][name] = m
    seeds["ip_packet"]["v6_icmp_" + name] = v.ipv6(A6, B6, 58, m)

# IPv6 extension chains: fragment (first and later), AH, routing type 4,
# ESP, no next header.
udp6 = v.udp(1, 2, b"x" * 16, lambda n: v.pseudo6(A6, B6, 17, n))
frag_first = bytes([17, 0]) + struct.pack("!HI", 0x0001, 99)
frag_later = bytes([17, 0]) + struct.pack("!HI", 0x0010, 99)
ah = bytes([17, 4]) + bytes(22)
srh = bytes([17, 2, 4, 1, 0, 0, 0, 0]) + v.v6("2001:db8::77")
for name, nh, chain in [
    ("frag_first", 44, frag_first + udp6),
    ("frag_later", 44, frag_later + b"y" * 16),
    ("ah", 51, ah + udp6),
    ("srh", 43, srh + udp6),
    ("esp", 50, b"\0\0\0\1" + b"z" * 20),
    ("no_next", 59, b""),
]:
    pkt = v.ipv6(A6, B6, nh, chain)
    seeds["ipv6"][name] = pkt
    seeds["ip_packet"]["v6_" + name] = pkt

# IPv4 fragments.
seg = v.tcp(1, 2, 3, 4, 0x18, 5, b"", b"q" * 40, lambda n: v.pseudo4(A4, B4, 6, n))
first = bytearray(v.ipv4(A4, B4, 6, seg, df=False))
first[6] = 0x20
seeds["ip_packet"]["v4_frag_first"] = bytes(first)
later = bytearray(v.ipv4(A4, B4, 6, b"r" * 24, df=False))
later[6:8] = struct.pack("!H", 0x0003)
seeds["ip_packet"]["v4_frag_later"] = bytes(later)
seeds["ipv4"]["frag_later"] = bytes(later)

# DNS messages.
def name(text):
    return b"".join(bytes([len(l)]) + l.encode() for l in text.split(".") if l) + b"\0"

hdr = lambda qid, flags, qd, an: struct.pack("!HHHHHH", qid, flags, qd, an, 0, 0)
resp = hdr(2, 0x8180, 1, 1) + name("example.com") + b"\0\1\0\1" + b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + bytes([1, 2, 3, 4])
dns_msgs = {
    "query_a": v.dns_query(0x1234, "www.example.com", 1),
    "query_https": v.dns_query(0x1234, "example.net", 65),
    "response_compressed": resp,
    "pointer_loop": hdr(3, 0, 1, 0) + b"\xc0\x0c",
    "forward_pointer": hdr(3, 0, 1, 0) + b"\xc0\x0e\0\0\1\0\1",
    "label_then_pointer": hdr(4, 0x8180, 1, 1) + name("a.example") + b"\0\1\0\1" + b"\x03www\xc0\x0c",
    "long_name": hdr(5, 0x0100, 1, 0) + name(".".join(["a" * 63] * 3 + ["b" * 61])) + b"\0\1\0\1",
    "reserved_label": hdr(6, 0, 1, 0) + b"\x40\0\0\1\0\1",
    "no_question": hdr(7, 0, 0, 0),
}
dns_msgs["tcp_framed"] = struct.pack("!H", len(dns_msgs["query_a"])) + dns_msgs["query_a"]
seeds["dns"].update(dns_msgs)

count = 0
for target, files in seeds.items():
    d = os.path.join(out_root, target)
    os.makedirs(d, exist_ok=True)
    for fname, data in files.items():
        with open(os.path.join(d, fname + ".bin"), "wb") as f:
            f.write(data)
        count += 1
print("wrote", count, "seeds")
