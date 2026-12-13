# SPDX-License-Identifier: MIT OR Apache-2.0
"""Independent packet vectors for the badwire-packet tests.

Checksums are computed here, in plain Python, not by the Rust code under
test. Regenerate tests/common/vectors.rs with (Python 3.9 or later):

    python -I tests/common/gen_vectors.py > tests/common/vectors.rs

then run `cargo fmt`. fuzz/gen_seeds.py imports this module.
"""
import socket
import struct
import sys


def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def v4(a):
    return socket.inet_pton(socket.AF_INET, a)


def v6(a):
    return socket.inet_pton(socket.AF_INET6, a)


def ipv4(src, dst, proto, payload, ttl=64, ident=0x1234, df=True, options=b"", tos=0):
    assert len(options) % 4 == 0, "IPv4 options must be padded to 4 bytes"
    ihl = 5 + len(options) // 4
    total = ihl * 4 + len(payload)
    flags = 0x4000 if df else 0
    h = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, tos, total, ident, flags, ttl, proto, 0, v4(src), v4(dst)) + options
    c = csum(h)
    h = h[:10] + struct.pack("!H", c) + h[12:]
    return h + payload


def ipv6(src, dst, nh, payload, hl=64, tc=0, fl=0):
    first = (6 << 28) | (tc << 20) | fl
    return struct.pack("!IHBB16s16s", first, len(payload), nh, hl, v6(src), v6(dst)) + payload


def pseudo4(src, dst, proto, length):
    return v4(src) + v4(dst) + struct.pack("!BBH", 0, proto, length)


def pseudo6(src, dst, nh, length):
    return v6(src) + v6(dst) + struct.pack("!IxxxB", length, nh)


def tcp(sport, dport, seq, ack, flags, win, options=b"", payload=b"", pseudo=None):
    off = 5 + len(options) // 4
    h = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, off << 4, flags, win, 0, 0) + options
    seg = h + payload
    c = csum(pseudo(len(seg)) + seg)
    return seg[:16] + struct.pack("!H", c) + seg[18:]


def udp(sport, dport, payload, pseudo):
    seg = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    c = csum(pseudo(len(seg)) + seg)
    if c == 0:
        c = 0xFFFF
    return seg[:6] + struct.pack("!H", c) + seg[8:]


def icmp4(t, code, rest, payload):
    m = struct.pack("!BBH", t, code, 0) + rest + payload
    c = csum(m)
    return m[:2] + struct.pack("!H", c) + m[4:]


def icmp6(t, code, rest, payload, src, dst):
    m = struct.pack("!BBH", t, code, 0) + rest + payload
    c = csum(pseudo6(src, dst, 58, len(m)) + m)
    return m[:2] + struct.pack("!H", c) + m[4:]


def dns_query(qid, name, qtype):
    q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


A4, B4 = "192.0.2.1", "198.51.100.2"
A6, B6, C6 = "2001:db8::1", "2001:db8::2", "2001:db8::99"

vectors = {}

syn_opts = bytes.fromhex("020405b4" "01030308" "01010402")
seg = tcp(49152, 80, 0x01020304, 0, 0x02, 65535, syn_opts, b"", lambda n: pseudo4(A4, B4, 6, n))
vectors["IPV4_TCP_SYN"] = ipv4(A4, B4, 6, seg, ttl=128)

seg = udp(53000, 53, dns_query(0xABCD, "example.com", 1), lambda n: pseudo4(A4, B4, 17, n))
vectors["IPV4_UDP_DNS_QUERY"] = ipv4(A4, B4, 17, seg)

vectors["IPV4_ICMP_ECHO"] = ipv4(A4, B4, 1, icmp4(8, 0, struct.pack("!HH", 1, 1), b"abcdefgh"))

seg = tcp(443, 50000, 1000, 2000, 0x18, 501, b"", b"hello", lambda n: pseudo6(A6, B6, 6, n))
vectors["IPV6_TCP_PSH_ACK"] = ipv6(A6, B6, 6, seg)

# Hop-by-hop (PadN) then destination options (Pad1 x2 + PadN) then UDP.
u = udp(5000, 6000, b"payload!", lambda n: pseudo6(A6, B6, 17, n))
dest = bytes([17, 0]) + bytes([0, 0]) + bytes([1, 2, 0, 0])
hbh = bytes([60, 0]) + bytes([1, 4, 0, 0, 0, 0])
vectors["IPV6_HBH_DEST_UDP"] = ipv6(A6, B6, 0, hbh + dest + u)

vectors["IPV6_ICMPV6_ECHO"] = ipv6(A6, B6, 58, icmp6(128, 0, struct.pack("!HH", 7, 9), b"ping", A6, B6))

# IPv6 routing header type 0 with one address left: pseudo-header uses C6.
u = udp(1111, 2222, b"routed", lambda n: pseudo6(A6, C6, 17, n))
rh = bytes([17, 2, 0, 1, 0, 0, 0, 0]) + v6(C6)
vectors["IPV6_ROUTING_UDP"] = ipv6(A6, B6, 43, rh + u)

# IPv4 with NOP + LSRR to 203.0.113.9 (pointer 4, one hop left): pseudo dst is final.
F4 = "203.0.113.9"
lsrr = bytes([1, 131, 7, 4]) + v4(F4)
u = udp(1234, 4321, b"srcroute", lambda n: pseudo4(A4, F4, 17, n))
vectors["IPV4_LSRR_UDP"] = ipv4(A4, B4, 17, u, options=lsrr)

# IPv4 with Record Route option (pointer 4, room for 2 addresses) + padding.
rr = bytes([7, 11, 4]) + bytes(8) + bytes([0])
u = udp(7, 7, b"rr", lambda n: pseudo4(A4, B4, 17, n))
vectors["IPV4_RR_UDP"] = ipv4(A4, B4, 17, u, options=rr, tos=0xB8)


# IPv6 Routing type 0 with two addresses and two segments left: the
# pseudo-header uses the last address.
D6 = "2001:db8::aa"
u = udp(1111, 2222, b"two-hops", lambda n: pseudo6(A6, D6, 17, n))
rh = bytes([17, 4, 0, 2, 0, 0, 0, 0]) + v6(C6) + v6(D6)
vectors["IPV6_ROUTING0_TWO_UDP"] = ipv6(A6, B6, 43, rh + u)

# Segment Routing Header (type 4): Segment List[0] is the final destination.
u = udp(1111, 2222, b"srv6", lambda n: pseudo6(A6, D6, 17, n))
srh = bytes([17, 4, 4, 1, 1, 0, 0, 0]) + v6(D6) + v6(C6)
vectors["IPV6_SRH_UDP"] = ipv6(A6, B6, 43, srh + u)

# Routing type 0 with no segments left: the Destination Address is final.
u = udp(1111, 2222, b"arrived", lambda n: pseudo6(A6, B6, 17, n))
rh = bytes([17, 2, 0, 0, 0, 0, 0, 0]) + v6(C6)
vectors["IPV6_ROUTING_DONE_UDP"] = ipv6(A6, B6, 43, rh + u)

# An unknown routing type (253, experimental) with segments left: the
# Destination Address is used.
u = udp(1111, 2222, b"unknown", lambda n: pseudo6(A6, B6, 17, n))
rh = bytes([17, 2, 253, 1, 0, 0, 0, 0]) + v6(C6)
vectors["IPV6_ROUTING_UNKNOWN_UDP"] = ipv6(A6, B6, 43, rh + u)

# IPv4 LSRR with two addresses, none used: the last one is final.
G4 = "203.0.113.77"
lsrr = bytes([1, 131, 11, 4]) + v4(F4) + v4(G4)
u = udp(1234, 4321, b"two", lambda n: pseudo4(A4, G4, 17, n))
vectors["IPV4_LSRR_TWO_UDP"] = ipv4(A4, B4, 17, u, options=lsrr)

# IPv4 SSRR with one address.
ssrr = bytes([1, 137, 7, 4]) + v4(F4)
u = udp(1234, 4321, b"strict", lambda n: pseudo4(A4, F4, 17, n))
vectors["IPV4_SSRR_UDP"] = ipv4(A4, B4, 17, u, options=ssrr)

# IPv4 LSRR whose route is used up (pointer past the length): the
# Destination Address is final.
lsrr = bytes([1, 131, 7, 8]) + v4(F4)
u = udp(1234, 4321, b"used up", lambda n: pseudo4(A4, B4, 17, n))
vectors["IPV4_LSRR_DONE_UDP"] = ipv4(A4, B4, 17, u, options=lsrr)

if __name__ == "__main__":
    out = sys.stdout
    out.write("// SPDX-License-Identifier: MIT OR Apache-2.0\n")
    out.write("//! Packets built by tests/common/gen_vectors.py, an independent Python\n")
    out.write("//! implementation (checksums included), so tests compare against values\n")
    out.write("//! not produced by the code under test. Do not edit; regenerate.\n\n")
    out.write('#![allow(dead_code, reason = "each test binary uses only some vectors")]\n\n')
    for name, data in vectors.items():
        out.write("pub const %s: &[u8] = &[\n" % name)
        for i in range(0, len(data), 16):
            out.write("    " + ", ".join("0x%02x" % b for b in data[i:i + 16]) + ",\n")
        out.write("];\n\n")
