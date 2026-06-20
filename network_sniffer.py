#!/usr/bin/env python3

"""Simple network packet sniffer using Scapy or Linux raw sockets."""

import argparse
import socket
import struct
import sys
from datetime import datetime

PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}


def hex_ascii_preview(data: bytes, limit: int = 64) -> str:
    if not data:
        return "(no payload)"

    chunk = data[:limit]
    hex_part = " ".join(f"{b:02x}" for b in chunk)
    ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    suffix = " ..." if len(data) > limit else ""

    return f"{hex_part}{suffix}  |  {ascii_part}{suffix}"


def banner(title: str):
    print(f"\n{'=' * 70}\n{title}\n{'=' * 70}")


def run_scapy(interface, count, bpf_filter):
    try:
        from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
    except ImportError:
        print("Scapy is not installed. Run: pip install scapy")
        sys.exit(1)

    packet_counter = {"n": 0}

    def handle_packet(pkt):
        packet_counter["n"] += 1
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]

        if IP in pkt:
            ip_layer = pkt[IP]
            proto_name = PROTO_NAMES.get(ip_layer.proto, str(ip_layer.proto))

            src_port = dst_port = None
            extra = ""

            if TCP in pkt:
                src_port, dst_port = pkt[TCP].sport, pkt[TCP].dport
                extra = f"flags={pkt[TCP].sprintf('%TCP.flags%')}"
            elif UDP in pkt:
                src_port, dst_port = pkt[UDP].sport, pkt[UDP].dport
            elif ICMP in pkt:
                extra = f"type={pkt[ICMP].type} code={pkt[ICMP].code}"

            print(
                f"[{ts}] #{packet_counter['n']:<5} {proto_name:<5} "
                f"{ip_layer.src}:{src_port or '-'} -> "
                f"{ip_layer.dst}:{dst_port or '-'} "
                f"len={len(pkt)} {extra}"
            )

            if Raw in pkt:
                print(
                    f"        payload: "
                    f"{hex_ascii_preview(bytes(pkt[Raw].load))}"
                )
        else:
            print(f"[{ts}] #{packet_counter['n']:<5} {pkt.summary()}")

    banner(
        f"Sniffing on {interface or 'default interface'} "
        f"(filter: {bpf_filter or 'none'})"
    )

    try:
        sniff(
            iface=interface,
            count=count or 0,
            filter=bpf_filter,
            prn=handle_packet,
            store=False,
        )
    except PermissionError:
        print("Permission denied. Run with administrator privileges.")
    except KeyboardInterrupt:
        pass

    print(f"\nCaptured packets: {packet_counter['n']}")


def run_raw_socket(count):
    if not sys.platform.startswith("linux"):
        print("Raw socket mode is supported only on Linux.")
        sys.exit(1)

    try:
        sock = socket.socket(
            socket.AF_PACKET,
            socket.SOCK_RAW,
            socket.ntohs(0x0003),
        )
    except PermissionError:
        print("Permission denied. Run with sudo.")
        sys.exit(1)

    banner("Sniffing with raw sockets")
    seen = 0

    try:
        while count == 0 or seen < count:
            raw_data, _ = sock.recvfrom(65535)
            seen += 1

            ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
            eth_proto = struct.unpack("!H", raw_data[12:14])[0]
            payload = raw_data[14:]

            if eth_proto != 0x0800:
                print(
                    f"[{ts}] #{seen:<5} "
                    f"Non-IPv4 frame len={len(raw_data)}"
                )
                continue

            ihl = (payload[0] & 0x0F) * 4
            proto_num = payload[9]

            src_ip = socket.inet_ntoa(payload[12:16])
            dst_ip = socket.inet_ntoa(payload[16:20])

            proto_name = PROTO_NAMES.get(proto_num, str(proto_num))

            transport = payload[ihl:]
            src_port = dst_port = None
            extra = ""

            if proto_num == 6 and len(transport) >= 14:
                src_port, dst_port = struct.unpack("!HH", transport[:4])

                flags = transport[13]
                names = []

                for bit, name in (
                    (0x01, "FIN"),
                    (0x02, "SYN"),
                    (0x04, "RST"),
                    (0x08, "PSH"),
                    (0x10, "ACK"),
                    (0x20, "URG"),
                ):
                    if flags & bit:
                        names.append(name)

                extra = f"flags={','.join(names) or '-'}"

                tcp_len = ((transport[12] >> 4) & 0x0F) * 4
                data = transport[tcp_len:]

            elif proto_num == 17 and len(transport) >= 8:
                src_port, dst_port = struct.unpack("!HH", transport[:4])
                data = transport[8:]

            elif proto_num == 1:
                extra = f"type={transport[0]} code={transport[1]}"
                data = transport[4:]

            else:
                data = transport

            print(
                f"[{ts}] #{seen:<5} {proto_name:<5} "
                f"{src_ip}:{src_port or '-'} -> "
                f"{dst_ip}:{dst_port or '-'} "
                f"len={len(raw_data)} {extra}"
            )

            if data:
                print(f"        payload: {hex_ascii_preview(data)}")

    except KeyboardInterrupt:
        pass
    finally:
        sock.close()
        print(f"\nCaptured packets: {seen}")


def main():
    parser = argparse.ArgumentParser(
        description="Simple network packet sniffer"
    )

    parser.add_argument("-i", "--interface")
    parser.add_argument("-c", "--count", type=int, default=0)
    parser.add_argument("-f", "--filter")
    parser.add_argument(
        "--raw",
        action="store_true",
        help="Use Linux raw socket mode",
    )

    args = parser.parse_args()

    if args.raw:
        run_raw_socket(args.count)
    else:
        run_scapy(args.interface, args.count, args.filter)


if __name__ == "__main__":
    main()