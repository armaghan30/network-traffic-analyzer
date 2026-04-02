"""
generate_pcap.py - Creates a sample PCAP file with simulated attack traffic

This generates a pcap containing:
- Normal web browsing / DNS traffic (background noise)
- SYN flood attack
- Port scan
- ARP spoofing
- DNS exfiltration (data hidden in DNS queries)
- C2 beaconing (periodic DNS callbacks)

Run with: python -m scripts.generate_pcap
"""

import os
import random
import string
from scapy.all import Ether, ARP, IP, TCP, UDP, DNS, DNSQR, RandShort, wrpcap

# IPs for our simulated network
ATTACKER = "10.0.0.50"
VICTIM = "10.0.0.100"
DNS_SERVER = "10.0.0.1"
GATEWAY = "10.0.0.1"
NORMAL_HOSTS = [f"10.0.0.{i}" for i in range(10, 30)]

BASE_TIME = 1700000000.0  # fixed start time for reproducibility


def random_string(n):
    """Generate a random string of lowercase letters and digits."""
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def make_normal_traffic(start_time, count=200):
    """Generate normal-looking HTTP and DNS traffic."""
    packets = []
    t = start_time

    for i in range(count):
        src = random.choice(NORMAL_HOSTS)
        t += random.uniform(0.01, 0.5)

        if i % 3 == 0:
            # normal DNS lookup
            domain = random.choice(["google.com", "github.com", "example.com", "cdn.cloudflare.com"])
            pkt = IP(src=src, dst=DNS_SERVER) / UDP(sport=RandShort(), dport=53) / DNS(rd=1, qd=DNSQR(qname=domain))
            pkt.time = t
            packets.append(pkt)
        else:
            # TCP connection to a web server
            dst = random.choice(["93.184.216.34", "140.82.114.3"])
            dport = random.choice([80, 443])

            syn = IP(src=src, dst=dst) / TCP(sport=RandShort(), dport=dport, flags="S")
            syn.time = t
            packets.append(syn)

            syn_ack = IP(src=dst, dst=src) / TCP(sport=dport, dport=syn[TCP].sport, flags="SA")
            syn_ack.time = t + 0.01
            packets.append(syn_ack)

    return packets


def make_syn_flood(start_time, count=300):
    """Simulate a SYN flood - tons of SYN packets from attacker to victim."""
    packets = []
    t = start_time

    for _ in range(count):
        t += random.uniform(0.001, 0.05)  # very fast
        pkt = IP(src=ATTACKER, dst=VICTIM) / TCP(sport=RandShort(), dport=random.randint(1, 65535), flags="S")
        pkt.time = t
        packets.append(pkt)

    return packets


def make_port_scan(start_time):
    """Simulate a port scan - try every port from 1 to 1024."""
    packets = []
    t = start_time

    for port in range(1, 1025):
        t += random.uniform(0.005, 0.02)
        pkt = IP(src=ATTACKER, dst=VICTIM) / TCP(sport=RandShort(), dport=port, flags="S")
        pkt.time = t
        packets.append(pkt)

    return packets


def make_arp_spoof(start_time, count=20):
    """Simulate ARP spoofing - two different MACs claim the gateway IP."""
    packets = []
    t = start_time
    real_mac = "aa:bb:cc:dd:ee:01"
    fake_mac = "aa:bb:cc:dd:ee:99"

    for i in range(count):
        t += random.uniform(0.5, 2.0)
        mac = fake_mac if i % 2 == 0 else real_mac
        pkt = Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2,  # ARP reply
            hwsrc=mac, psrc=GATEWAY,
            hwdst="ff:ff:ff:ff:ff:ff", pdst=VICTIM
        )
        pkt.time = t
        packets.append(pkt)

    return packets


def make_dns_exfiltration(start_time, count=30):
    """Simulate DNS exfiltration - encode random data as long subdomains."""
    packets = []
    t = start_time

    for _ in range(count):
        t += random.uniform(0.1, 1.0)
        # create a suspiciously long, random subdomain
        label1 = random_string(random.randint(20, 40))
        label2 = random_string(random.randint(15, 30))
        domain = f"{label1}.{label2}.exfil.evil.com"

        pkt = IP(src=ATTACKER, dst=DNS_SERVER) / UDP(sport=RandShort(), dport=53) / DNS(rd=1, qd=DNSQR(qname=domain))
        pkt.time = t
        packets.append(pkt)

    return packets


def make_beaconing(start_time, count=50, interval=30.0):
    """Simulate C2 beaconing - regular DNS queries to a malicious domain."""
    packets = []
    t = start_time
    c2_domain = "update.malware-c2.com"

    for _ in range(count):
        # add tiny jitter but keep it very regular
        jitter = random.uniform(-0.5, 0.5)
        t += interval + jitter

        pkt = IP(src=ATTACKER, dst=DNS_SERVER) / UDP(sport=RandShort(), dport=53) / DNS(rd=1, qd=DNSQR(qname=c2_domain))
        pkt.time = t
        packets.append(pkt)

    return packets


def main():
    """Build the sample PCAP with all attack types mixed in."""
    random.seed(42)  # for reproducibility

    all_packets = []
    t = BASE_TIME

    print("Generating normal traffic...")
    all_packets.extend(make_normal_traffic(t, count=200))

    print("Generating SYN flood...")
    all_packets.extend(make_syn_flood(t + 100, count=300))

    print("Generating port scan...")
    all_packets.extend(make_port_scan(t + 130))

    print("Generating ARP spoofing...")
    all_packets.extend(make_arp_spoof(t + 50, count=20))

    print("Generating DNS exfiltration...")
    all_packets.extend(make_dns_exfiltration(t + 170, count=30))

    print("Generating C2 beaconing...")
    all_packets.extend(make_beaconing(t, count=50, interval=30.0))

    # sort everything by time
    all_packets.sort(key=lambda p: float(p.time))

    # save to file
    output = "data/sample.pcap"
    os.makedirs("data", exist_ok=True)
    wrpcap(output, all_packets)
    print(f"\nDone! Generated {len(all_packets)} packets -> {output}")


if __name__ == "__main__":
    main()
