
import os
from scapy.all import rdpcap, PcapReader


def load_pcap(file_path, max_packets=500000):
    file_size = os.path.getsize(file_path) / (1024 * 1024)  # size in MB

    if file_size < 100:
        # for smaller files, just load everything at once
        packets = rdpcap(file_path, count=max_packets)
        return list(packets)
    else:
        # for bigger files, read one packet at a time to save memory
        packets = []
        reader = PcapReader(file_path)
        for i, pkt in enumerate(reader):
            if i >= max_packets:
                break
            packets.append(pkt)
        reader.close()
        return packets


def load_pcap_from_bytes(raw_bytes, max_packets=500000):
    import tempfile

    # write bytes to a temp file so scapy can read it
    tmp = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False)
    tmp.write(raw_bytes)
    tmp_path = tmp.name
    tmp.close()

    try:
        packets = load_pcap(tmp_path, max_packets)
    finally:
        os.unlink(tmp_path)  # clean up temp file

    return packets
