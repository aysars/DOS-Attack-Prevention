import os
import sys 
import time 
from collections import defaultdict
from scapy.all import sniff, IP 

THRESHOLD = 40

print(f"Threshold set to {THRESHOLD} packets per second")

def packet_callback(packet):
    src_ip = packet[IP].src
    packet_count[src_ip] += 1
    current_time = time.time() 
    time.interval = current_time -start_time[0]

    if time.interval > 1:
        for ip, count in packet_count.items():
            packet_rate = count / time.interval
            print(f"IP: {ip}, Packet Rate: {packet_rate} packets per second")
            if packet_rate > THRESHOLD and ip not in block_ips:
             print(f"DOS Attack Detected from {ip} with {packet_rate} packets per second")
             os.system(f"iptables -A INPUT -s {ip} -j DROP")
            block_ips.add(ip)


        packet_count.clear()
        start_time[0] = current_time

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("Please run as root")
        sys.exit(1)
        
    packet_count = defaultdict(int)
    start_time = [time.time()]
    block_ips = set()

    print("MONITORING NETWORK TRAFFIC FOR DOS ATTACKS...")
    sniff(filter="ip", prn=packet_callback)
    print("DOS ATTACK DETECTION SYSTEM TERMINATED")
    print("Network traffic monitoring stopped")
    print("Exiting...")
    sys.exit(0)
    
