"""Lecture 10: authenticated HTTPS client, verifies CA and hostname."""
import argparse
import json
import ssl
from pathlib import Path
from urllib.request import Request, build_opener, HTTPSHandler, ProxyHandler, HTTPRedirectHandler
from security import token_from_env, validate_event


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(port, ca, token, path, event=None):
    ctx = ssl.create_default_context(cafile=str(ca))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=ctx), NoRedirect())
    body = None if event is None else json.dumps(event).encode('utf-8')
    req = Request(f'https://127.0.0.1:{port}{path}', data=body,
                  headers={'Authorization': 'Bearer '+token, 'Content-Type': 'application/json'})
    with opener.open(req, timeout=4) as response:
        return response.status, json.load(response)


def send_event(port, ca, token, event):
    validate_event(event)
    return request(port, ca, token, '/api/events', event)


def check_connection(port, ca, token):
    # A real HTTPS health request to our own service, not a fabricated packet.
    request(port, ca, token, '/health')
    return send_event(port, ca, token, {'source_ip':'127.0.0.1','event_type':'TCP_OK',
                                       'details':'Local HTTPS health check succeeded; certificate verified'})


def packet_event(packet):
    # Optional Scapy: extract only loopback IP addresses, protocol and length.
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from security import validate_ip
    ip = packet.getlayer(IP) or packet.getlayer(IPv6)
    if ip is None:
        return None
    try:
        source, dest = validate_ip(ip.src), validate_ip(ip.dst)
    except ValueError:
        return None
    proto = 'TCP' if packet.haslayer(TCP) else 'UDP' if packet.haslayer(UDP) else 'IP'
    return {'source_ip':source,'event_type':'PACKET_META','details':f'{proto} to {dest}; {len(ip)} bytes'}


def read_local_capture(filename, port, ca, token):
    # Offline, bounded, own loopback PCAP only. No payload is stored or transmitted.
    from scapy.utils import PcapReader
    count = 0
    with PcapReader(filename) as reader:
        for i, packet in enumerate(reader):
            if i >= 100:
                break
            event = packet_event(packet)
            if event:
                send_event(port, ca, token, event)
                count += 1
    return count


def capture_loopback(port, ca, token):
    """Optional, bounded local capture. Only metadata is submitted after capture ends."""
    from scapy.all import conf, sniff
    events = []
    def collect(packet):
        event = packet_event(packet)
        if event is not None:
            events.append(event)
    sniff(iface=conf.loopback_name, filter='ip or ip6', store=False,
          prn=collect, timeout=3, count=100)
    for event in events:
        send_event(port, ca, token, event)
    return len(events)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--port', type=int, default=8443)
    p.add_argument('--ca', type=Path, default=Path('certs/ca.pem'))
    p.add_argument('--pcap', help='optional: your own loopback capture; metadata only, max 100 packets')
    p.add_argument('--capture-loopback', action='store_true', help='optional Scapy capture on this computer only')
    args = p.parse_args()
    try:
        token = token_from_env()
        if args.capture_loopback:
            print('Events submitted:', capture_loopback(args.port,args.ca,token))
        elif args.pcap:
            print('Events submitted:', read_local_capture(args.pcap,args.port,args.ca,token))
        else:
            print(check_connection(args.port,args.ca,token))
    except Exception:
        print('Monitoring failed. Check local collector, certificate, token and optional dependencies.')
        raise SystemExit(1)
