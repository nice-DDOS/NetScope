"""Lecture 12: trust boundary validation and secret handling."""
import ipaddress
import os
import re

EVENT_TYPES = ('TCP_OK', 'TCP_FAIL', 'PACKET_META', 'AUTH_REJECT', 'INPUT_REJECT', 'AUTH_ALERT', 'SERVER_ERROR')
AGENT_TYPES = EVENT_TYPES[:3]
MAX_BODY = 4096


def token_from_env():
    token = os.environ.get('NETSCOPE_TOKEN', '')
    if not re.fullmatch(r'[A-Za-z0-9_-]{24,128}', token):
        raise ValueError('Set NETSCOPE_TOKEN to a random 24–128 character URL-safe value.')
    return token


def validate_ip(value):
    if not isinstance(value, str) or len(value) > 45:
        raise ValueError('invalid IP')
    ip = ipaddress.ip_address(value)
    if not ip.is_loopback or '%' in value:
        raise ValueError('only loopback addresses are allowed in this lab')
    return str(ip)


def validate_event(data):
    if not isinstance(data, dict) or set(data) != {'source_ip', 'event_type', 'details'}:
        raise ValueError('invalid event fields')
    source = validate_ip(data['source_ip'])
    kind = data['event_type']
    if not isinstance(kind, str) or kind not in AGENT_TYPES:
        raise ValueError('invalid event type')
    details = data['details']
    if not isinstance(details, str) or not 1 <= len(details) <= 200 or not details.isprintable():
        raise ValueError('invalid details')
    return source, kind, details
