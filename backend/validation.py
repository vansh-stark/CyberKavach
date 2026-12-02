import ipaddress
import math

def integer(value, name, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer from {minimum} to {maximum}")
    return value

def flow_input(data):
    allowed = {"srcIp", "dstIp", "srcPort", "dstPort", "proto", "len", "features"}
    if not isinstance(data, dict) or set(data) != allowed:
        raise ValueError("Required fields: " + ", ".join(sorted(allowed)))
    result = dict(data)
    for key in ("srcIp", "dstIp"):
        if not isinstance(data[key], str):
            raise ValueError(f"{key} must be an IP address")
        result[key] = str(ipaddress.ip_address(data[key]))
    for key in ("srcPort", "dstPort"):
        integer(data[key], key, 0, 65535)
    integer(data["len"], "len", 0, 10**12)
    if data["proto"] not in ("TCP", "UDP", "ICMP", "OTHER"):
        raise ValueError("proto must be TCP, UDP, ICMP or OTHER")
    if not isinstance(data["features"], dict) or len(data["features"]) > 256:
        raise ValueError("features must be an object with at most 256 entries")
    for key, value in data["features"].items():
        if len(key) > 100 or type(value) not in (int, float) or not math.isfinite(value):
            raise ValueError("features must contain finite numeric values")
    return result
