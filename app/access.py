"""Zugriffsbeschränkung der Admin-Maske auf bestimmte Netze."""
import ipaddress
import logging
import re
import socket
import struct

import config

log = logging.getLogger("vpnhub")


def _parse(text):
    nets = []
    for part in re.split(r"[,\s;]+", text or ""):
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets


def docker_gateway():
    """Default-Gateway des Containers = Quelladresse bei Zugriff über einen auf dem Host
    veröffentlichten Port (SSH-Tunnel auf 127.0.0.1:47823 des Servers)."""
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                fields = line.split()
                if fields[1] == "00000000" and int(fields[3], 16) & 2:
                    return ipaddress.ip_address(socket.inet_ntoa(struct.pack("<L", int(fields[2], 16))))
    except (OSError, ValueError, IndexError):
        pass
    return None


ADMIN_NETS = _parse(config.ADMIN_ALLOWED_NETS)
RESTRICTED = bool(ADMIN_NETS)
GATEWAY = docker_gateway()
ALWAYS = [ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128")]
if GATEWAY:
    ALWAYS.append(ipaddress.ip_network(f"{GATEWAY}/32"))

if RESTRICTED:
    log.info("Admin-Maske nur erreichbar aus: %s (+ Loopback, Docker-Gateway %s)",
             ", ".join(map(str, ADMIN_NETS)), GATEWAY)
else:
    log.warning("ADMIN_ALLOWED_NETS nicht gesetzt – Admin-Maske ist von überall erreichbar (nur Passwortschutz)")


def allowed(remote_addr: str) -> bool:
    try:
        ip = ipaddress.ip_address((remote_addr or "").split("%")[0])
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    if any(ip in n for n in ALWAYS):
        return True
    if not RESTRICTED:
        return True
    return any(ip in n for n in ADMIN_NETS)


def protected_nets():
    """Netze, die kein Client als LAN eintragen darf (sonst könnte er Admin-Adressen vortäuschen)."""
    nets = list(ADMIN_NETS)
    if GATEWAY:
        nets.append(ipaddress.ip_network(f"{GATEWAY}/32"))
    return nets
