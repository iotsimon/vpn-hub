"""OpenVPN-Hubs: Konfiguration schreiben, Prozesse starten/überwachen, Status lesen."""
import ipaddress
import logging
import os
import re
import shutil
import socket
import subprocess
import threading
import time

import config
import db
import pki

log = logging.getLogger("vpnhub")

_procs: dict[int, subprocess.Popen] = {}
_last_start: dict[int, float] = {}
_lock = threading.RLock()

DATA_CIPHERS = "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")


# ---------------------------------------------------------------- Hilfsfunktionen

def hub_dir(hub_id) -> str:
    return os.path.join(config.DATA_DIR, "hubs", str(hub_id))


def _read(path):
    with open(path) as f:
        return f.read()


def _write(path, content, mode=0o644) -> bool:
    """Schreibt nur, wenn sich der Inhalt geändert hat. Gibt True zurück, wenn geändert."""
    if os.path.exists(path) and _read(path) == content:
        return False
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(content)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    return True


def network(hub) -> ipaddress.IPv4Network:
    return ipaddress.ip_network(hub["subnet"])


def server_ip(hub) -> str:
    return str(next(network(hub).hosts()))


def parse_lans(text: str) -> list:
    nets = []
    for part in re.split(r"[,\s;]+", (text or "").strip()):
        if not part:
            continue
        try:
            n = ipaddress.ip_network(part, strict=False)
        except ValueError:
            raise ValueError(f"„{part}“ ist kein gültiges Netz (Beispiel: 192.168.10.0/24)")
        if n.version != 4:
            raise ValueError(f"„{part}“: nur IPv4 wird unterstützt")
        nets.append(n)
    return nets


def lans_of(client) -> list:
    return parse_lans(client["lan_subnets"])


def cn_of(client) -> str:
    return client["name"]


# ---------------------------------------------------------------- PKI / Hub anlegen

def init_hub(hub):
    d = hub_dir(hub["id"])
    os.makedirs(os.path.join(d, "ccd"), exist_ok=True)
    os.chmod(d, 0o755)
    ca_key, ca_cert = pki.create_ca(f"VPN-Hub {hub['id']} CA")
    srv_key, srv_cert = pki.issue(ca_key, ca_cert, f"hub{hub['id']}-server", server=True)
    _write(os.path.join(d, "ca.crt"), pki.cert_pem(ca_cert))
    _write(os.path.join(d, "ca.key"), pki.key_pem(ca_key), 0o600)
    _write(os.path.join(d, "server.crt"), pki.cert_pem(srv_cert))
    _write(os.path.join(d, "server.key"), pki.key_pem(srv_key), 0o600)
    _write(os.path.join(d, "tc.key"), pki.tls_crypt_key(), 0o600)
    _write(os.path.join(d, "crl.pem"), pki.build_crl(ca_key, ca_cert, []))


def _ca(hub_id):
    d = hub_dir(hub_id)
    return pki.load_key(_read(os.path.join(d, "ca.key"))), pki.load_cert(_read(os.path.join(d, "ca.crt")))


def issue_client(hub_id, name):
    ca_key, ca_cert = _ca(hub_id)
    key, cert = pki.issue(ca_key, ca_cert, name, server=False)
    return format(cert.serial_number, "x"), pki.cert_pem(cert), pki.key_pem(key)


def rebuild_crl(hub_id):
    ca_key, ca_cert = _ca(hub_id)
    serials = [c["serial"] for c in db.clients(hub_id, include_revoked=True) if c["revoked"]]
    _write(os.path.join(hub_dir(hub_id), "crl.pem"), pki.build_crl(ca_key, ca_cert, serials))


def next_free_ip(hub) -> str:
    used = {c["ip"] for c in db.clients(hub["id"])}
    used.add(server_ip(hub))
    for ip in network(hub).hosts():
        if str(ip) not in used:
            return str(ip)
    raise ValueError("Im Hub-Subnetz ist keine IP-Adresse mehr frei")


def next_free_port():
    used = {h["port"] for h in db.hubs()}
    for p in range(config.PORT_START, config.PORT_START + config.PORT_COUNT):
        if p not in used:
            return p
    raise ValueError(
        f"Alle {config.PORT_COUNT} UDP-Ports ({config.PORT_START}–{config.PORT_START + config.PORT_COUNT - 1}) "
        "sind belegt. VPN_PORT_COUNT erhöhen und den Portbereich in docker-compose.yml erweitern."
    )


def suggest_subnet() -> str:
    taken = [network(h) for h in db.hubs()]
    for i in range(8, 255):
        cand = ipaddress.ip_network(f"10.{i}.0.0/24")
        if not any(cand.overlaps(t) for t in taken):
            return str(cand)
    return "10.200.0.0/24"


# ---------------------------------------------------------------- Konfiguration

def render_server_conf(hub) -> str:
    net = network(hub)
    lines = [
        f"# VPN-Hub {hub['id']}: {hub['name']} (automatisch erzeugt, nicht von Hand ändern)",
        f"port {hub['port']}",
        "proto udp",
        f"dev tun{hub['id']}",
        "dev-type tun",
        "mode server",
        "tls-server",
        "topology subnet",
        f"ifconfig {server_ip(hub)} {net.netmask}",
        'push "topology subnet"',
        f'push "route-gateway {server_ip(hub)}"',
        "ca ca.crt",
        "cert server.crt",
        "key server.key",
        "dh none",
        "tls-crypt tc.key",
        "crl-verify crl.pem",
        "tls-version-min 1.2",
        f"data-ciphers {DATA_CIPHERS}",
        "data-ciphers-fallback AES-256-CBC",
        "client-config-dir ccd",
        "ccd-exclusive",
        "keepalive 10 60",
        # TCP-Segmente klein halten: Mobilfunk + VPN-Overhead vertragen keine 1500-Byte-Pakete
        f"mssfix {config.MSSFIX}",
        "persist-key",
        "persist-tun",
        "explicit-exit-notify 1",
        "status status.log 10",
        "status-version 2",
        "management mgmt.sock unix",
        "log-append openvpn.log",
        "verb 3",
    ]
    if hub["client_to_client"]:
        lines.append("client-to-client")
    return "\n".join(lines) + "\n"


def render_ccd(hub, client, all_clients) -> str:
    net = network(hub)
    lines = [f"ifconfig-push {client['ip']} {net.netmask}"]
    for lan in lans_of(client):
        lines.append(f"iroute {lan.network_address} {lan.netmask}")
    if hub["client_to_client"]:
        for other in all_clients:
            if other["id"] == client["id"]:
                continue
            for lan in lans_of(other):
                lines.append(f'push "route {lan.network_address} {lan.netmask}"')
    return "\n".join(lines) + "\n"


def write_config(hub_id) -> bool:
    """Schreibt server.conf und ccd/*. Gibt True zurück, wenn server.conf geändert wurde."""
    hub = db.hub(hub_id)
    d = hub_dir(hub_id)
    clients = db.clients(hub_id)
    changed = _write(os.path.join(d, "server.conf"), render_server_conf(hub))
    ccd = os.path.join(d, "ccd")
    os.makedirs(ccd, exist_ok=True)
    wanted = set()
    for c in clients:
        wanted.add(cn_of(c))
        _write(os.path.join(ccd, cn_of(c)), render_ccd(hub, c, clients))
    for f in os.listdir(ccd):
        if f not in wanted:
            os.remove(os.path.join(ccd, f))
    return changed


def render_client_ovpn(hub, client, host) -> str:
    d = hub_dir(hub["id"])
    return f"""# VPN-Hub „{hub['name']}“ – Client {client['name']} ({client['ip']})
client
dev tun
proto udp
remote {host} {hub['port']}
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
verify-x509-name hub{hub['id']}-server name
data-ciphers {DATA_CIPHERS}
cipher AES-256-GCM
auth SHA256
keepalive 10 60
verb 3
<ca>
{_read(os.path.join(d, 'ca.crt')).strip()}
</ca>
<cert>
{client['cert_pem'].strip()}
</cert>
<key>
{client['key_pem'].strip()}
</key>
<tls-crypt>
{_read(os.path.join(d, 'tc.key')).strip()}
</tls-crypt>
"""


# ---------------------------------------------------------------- Prozesse

def is_running(hub_id) -> bool:
    p = _procs.get(hub_id)
    return p is not None and p.poll() is None


def start(hub_id):
    with _lock:
        if is_running(hub_id):
            return
        d = hub_dir(hub_id)
        try:
            os.remove(os.path.join(d, "mgmt.sock"))
        except FileNotFoundError:
            pass
        logfile = os.path.join(d, "openvpn.log")
        if os.path.exists(logfile) and os.path.getsize(logfile) > 5 * 1024 * 1024:
            os.replace(logfile, logfile + ".1")
        log.info("Starte Hub %s", hub_id)
        _last_start[hub_id] = time.time()
        try:
            _procs[hub_id] = subprocess.Popen(
                [config.OPENVPN_BIN, "--cd", d, "--config", "server.conf"],
                stdout=subprocess.DEVNULL,
                stderr=open(os.path.join(d, "openvpn.log"), "a"),
            )
        except FileNotFoundError:
            log.error("OpenVPN-Binary '%s' nicht gefunden", config.OPENVPN_BIN)


def stop(hub_id):
    with _lock:
        p = _procs.pop(hub_id, None)
        if p and p.poll() is None:
            log.info("Stoppe Hub %s", hub_id)
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()


def apply(hub_id, force_restart=False):
    """Konfiguration schreiben und Prozess passend starten/stoppen/neu starten."""
    with _lock:
        hub = db.hub(hub_id)
        changed = write_config(hub_id)
        if not hub["enabled"]:
            stop(hub_id)
        elif changed or force_restart or not is_running(hub_id):
            stop(hub_id)
            start(hub_id)


def delete_hub(hub_id):
    stop(hub_id)
    shutil.rmtree(hub_dir(hub_id), ignore_errors=True)


def stop_all():
    for hub_id in list(_procs):
        stop(hub_id)


def supervisor():
    """Startet abgestürzte Hubs neu (mit 15 s Wartezeit zwischen Versuchen)."""
    while True:
        try:
            for hub in db.hubs():
                if hub["enabled"] and not is_running(hub["id"]):
                    if time.time() - _last_start.get(hub["id"], 0) > 15:
                        log.warning("Hub %s läuft nicht – Neustart", hub["id"])
                        apply(hub["id"])
        except Exception:
            log.exception("Supervisor-Fehler")
        time.sleep(5)


def setup_firewall():
    """Weiterleitung im Container sperren: Clients erreichen sich nur über OpenVPN-intern
    (client-to-client). Ist der Schalter aus, bleiben sie dadurch zuverlässig isoliert."""
    try:
        subprocess.run(["iptables", "-P", "FORWARD", "DROP"], check=True, capture_output=True)
        log.info("iptables: FORWARD-Policy auf DROP gesetzt")
    except Exception as e:  # noqa: BLE001
        log.warning("iptables nicht verfügbar (%s) – Isolation hängt dann an ip_forward", e)
        return
    # Zweite Schutzschicht: Web-UI aus den VPN-Tunneln nur aus den Admin-Netzen
    import access
    port = str(config.LISTEN_PORT)
    cmds = [["-N", "VPNHUB_IN"], ["-F", "VPNHUB_IN"]]
    if access.RESTRICTED:
        for net in access.ADMIN_NETS:
            if net.version == 4:
                cmds.append(["-A", "VPNHUB_IN", "-s", str(net), "-p", "tcp", "--dport", port, "-j", "ACCEPT"])
        cmds.append(["-A", "VPNHUB_IN", "-p", "tcp", "--dport", port, "-j", "DROP"])
    for c in cmds:
        subprocess.run(["iptables", *c], capture_output=True)
    if subprocess.run(["iptables", "-C", "INPUT", "-i", "tun+", "-j", "VPNHUB_IN"], capture_output=True).returncode:
        subprocess.run(["iptables", "-A", "INPUT", "-i", "tun+", "-j", "VPNHUB_IN"], capture_output=True)


def boot():
    os.makedirs(os.path.join(config.DATA_DIR, "hubs"), exist_ok=True)
    setup_firewall()
    for hub in db.hubs():
        try:
            apply(hub["id"])
        except Exception:
            log.exception("Hub %s konnte nicht gestartet werden", hub["id"])
    threading.Thread(target=supervisor, daemon=True).start()


# ---------------------------------------------------------------- Status / Management

def status(hub_id) -> dict:
    """Verbundene Clients aus status.log (status-version 2). Schlüssel = Common Name."""
    path = os.path.join(hub_dir(hub_id), "status.log")
    if not is_running(hub_id) or not os.path.exists(path) or time.time() - os.path.getmtime(path) > 45:
        return {}
    result, header = {}, None
    for line in _read(path).splitlines():
        parts = line.split(",")
        if parts[:2] == ["HEADER", "CLIENT_LIST"]:
            header = parts[2:]
        elif parts[0] == "CLIENT_LIST" and header:
            row = dict(zip(header, parts[1:]))
            result[row.get("Common Name")] = {
                "real": row.get("Real Address", ""),
                "since": row.get("Connected Since", ""),
                "rx": int(row.get("Bytes Received", 0) or 0),
                "tx": int(row.get("Bytes Sent", 0) or 0),
            }
    return result


def mgmt(hub_id, command: str) -> str:
    path = os.path.join(hub_dir(hub_id), "mgmt.sock")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(2)
            s.connect(path)
            s.recv(4096)  # Begrüßung
            s.sendall((command + "\n").encode())
            time.sleep(0.2)
            return s.recv(4096).decode(errors="replace")
    except OSError as e:
        return f"management nicht erreichbar: {e}"


def kick(hub_id, cn):
    """Client trennen; er verbindet sich neu und bekommt dabei die neue Konfiguration."""
    if is_running(hub_id):
        mgmt(hub_id, f"kill {cn}")


def log_tail(hub_id, lines=200) -> str:
    path = os.path.join(hub_dir(hub_id), "openvpn.log")
    if not os.path.exists(path):
        return "(noch kein Log)"
    with open(path, errors="replace") as f:
        return "".join(f.readlines()[-lines:])
