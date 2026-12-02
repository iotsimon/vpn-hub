import os
import secrets

DATA_DIR = os.environ.get("DATA_DIR", "/data")
# Öffentlicher Hostname/IP, der in die .ovpn-Dateien als "remote" geschrieben wird.
# Leer = Hostname aus der aktuellen Browser-Anfrage.
PUBLIC_HOST = os.environ.get("PUBLIC_HOST", "").strip()
# UDP-Portbereich für die Hubs (muss in docker-compose.yml identisch freigegeben sein)
PORT_START = int(os.environ.get("VPN_PORT_START", "1194"))
PORT_COUNT = int(os.environ.get("VPN_PORT_COUNT", "10"))
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
OPENVPN_BIN = os.environ.get("OPENVPN_BIN", "openvpn")
LISTEN_PORT = int(os.environ.get("PORT", "8080"))
# Netze, aus denen die Admin-Maske erreichbar ist (kommagetrennt), z. B. das Subnetz des Admin-Hubs.
# Leer = von überall (nur Passwort). Loopback und das Docker-Gateway (SSH-Tunnel) sind immer erlaubt.
ADMIN_ALLOWED_NETS = os.environ.get("ADMIN_ALLOWED_NETS", "").strip()

os.makedirs(DATA_DIR, exist_ok=True)


def secret_key() -> str:
    path = os.path.join(DATA_DIR, "secret.key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
        os.chmod(path, 0o600)
    with open(path) as f:
        return f.read().strip()
# MSS-Clamping für TCP durch den Tunnel (kleiner = robuster über Mobilfunk)
MSSFIX = int(os.environ.get("VPN_MSSFIX", "1300"))
