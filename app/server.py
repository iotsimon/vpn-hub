import base64
import hmac
import ipaddress
import logging
import os
import secrets
import signal
import sys

from flask import (Flask, Response, abort, flash, redirect, render_template, request,
                   session, url_for)

import access
import config
import db
import vpn

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("vpnhub")

app = Flask(__name__)
app.secret_key = config.secret_key()

if not config.ADMIN_PASSWORD:
    config.ADMIN_PASSWORD = secrets.token_urlsafe(16)
    log.warning("ADMIN_PASSWORD nicht gesetzt – temporäres Passwort für '%s': %s",
                config.ADMIN_USER, config.ADMIN_PASSWORD)


# ---------------------------------------------------------------- Auth + CSRF

@app.before_request
def guard():
    if request.path == "/healthz":
        return None
    if not access.allowed(request.remote_addr):
        log.warning("Admin-Zugriff abgelehnt von %s", request.remote_addr)
        abort(403)
    auth = request.headers.get("Authorization", "")
    ok = False
    if auth.startswith("Basic "):
        try:
            user, _, pw = base64.b64decode(auth[6:]).decode().partition(":")
            ok = hmac.compare_digest(user, config.ADMIN_USER) and hmac.compare_digest(pw, config.ADMIN_PASSWORD)
        except Exception:  # noqa: BLE001
            ok = False
    if not ok:
        return Response("Anmeldung erforderlich", 401, {"WWW-Authenticate": 'Basic realm="VPN Hub"'})
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    if request.method == "POST" and not hmac.compare_digest(request.form.get("csrf", ""), session["csrf"]):
        abort(400, "CSRF-Token ungültig – Seite neu laden")
    return None


@app.context_processor
def inject():
    return {"csrf": session.get("csrf", ""), "fmt_bytes": fmt_bytes,
            "restricted": access.RESTRICTED, "admin_nets": access.ADMIN_NETS,
            "remote_addr": request.remote_addr}


def fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def public_host():
    return config.PUBLIC_HOST or request.host.split(":")[0]


def get_hub_or_404(hub_id):
    hub = db.hub(hub_id)
    if not hub:
        abort(404)
    return hub


def get_client_or_404(hub_id, client_id):
    c = db.client(client_id)
    if not c or c["hub_id"] != hub_id or c["revoked"]:
        abort(404)
    return c


def validate_lans(hub, lans, exclude_client_id=None):
    hub_net = vpn.network(hub)
    for lan in lans:
        for p in access.protected_nets():
            if lan.overlaps(p):
                raise ValueError(f"{lan} überschneidet sich mit dem geschützten Admin-Netz {p}")
    for i, lan in enumerate(lans):
        if lan.overlaps(hub_net):
            raise ValueError(f"{lan} überschneidet sich mit dem Hub-Subnetz {hub_net}")
        for other in lans[i + 1:]:
            if lan.overlaps(other):
                raise ValueError(f"{lan} und {other} überschneiden sich")
    for c in db.clients(hub["id"]):
        if c["id"] == exclude_client_id:
            continue
        for other in vpn.lans_of(c):
            for lan in lans:
                if lan.overlaps(other):
                    raise ValueError(
                        f"{lan} überschneidet sich mit dem LAN {other} von „{c['name']}“. "
                        "Im selben Hub müssen alle LANs eindeutig sein (ggf. Router-LAN umstellen)."
                    )


# ---------------------------------------------------------------- Seiten

@app.get("/healthz")
def healthz():
    return "ok"


@app.get("/")
def index():
    hubs = db.hubs()
    for h in hubs:
        h["running"] = vpn.is_running(h["id"])
        h["client_count"] = len(db.clients(h["id"]))
        h["online"] = len(vpn.status(h["id"]))
    return render_template("index.html", hubs=hubs, suggested_subnet=vpn.suggest_subnet(),
                           host=public_host())


@app.post("/hubs")
def create_hub():
    name = request.form.get("name", "").strip()
    subnet = request.form.get("subnet", "").strip()
    c2c = 1 if request.form.get("client_to_client") else 0
    try:
        if not name or len(name) > 60:
            raise ValueError("Bitte einen Namen (max. 60 Zeichen) angeben")
        net = ipaddress.ip_network(subnet, strict=False)
        if net.version != 4 or not (16 <= net.prefixlen <= 29):
            raise ValueError("Subnetz muss IPv4 sein, Präfix zwischen /16 und /29")
        for h in db.hubs():
            if net.overlaps(vpn.network(h)):
                raise ValueError(f"Subnetz überschneidet sich mit Hub „{h['name']}“ ({h['subnet']})")
        with db.LOCK:
            port = vpn.next_free_port()
            hub_id = db.execute(
                "INSERT INTO hubs(name, subnet, port, client_to_client, enabled, created_at) VALUES (?,?,?,?,1,?)",
                (name, str(net), port, c2c, db.now()),
            )
        vpn.init_hub(db.hub(hub_id))
        vpn.apply(hub_id)
        flash(f"Hub „{name}“ angelegt (UDP-Port {port}).", "ok")
        return redirect(url_for("hub_page", hub_id=hub_id))
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("index"))


@app.get("/hubs/<int:hub_id>")
def hub_page(hub_id):
    hub = get_hub_or_404(hub_id)
    hub["running"] = vpn.is_running(hub_id)
    status = vpn.status(hub_id)
    clients = db.clients(hub_id)
    for c in clients:
        c["online"] = status.get(c["name"])
    return render_template("hub.html", hub=hub, clients=clients, server_ip=vpn.server_ip(hub),
                           host=public_host(), next_ip=_safe_next_ip(hub))


def _safe_next_ip(hub):
    try:
        return vpn.next_free_ip(hub)
    except ValueError:
        return ""


@app.post("/hubs/<int:hub_id>/settings")
def hub_settings(hub_id):
    hub = get_hub_or_404(hub_id)
    name = request.form.get("name", "").strip() or hub["name"]
    c2c = 1 if request.form.get("client_to_client") else 0
    enabled = 1 if request.form.get("enabled") else 0
    db.execute("UPDATE hubs SET name=?, client_to_client=?, enabled=? WHERE id=?",
               (name[:60], c2c, enabled, hub_id))
    vpn.apply(hub_id)
    flash("Einstellungen gespeichert" + (" – Hub wurde neu gestartet." if enabled else " – Hub ist gestoppt."), "ok")
    return redirect(url_for("hub_page", hub_id=hub_id))


@app.post("/hubs/<int:hub_id>/restart")
def hub_restart(hub_id):
    get_hub_or_404(hub_id)
    vpn.apply(hub_id, force_restart=True)
    flash("Hub neu gestartet – alle Clients verbinden sich neu.", "ok")
    return redirect(url_for("hub_page", hub_id=hub_id))


@app.post("/hubs/<int:hub_id>/delete")
def hub_delete(hub_id):
    hub = get_hub_or_404(hub_id)
    if request.form.get("confirm") != hub["name"]:
        flash("Zum Löschen den Hub-Namen exakt eingeben.", "error")
        return redirect(url_for("hub_page", hub_id=hub_id))
    vpn.delete_hub(hub_id)
    db.execute("DELETE FROM clients WHERE hub_id=?", (hub_id,))
    db.execute("DELETE FROM hubs WHERE id=?", (hub_id,))
    flash(f"Hub „{hub['name']}“ gelöscht.", "ok")
    return redirect(url_for("index"))


@app.get("/hubs/<int:hub_id>/log")
def hub_log(hub_id):
    hub = get_hub_or_404(hub_id)
    return render_template("log.html", hub=hub, log=vpn.log_tail(hub_id))


@app.post("/hubs/<int:hub_id>/clients")
def client_create(hub_id):
    hub = get_hub_or_404(hub_id)
    name = request.form.get("name", "").strip()
    ip = request.form.get("ip", "").strip()
    note = request.form.get("note", "").strip()[:200]
    try:
        if not vpn.NAME_RE.match(name):
            raise ValueError("Name: nur Buchstaben, Ziffern, Punkt, Binde- und Unterstrich (max. 63 Zeichen)")
        if any(c["name"] == name for c in db.clients(hub_id)):
            raise ValueError(f"Es gibt in diesem Hub schon einen Client „{name}“")
        lans = vpn.parse_lans(request.form.get("lan_subnets", ""))
        validate_lans(hub, lans)
        with db.LOCK:
            if ip:
                addr = ipaddress.ip_address(ip)
                net = vpn.network(hub)
                if addr not in net or addr in (net.network_address, net.broadcast_address) \
                        or ip == vpn.server_ip(hub):
                    raise ValueError(f"{ip} ist keine nutzbare Adresse in {net}")
                if any(c["ip"] == ip for c in db.clients(hub_id)):
                    raise ValueError(f"{ip} ist bereits vergeben")
            else:
                ip = vpn.next_free_ip(hub)
            serial, cert, key = vpn.issue_client(hub_id, name)
            db.execute(
                "INSERT INTO clients(hub_id, name, ip, lan_subnets, note, serial, cert_pem, key_pem, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (hub_id, name, ip, ", ".join(str(n) for n in lans), note, serial, cert, key, db.now()),
            )
        vpn.apply(hub_id)
        msg = f"Client „{name}“ angelegt ({ip})."
        if lans and hub["client_to_client"]:
            msg += " Andere Clients erhalten die Route zum neuen LAN bei ihrer nächsten Verbindung."
        flash(msg, "ok")
    except ValueError as e:
        flash(str(e), "error")
    return redirect(url_for("hub_page", hub_id=hub_id))


@app.post("/hubs/<int:hub_id>/clients/<int:client_id>/update")
def client_update(hub_id, client_id):
    hub = get_hub_or_404(hub_id)
    c = get_client_or_404(hub_id, client_id)
    try:
        lans = vpn.parse_lans(request.form.get("lan_subnets", ""))
        validate_lans(hub, lans, exclude_client_id=client_id)
        note = request.form.get("note", "").strip()[:200]
        db.execute("UPDATE clients SET lan_subnets=?, note=? WHERE id=?",
                   (", ".join(str(n) for n in lans), note, client_id))
        vpn.apply(hub_id)
        vpn.kick(hub_id, c["name"])
        flash(f"„{c['name']}“ aktualisiert. Er wurde kurz getrennt, um die neuen Netze zu übernehmen.", "ok")
    except ValueError as e:
        flash(str(e), "error")
    return redirect(url_for("hub_page", hub_id=hub_id))


@app.post("/hubs/<int:hub_id>/clients/<int:client_id>/delete")
def client_delete(hub_id, client_id):
    get_hub_or_404(hub_id)
    c = get_client_or_404(hub_id, client_id)
    db.execute("UPDATE clients SET revoked=1 WHERE id=?", (client_id,))
    vpn.rebuild_crl(hub_id)
    vpn.apply(hub_id)
    vpn.kick(hub_id, c["name"])
    flash(f"Client „{c['name']}“ gelöscht und Zertifikat gesperrt.", "ok")
    return redirect(url_for("hub_page", hub_id=hub_id))


@app.get("/hubs/<int:hub_id>/clients/<int:client_id>/ovpn")
def client_ovpn(hub_id, client_id):
    hub = get_hub_or_404(hub_id)
    c = get_client_or_404(hub_id, client_id)
    body = vpn.render_client_ovpn(hub, c, public_host())
    safe_hub = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in hub["name"])
    return Response(body, mimetype="application/x-openvpn-profile", headers={
        "Content-Disposition": f'attachment; filename="{safe_hub}-{c["name"]}.ovpn"'})


# ---------------------------------------------------------------- Start

def _shutdown(*_):
    log.info("Beende – stoppe alle Hubs")
    vpn.stop_all()
    sys.exit(0)


def main():
    db.init()
    vpn.boot()
    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    try:
        from waitress import serve
        log.info("Web-UI auf Port %s", config.LISTEN_PORT)
        serve(app, host="0.0.0.0", port=config.LISTEN_PORT, threads=8)
    except ImportError:
        app.run(host="0.0.0.0", port=config.LISTEN_PORT, threaded=True)


if __name__ == "__main__":
    main()
