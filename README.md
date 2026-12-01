# VPN Hub (selbst gehostet, à la Teltonika RMS VPN Hub)

Web-Oberfläche zum Anlegen beliebig vieler OpenVPN-Hubs. Jeder Hub hat
eigene CA, eigenes Subnetz und eigenen UDP-Port. Für jeden Client gibt es eine
fertige `.ovpn`-Datei, die sich in Teltonika-Router, OpenVPN Connect, Tunnelblick,
NetworkManager usw. importieren lässt.

## Funktionen

- **Hubs** anlegen, umbenennen, stoppen, neu starten und löschen
- **Clients** anlegen: Die VPN-IP wird automatisch vergeben oder fest gewählt. Einen
  Client zu löschen sperrt sein Zertifikat sofort (CRL) und trennt ihn.
- **.ovpn-Download** mit allen Schlüsseln inline: CA, Zertifikat, Key und tls-crypt
- **Schalter „Clients können sich untereinander erreichen“** (wie *Client to client* in RMS)
  - an: Alle Clients im Hub erreichen sich gegenseitig, ebenso die LANs hinter den Routern (LAN-zu-LAN).
  - aus: Jeder Client erreicht nur den Server. Im Container ist IP-Forwarding per
    iptables gesperrt, die Clients sind also wirklich voneinander getrennt.
- **LAN-zu-LAN**: Am Client werden die Netze hinter dem Router eingetragen (z. B. `192.168.10.0/24`).
  Die App setzt dann automatisch `iroute` für den Router und schiebt die passenden Routen an alle anderen Clients.
- **Status**: online/offline, Quell-IP, Traffic, OpenVPN-Log pro Hub
- Bei einem Absturz startet ein Hub automatisch neu.

## Deployment auf Coolify

1. Das Repo zu GitHub pushen, z. B. `iotsimon/vpn-hub`.
2. In Coolify **New Resource → Public/Private Repository → Build Pack: Docker Compose** wählen.
3. Unter **Environment Variables** eintragen:
   - `PUBLIC_HOST` = `vpn.labor.iot-plan.de` (oder die Server-IP)
   - `ADMIN_PASSWORD` = ein langes Passwort
   - optional `ADMIN_USER` (Standard: `admin`)
4. Für die Ersteinrichtung beim Service `vpnhub` eine **Domain** setzen, mit Port: `https://vpnhub.labor.iot-plan.de:8080`
   (der Port 8080 sagt Coolify/Traefik, wohin es weiterleiten soll).
5. Deployen.
6. **Firewall**: UDP-Ports `1194–1203` freigeben, in der Hetzner Cloud Firewall und, falls aktiv, in ufw.

> `PUBLIC_HOST` muss per DNS **direkt** auf die Server-IP zeigen. UDP läuft nicht über
> Traefik oder Cloudflare. Mit dem Wildcard-`*`-Eintrag bei 1blu passt das schon.

## Admin-Maske absichern (empfohlen)

Wer die Admin-Maske erreicht, kann Zertifikate für jeden Hub erzeugen. Darum sollte sie nur aus
einem eigenen **Admin-Hub** erreichbar sein. **Die Reihenfolge einhalten**, sonst sperrst du dich aus:

1. Einen Hub **„Admin“** anlegen, z. B. Subnetz `10.250.0.0/24`, mit „untereinander erreichen“
   **aus**. Clients nur für eure eigenen Laptops anlegen und mit einem davon verbinden.
2. Testen: Mit dem VPN unter `http://10.250.0.1:8080` öffnen (die Server-IP des Admin-Hubs).
3. In Coolify `ADMIN_ALLOWED_NETS=10.250.0.0/24` setzen und **die Domain der App entfernen**.
   Danach neu deployen.
4. Ab jetzt ist die Maske nur noch erreichbar
   - über den Admin-Hub: `http://10.250.0.1:8080`
   - im Notfall per SSH-Tunnel zum Server: `ssh -L 8080:127.0.0.1:8080 root@<server>`, dann
     `http://localhost:8080`

Was die App dabei durchsetzt:
- Anfragen aus fremden Netzen beantwortet die App mit 403. Das gilt auch für Clients aus Kunden-Hubs,
  die die Server-IP ihres eigenen Hubs aufrufen.
- Zusätzlich blockiert eine iptables-Regel im Container Port 8080 auf allen Tunneln für alle Netze
  außer den Admin-Netzen.
- Kein Client darf ein LAN eintragen, das sich mit einem Admin-Netz überschneidet. Er könnte sonst
  Admin-Adressen vortäuschen.
- Oben in der Maske steht, ob sie gesperrt ist (🔒) oder öffentlich (⚠).

Weitere Empfehlungen: In der Hetzner-Firewall nur 22/tcp (SSH nur mit Schlüssel), 80/443 und den
UDP-Bereich öffnen. Das Volume `/data` verschlüsselt sichern, denn dort liegen alle CA-Schlüssel.

### Mehr als 10 Hubs

Jeder Hub belegt einen UDP-Port. Für mehr Hubs `VPN_PORT_COUNT` erhöhen und den Portbereich
in `docker-compose.yml` passend erweitern, z. B. 20 Hubs → `"1194-1213:1194-1213/udp"`.
Danach die Firewall anpassen.

### Daten / Backup

Alles liegt im Volume `vpnhub-data` (`/data`): die SQLite-Datenbank und pro Hub die CA,
die Schlüssel und die Konfiguration. Dieses Volume sichern. Geht es verloren, müssen alle
Clients neue `.ovpn`-Dateien bekommen.

## Teltonika-Router (RutOS) anbinden

1. In der App einen Client anlegen, z. B. `RUT241-Pumpwerk`, und das Router-LAN eintragen,
   z. B. `192.168.10.0/24`.
2. `.ovpn` herunterladen.
3. Auf dem Router unter **Services → VPN → OpenVPN** einen neuen Client anlegen, *Enable OpenVPN
   config from file* aktivieren und die Datei hochladen.
4. Damit der Router Verkehr aus dem VPN ins LAN weiterleitet, in der Firewall eine Zone/Weiterleitung
   VPN → LAN erlauben. Bei RutOS reicht meist der Haken *Allow access from VPN*.

Im selben Hub darf jedes LAN nur einmal vorkommen. Mehrere Router mit `192.168.1.0/24` gehen
nur in **getrennten** Hubs. Im selben Hub müssen die Router-LANs umgestellt werden.

## Technik

- Alpine, OpenVPN 2.6, Python/Flask (waitress)
- pro Hub: `mode server`, `topology subnet`, EC-Zertifikate (P-256), `tls-crypt`, AES-256-GCM,
  `ccd-exclusive` (nur angelegte Clients kommen rein), feste IPs per `ifconfig-push`
- Clients reden **innerhalb** von OpenVPN miteinander (`client-to-client` + `iroute`). Über den
  Kernel des Containers wird nichts weitergeleitet (`iptables -P FORWARD DROP`).
- Login per HTTP Basic Auth (nur über HTTPS betreiben, Coolify erledigt das), dazu CSRF-Schutz
  auf allen Formularen.

## Lokal testen

```bash
PUBLIC_HOST=1.2.3.4 ADMIN_PASSWORD=test docker compose up --build
# UI: http://localhost:8080  (dafür in docker-compose.yml "8080:8080" unter ports ergänzen)
```
