"""
╔══════════════════════════════════════════════════════════════════════╗
║           WiFi NETWORK CONTROLLER — Windows Edition                  ║
║           Monitora chi è connesso alla tua rete e cosa fa            ║
╠══════════════════════════════════════════════════════════════════════╣
║  REQUISITI:                                                           ║
║    pip install scapy psutil requests colorama                        ║
║  ESEGUIRE COME AMMINISTRATORE (click destro → "Esegui come amm.")    ║
╚══════════════════════════════════════════════════════════════════════╝
"""

import os
import sys
import time
import socket
import struct
import threading
import subprocess
import ipaddress
import json
import ctypes
from datetime import datetime
from collections import defaultdict, deque

# ── Verifica dipendenze ──────────────────────────────────────────────
MISSING = []
try:
    import psutil
except ImportError:
    MISSING.append("psutil")
try:
    from colorama import init, Fore, Style, Back
    init(autoreset=True)
except ImportError:
    MISSING.append("colorama")
    # Fallback senza colori
    class Fore:
        RED=GREEN=YELLOW=CYAN=WHITE=MAGENTA=BLUE=""
    class Style:
        BRIGHT=RESET_ALL=DIM=""
    class Back:
        RED=GREEN=YELLOW=""

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False
    MISSING.append("requests (opzionale, per lookup vendor MAC)")

if MISSING:
    print(f"\n[!] Installa le dipendenze mancanti:\n    pip install {' '.join(MISSING)}\n")
    if "psutil" in MISSING or "colorama" in MISSING:
        sys.exit(1)


# ═══════════════════════════════════════════════════════════════════════
#  COSTANTI E CONFIGURAZIONE
# ═══════════════════════════════════════════════════════════════════════

SCAN_INTERVAL    = 15       # secondi tra una scansione ARP e l'altra
HISTORY_SIZE     = 50       # letture storiche per dispositivo
PING_TIMEOUT_MS  = 300      # timeout ping in ms
MAX_THREADS      = 50       # thread paralleli per la scansione
VENDOR_CACHE_FILE = "mac_vendors.json"

# Porta note per identificare "cosa fa" un dispositivo
PORT_SERVICES = {
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    80:   "HTTP Web Server",
    110:  "POP3 Mail",
    143:  "IMAP Mail",
    443:  "HTTPS Web Server",
    445:  "SMB File Sharing",
    548:  "AFP (Apple File Sharing)",
    554:  "RTSP (Camera/Streaming)",
    1883: "MQTT (IoT Broker)",
    3306: "MySQL Database",
    3389: "RDP (Desktop Remoto)",
    5000: "App Web / Flask",
    5900: "VNC (Remote Desktop)",
    6881: "BitTorrent",
    8080: "HTTP Alternativo / Proxy",
    8443: "HTTPS Alternativo",
    8888: "Jupyter Notebook",
    9100: "Stampante (JetDirect)",
    49152:"UPnP",
}

# Euristiche per indovinare il tipo dispositivo dal nome/MAC/porte
DEVICE_FINGERPRINTS = {
    "router":      ["router", "gateway", "fritz", "tp-link", "netgear", "asus", "dlink", "linksys", "vodafone", "tim hub"],
    "smartphone":  ["android", "iphone", "samsung", "xiaomi", "oneplus", "pixel", "huawei", "oppo"],
    "tablet":      ["ipad", "tablet", "kindle"],
    "laptop":      ["laptop", "notebook", "macbook", "thinkpad", "dell", "hp", "lenovo", "asus"],
    "pc":          ["desktop", "workstation", "pc-"],
    "tv":          ["smart-tv", "samsung-tv", "lg-tv", "sony-tv", "firetv", "appletv", "roku", "chromecast"],
    "printer":     ["printer", "hp-laser", "epson", "canon", "brother", "xerox"],
    "camera":      ["cam", "camera", "ipcam", "hikvision", "dahua", "reolink", "ring"],
    "iot":         ["esp", "arduino", "raspberry", "shelly", "sonoff", "tuya", "tasmota", "hue", "philips"],
    "nas":         ["nas", "synology", "qnap", "western"],
    "console":     ["playstation", "xbox", "nintendo", "ps4", "ps5"],
}


# ═══════════════════════════════════════════════════════════════════════
#  UTILITÀ DI SISTEMA
# ═══════════════════════════════════════════════════════════════════════

def is_admin() -> bool:
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False

def get_local_ip() -> str:
    """Ottiene l'IP locale della macchina sulla rete principale."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "127.0.0.1"

def get_gateway() -> str:
    """Ricava il gateway leggendo la tabella di routing Windows."""
    try:
        out = subprocess.check_output("route print 0.0.0.0", shell=True, stderr=subprocess.DEVNULL).decode(errors="ignore")
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0] == "0.0.0.0":
                return parts[2]
    except:
        pass
    # Fallback: deduce gateway dall'IP locale (es. 192.168.1.1)
    local = get_local_ip()
    parts = local.rsplit(".", 1)
    return parts[0] + ".1"

def get_subnet(local_ip: str) -> str:
    """Restituisce la subnet CIDR (es. 192.168.1.0/24)."""
    parts = local_ip.rsplit(".", 1)
    return parts[0] + ".0/24"

def get_hostname(ip: str) -> str:
    """Risoluzione DNS inversa con timeout."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return ""

def get_arp_table() -> dict:
    """
    Legge la tabella ARP di Windows con 'arp -a'.
    Restituisce {ip: mac}.
    """
    result = {}
    try:
        out = subprocess.check_output("arp -a", shell=True, stderr=subprocess.DEVNULL).decode(errors="ignore")
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                ip  = parts[0].strip()
                mac = parts[1].strip()
                # Filtra voci non valide
                if mac not in ("ff-ff-ff-ff-ff-ff", "<incomplete>") and "-" in mac:
                    try:
                        ipaddress.ip_address(ip)
                        result[ip] = mac.upper()
                    except:
                        pass
    except:
        pass
    return result

def ping_host(ip: str) -> bool:
    """Ping singolo host Windows."""
    try:
        out = subprocess.run(
            ["ping", "-n", "1", "-w", str(PING_TIMEOUT_MS), ip],
            capture_output=True, timeout=2
        )
        return out.returncode == 0
    except:
        return False

def scan_ports(ip: str, ports: list, timeout: float = 0.5) -> list:
    """Scansiona una lista di porte TCP su un host."""
    open_ports = []
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            if sock.connect_ex((ip, port)) == 0:
                open_ports.append(port)
            sock.close()
        except:
            pass
    return open_ports


# ═══════════════════════════════════════════════════════════════════════
#  LOOKUP VENDOR MAC (opzionale, richiede requests)
# ═══════════════════════════════════════════════════════════════════════

class MacVendorDB:
    def __init__(self):
        self._cache: dict = {}
        self._load_cache()

    def _load_cache(self):
        if os.path.exists(VENDOR_CACHE_FILE):
            try:
                with open(VENDOR_CACHE_FILE) as f:
                    self._cache = json.load(f)
            except:
                pass

    def _save_cache(self):
        try:
            with open(VENDOR_CACHE_FILE, "w") as f:
                json.dump(self._cache, f)
        except:
            pass

    def lookup(self, mac: str) -> str:
        if not mac:
            return "Sconosciuto"
        prefix = mac.replace("-", ":").upper()[:8]
        if prefix in self._cache:
            return self._cache[prefix]
        if HAS_REQUESTS:
            try:
                r = requests.get(
                    f"https://api.macvendors.com/{prefix}",
                    timeout=3
                )
                if r.status_code == 200:
                    vendor = r.text.strip()
                    self._cache[prefix] = vendor
                    self._save_cache()
                    return vendor
            except:
                pass
        return "Sconosciuto"


# ═══════════════════════════════════════════════════════════════════════
#  MODELLO DISPOSITIVO
# ═══════════════════════════════════════════════════════════════════════

class NetworkDevice:
    def __init__(self, ip: str, mac: str):
        self.ip           = ip
        self.mac          = mac
        self.hostname     = ""
        self.vendor       = ""
        self.device_type  = "?"
        self.open_ports   = []
        self.services     = []
        self.first_seen   = datetime.now()
        self.last_seen    = datetime.now()
        self.online       = True
        self.ping_history = deque(maxlen=HISTORY_SIZE)   # True/False
        self.is_gateway   = False
        self.is_local     = False

    def update_seen(self, online: bool):
        self.last_seen = datetime.now()
        self.online    = online
        self.ping_history.append(online)

    def reliability(self) -> str:
        if not self.ping_history:
            return "—"
        pct = sum(self.ping_history) / len(self.ping_history) * 100
        return f"{pct:.0f}%"

    def uptime_str(self) -> str:
        delta = datetime.now() - self.first_seen
        h, rem = divmod(int(delta.total_seconds()), 3600)
        m, s   = divmod(rem, 60)
        return f"{h:02d}:{m:02d}:{s:02d}"

    def guess_type(self) -> str:
        """Identifica il tipo di dispositivo da hostname, vendor e porte."""
        combined = (self.hostname + " " + self.vendor).lower()
        for dtype, keywords in DEVICE_FINGERPRINTS.items():
            if any(k in combined for k in keywords):
                return dtype
        # Da porte aperte
        if 554 in self.open_ports:  return "camera"
        if 9100 in self.open_ports: return "printer"
        if 3306 in self.open_ports or 5432 in self.open_ports: return "server"
        if 22 in self.open_ports:   return "server/rpi"
        if 3389 in self.open_ports: return "pc"
        if 1883 in self.open_ports: return "iot"
        return "device"

    ICONS = {
        "router":     "🌐",
        "smartphone": "📱",
        "tablet":     "📋",
        "laptop":     "💻",
        "pc":         "🖥️ ",
        "server":     "🖥️ ",
        "server/rpi": "🍓",
        "tv":         "📺",
        "printer":    "🖨️ ",
        "camera":     "📷",
        "iot":        "💡",
        "nas":        "💾",
        "console":    "🎮",
        "device":     "❓",
        "?":          "❓",
    }

    def icon(self) -> str:
        return self.ICONS.get(self.device_type, "❓")

    def activity_summary(self) -> str:
        if not self.services:
            return "nessun servizio rilevato"
        return ", ".join(self.services[:4])


# ═══════════════════════════════════════════════════════════════════════
#  NETWORK SCANNER
# ═══════════════════════════════════════════════════════════════════════

class NetworkScanner:
    def __init__(self):
        self.local_ip  = get_local_ip()
        self.gateway   = get_gateway()
        self.subnet    = get_subnet(self.local_ip)
        self.devices:  dict[str, NetworkDevice] = {}
        self.mac_db    = MacVendorDB()
        self._lock     = threading.Lock()
        self.scan_count = 0
        self.new_devices_log: list = []

    def _ping_and_collect(self, ip: str, results: list):
        """Thread worker: ping + ARP lookup."""
        if ping_host(ip):
            results.append(ip)

    def sweep_subnet(self) -> list:
        """
        Fase 1 — Ping sweep su tutta la /24 per stimolare le risposte ARP.
        Poi legge la tabella ARP per avere i MAC.
        """
        net    = ipaddress.ip_network(self.subnet, strict=False)
        hosts  = [str(h) for h in net.hosts()]
        alive  = []
        lock   = threading.Lock()

        def worker(ip):
            if ping_host(ip):
                with lock:
                    alive.append(ip)

        threads = []
        for ip in hosts:
            t = threading.Thread(target=worker, args=(ip,), daemon=True)
            threads.append(t)
            t.start()
            # Throttle: max MAX_THREADS contemporanei
            if len([t for t in threads if t.is_alive()]) >= MAX_THREADS:
                time.sleep(0.05)

        for t in threads:
            t.join(timeout=3)

        return alive

    def full_scan(self, port_scan: bool = True):
        """Scansione completa: sweep → ARP → hostname → porte → vendor."""
        print(f"\n{Fore.CYAN}  ⟳  Scansione rete {self.subnet} in corso...{Style.RESET_ALL}")
        self.sweep_subnet()
        time.sleep(0.5)

        arp = get_arp_table()
        self.scan_count += 1
        found_ips = set()

        for ip, mac in arp.items():
            # Ignora broadcast e multicast
            try:
                addr = ipaddress.ip_address(ip)
                if addr.is_multicast or str(addr).endswith(".255"):
                    continue
                # Solo IPs nella nostra subnet
                if addr not in ipaddress.ip_network(self.subnet, strict=False):
                    continue
            except:
                continue

            found_ips.add(ip)
            is_new = ip not in self.devices

            with self._lock:
                if is_new:
                    dev = NetworkDevice(ip, mac)
                    self.devices[ip] = dev
                else:
                    dev = self.devices[ip]
                    dev.mac = mac

            dev.update_seen(True)
            dev.is_gateway = (ip == self.gateway)
            dev.is_local   = (ip == self.local_ip)

            # Risoluzione hostname
            if not dev.hostname:
                dev.hostname = get_hostname(ip)

            # Vendor MAC (solo nuovi dispositivi o se mancante)
            if not dev.vendor:
                dev.vendor = self.mac_db.lookup(mac)

            # Scansione porte
            if port_scan and (is_new or self.scan_count % 5 == 0):
                ports_to_scan = list(PORT_SERVICES.keys())
                dev.open_ports = scan_ports(ip, ports_to_scan, timeout=0.4)
                dev.services   = [PORT_SERVICES[p] for p in dev.open_ports if p in PORT_SERVICES]

            # Tipo dispositivo
            dev.device_type = dev.guess_type()

            if is_new:
                self.new_devices_log.append({
                    "ip":   ip,
                    "mac":  mac,
                    "time": datetime.now().strftime("%H:%M:%S")
                })

        # Marca offline i dispositivi non visti
        with self._lock:
            for ip, dev in self.devices.items():
                if ip not in found_ips:
                    dev.update_seen(False)

    def get_online(self) -> list[NetworkDevice]:
        return sorted(
            [d for d in self.devices.values() if d.online],
            key=lambda d: ipaddress.ip_address(d.ip)
        )

    def get_all(self) -> list[NetworkDevice]:
        return sorted(self.devices.values(), key=lambda d: ipaddress.ip_address(d.ip))


# ═══════════════════════════════════════════════════════════════════════
#  INTERFACCIA TERMINALE
# ═══════════════════════════════════════════════════════════════════════

def clear():
    os.system("cls" if os.name == "nt" else "clear")

def color_status(online: bool) -> str:
    return f"{Fore.GREEN}● ONLINE {Style.RESET_ALL}" if online else f"{Fore.RED}○ OFFLINE{Style.RESET_ALL}"

def print_header(scanner: NetworkScanner):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    online_count = len(scanner.get_online())
    total_count  = len(scanner.devices)

    print(f"{Fore.CYAN}{Style.BRIGHT}")
    print("╔══════════════════════════════════════════════════════════════════╗")
    print("║           📡  WiFi NETWORK CONTROLLER  —  Windows               ║")
    print("╚══════════════════════════════════════════════════════════════════╝")
    print(f"{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}Rete:{Style.RESET_ALL}    {scanner.subnet}   "
          f"{Fore.WHITE}Gateway:{Style.RESET_ALL} {scanner.gateway}   "
          f"{Fore.WHITE}Il tuo IP:{Style.RESET_ALL} {scanner.local_ip}")
    print(f"  {Fore.WHITE}Scan #{scanner.scan_count}{Style.RESET_ALL}   "
          f"{Fore.GREEN}{online_count} online{Style.RESET_ALL} / "
          f"{Fore.RED}{total_count - online_count} offline{Style.RESET_ALL} / "
          f"totale {total_count}   "
          f"[{now}]")
    print()

def print_device_table(scanner: NetworkScanner, show_all: bool = False):
    devices = scanner.get_all() if show_all else scanner.get_online()

    if not devices:
        print(f"  {Fore.YELLOW}Nessun dispositivo trovato. Prima scansione in corso...{Style.RESET_ALL}\n")
        return

    # Header tabella
    print(f"  {Style.BRIGHT}"
          f"{'IP':<16} {'MAC':<18} {'Stato':<10} {'Tipo':<12} "
          f"{'Hostname':<22} {'Vendor':<20} {'Servizi rilevati'}"
          f"{Style.RESET_ALL}")
    print("  " + "─" * 115)

    for dev in devices:
        status_str = color_status(dev.online)

        hostname = dev.hostname[:20] if dev.hostname else "—"
        vendor   = dev.vendor[:18]   if dev.vendor   else "—"
        services = dev.activity_summary()[:35] if dev.services else f"{Fore.WHITE}{Style.DIM}nessuno{Style.RESET_ALL}"

        # Badge speciale per gateway e localhost
        ip_str = dev.ip
        if dev.is_gateway:
            ip_str += f" {Fore.YELLOW}[GW]{Style.RESET_ALL}"
        elif dev.is_local:
            ip_str += f" {Fore.CYAN}[TU]{Style.RESET_ALL}"

        dtype_color = Fore.GREEN if dev.online else Fore.RED
        icon = dev.icon()

        print(
            f"  {ip_str:<25} "
            f"{Fore.WHITE}{dev.mac:<18}{Style.RESET_ALL} "
            f"{status_str} "
            f"{dtype_color}{icon} {dev.device_type:<10}{Style.RESET_ALL} "
            f"{Fore.CYAN}{hostname:<22}{Style.RESET_ALL} "
            f"{Fore.WHITE}{Style.DIM}{vendor:<20}{Style.RESET_ALL} "
            f"{Fore.MAGENTA}{services}{Style.RESET_ALL}"
        )

    print()

def print_detail(dev: NetworkDevice):
    """Scheda dettaglio di un singolo dispositivo."""
    print(f"\n{Fore.CYAN}{'─'*60}{Style.RESET_ALL}")
    print(f"  {dev.icon()} {Style.BRIGHT}{dev.ip}{Style.RESET_ALL}  —  {dev.hostname or 'hostname sconosciuto'}")
    print(f"{'─'*60}")
    print(f"  {'MAC:':<18} {dev.mac}")
    print(f"  {'Vendor:':<18} {dev.vendor or '—'}")
    print(f"  {'Tipo:':<18} {dev.device_type}")
    print(f"  {'Stato:':<18} {'🟢 ONLINE' if dev.online else '🔴 OFFLINE'}")
    print(f"  {'Prima vista:':<18} {dev.first_seen.strftime('%H:%M:%S')}")
    print(f"  {'Uptime sessione:':<18} {dev.uptime_str()}")
    print(f"  {'Affidabilità:':<18} {dev.reliability()}")
    if dev.open_ports:
        print(f"\n  {'Porte aperte:'}")
        for p in dev.open_ports:
            svc = PORT_SERVICES.get(p, "?")
            print(f"    • {p:<6} → {svc}")
    else:
        print(f"  {'Porte aperte:':<18} nessuna rilevata")
    print(f"{Fore.CYAN}{'─'*60}{Style.RESET_ALL}\n")

def print_new_devices(scanner: NetworkScanner):
    if scanner.new_devices_log:
        recent = scanner.new_devices_log[-5:]
        print(f"  {Fore.YELLOW}⚡ Nuovi dispositivi rilevati:{Style.RESET_ALL}")
        for entry in recent:
            print(f"     [{entry['time']}] {entry['ip']}  MAC: {entry['mac']}")
        print()

def print_menu():
    print(f"  {Style.DIM}{'─'*50}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}[INVIO]{Style.RESET_ALL} Aggiorna   "
          f"{Fore.WHITE}[a]{Style.RESET_ALL} Tutti (anche offline)   "
          f"{Fore.WHITE}[d IP]{Style.RESET_ALL} Dettaglio   "
          f"{Fore.WHITE}[q]{Style.RESET_ALL} Esci")
    print()


# ═══════════════════════════════════════════════════════════════════════
#  LOOP PRINCIPALE
# ═══════════════════════════════════════════════════════════════════════

def background_scan(scanner: NetworkScanner, interval: int):
    """Thread background che riscannerizza ogni N secondi."""
    while True:
        time.sleep(interval)
        scanner.full_scan(port_scan=False)   # Scansione leggera (no porte)

def main():
    # Controllo amministratore
    if not is_admin():
        print(f"\n{Fore.RED}[!] Questo script richiede privilegi di Amministratore.{Style.RESET_ALL}")
        print(f"    Click destro sull'icona Python → {Fore.YELLOW}'Esegui come amministratore'{Style.RESET_ALL}\n")
        sys.exit(1)

    scanner = NetworkScanner()

    print(f"\n{Fore.CYAN}  Inizializzazione — prima scansione completa (può richiedere 30-60s)...{Style.RESET_ALL}\n")
    scanner.full_scan(port_scan=True)

    # Thread background per riscansione periodica leggera
    bg = threading.Thread(
        target=background_scan,
        args=(scanner, SCAN_INTERVAL),
        daemon=True
    )
    bg.start()

    show_all = False

    while True:
        clear()
        print_header(scanner)
        print_new_devices(scanner)
        print_device_table(scanner, show_all=show_all)
        print_menu()

        try:
            cmd = input(f"  {Fore.WHITE}> {Style.RESET_ALL}").strip().lower()
        except KeyboardInterrupt:
            print(f"\n{Fore.YELLOW}  Uscita.{Style.RESET_ALL}\n")
            break

        if cmd == "q":
            print(f"\n{Fore.YELLOW}  Uscita.{Style.RESET_ALL}\n")
            break
        elif cmd == "a":
            show_all = not show_all
        elif cmd.startswith("d "):
            ip = cmd[2:].strip()
            dev = scanner.devices.get(ip)
            if dev:
                clear()
                print_header(scanner)
                print_detail(dev)
                input(f"  {Fore.WHITE}[INVIO per tornare]{Style.RESET_ALL}")
            else:
                print(f"  {Fore.RED}IP non trovato: {ip}{Style.RESET_ALL}")
                time.sleep(1.5)
        elif cmd == "":
            # Refresh manuale
            scanner.full_scan(port_scan=False)
        # Qualsiasi altro tasto → refresh display


if __name__ == "__main__":
    main()
