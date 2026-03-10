"""
╔══════════════════════════════════════════════════════════════╗
║         IoT SERVER CONTROLLER - Sistema Centralizzato        ║
║         Gestione Utenti, Sensori e Dispositivi IoT           ║
╚══════════════════════════════════════════════════════════════╝
"""

import json
import time
import uuid
import random
import threading
import logging
from datetime import datetime, timedelta
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Optional
from collections import defaultdict, deque

# ─── Logging ────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s → %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("IoTServerController")


# ═══════════════════════════════════════════════════════════════
#  ENUMERAZIONI
# ═══════════════════════════════════════════════════════════════

class SensorType(Enum):
    TEMPERATURE     = "temperature"
    HUMIDITY        = "humidity"
    PRESSURE        = "pressure"
    MOTION          = "motion"
    LIGHT           = "light"
    CO2             = "co2"
    POWER_METER     = "power_meter"
    SMART_PLUG      = "smart_plug"
    DOOR_SENSOR     = "door_sensor"
    CAMERA          = "camera"

class DeviceStatus(Enum):
    ONLINE      = "online"
    OFFLINE     = "offline"
    ERROR       = "error"
    STANDBY     = "standby"
    MAINTENANCE = "maintenance"

class UserRole(Enum):
    ADMIN       = "admin"
    OPERATOR    = "operator"
    VIEWER      = "viewer"

class AlertLevel(Enum):
    INFO        = "info"
    WARNING     = "warning"
    CRITICAL    = "critical"


# ═══════════════════════════════════════════════════════════════
#  MODELLI DATI
# ═══════════════════════════════════════════════════════════════

@dataclass
class SensorReading:
    sensor_id:   str
    value:       float
    unit:        str
    timestamp:   str = field(default_factory=lambda: datetime.now().isoformat())
    quality:     str = "good"   # good | uncertain | bad

    def to_dict(self):
        return asdict(self)


@dataclass
class IoTDevice:
    device_id:      str
    name:           str
    sensor_type:    SensorType
    location:       str
    owner_id:       str
    status:         DeviceStatus = DeviceStatus.ONLINE
    ip_address:     str = ""
    firmware:       str = "1.0.0"
    last_seen:      str = field(default_factory=lambda: datetime.now().isoformat())
    readings:       deque = field(default_factory=lambda: deque(maxlen=100))
    metadata:       dict = field(default_factory=dict)

    def add_reading(self, value: float, unit: str) -> SensorReading:
        reading = SensorReading(
            sensor_id=self.device_id,
            value=round(value, 2),
            unit=unit
        )
        self.readings.append(reading)
        self.last_seen = datetime.now().isoformat()
        return reading

    def get_latest(self) -> Optional[SensorReading]:
        return self.readings[-1] if self.readings else None

    def get_average(self, n: int = 10) -> Optional[float]:
        recent = list(self.readings)[-n:]
        if not recent:
            return None
        return round(sum(r.value for r in recent) / len(recent), 2)

    def to_dict(self):
        return {
            "device_id":   self.device_id,
            "name":        self.name,
            "sensor_type": self.sensor_type.value,
            "location":    self.location,
            "owner_id":    self.owner_id,
            "status":      self.status.value,
            "ip_address":  self.ip_address,
            "firmware":    self.firmware,
            "last_seen":   self.last_seen,
            "latest":      self.get_latest().to_dict() if self.get_latest() else None,
            "avg_last_10": self.get_average(),
            "total_readings": len(self.readings),
        }


@dataclass
class User:
    user_id:    str
    username:   str
    email:      str
    role:       UserRole
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    active:     bool = True
    devices:    list = field(default_factory=list)   # lista device_id
    last_login: Optional[str] = None

    def to_dict(self):
        return {
            "user_id":    self.user_id,
            "username":   self.username,
            "email":      self.email,
            "role":       self.role.value,
            "created_at": self.created_at,
            "active":     self.active,
            "devices":    self.devices,
            "last_login": self.last_login,
            "device_count": len(self.devices),
        }


@dataclass
class Alert:
    alert_id:   str
    device_id:  str
    level:      AlertLevel
    message:    str
    value:      float
    timestamp:  str = field(default_factory=lambda: datetime.now().isoformat())
    resolved:   bool = False

    def to_dict(self):
        return asdict(self)


# ═══════════════════════════════════════════════════════════════
#  SISTEMA DI ALLARMI
# ═══════════════════════════════════════════════════════════════

class AlertManager:
    """Gestisce le soglie di allarme e gli alert attivi."""

    DEFAULT_THRESHOLDS = {
        SensorType.TEMPERATURE:  {"warning": 35.0,  "critical": 45.0,  "unit": "°C"},
        SensorType.HUMIDITY:     {"warning": 80.0,  "critical": 95.0,  "unit": "%"},
        SensorType.CO2:          {"warning": 1000,  "critical": 2000,  "unit": "ppm"},
        SensorType.PRESSURE:     {"warning": 1030,  "critical": 1050,  "unit": "hPa"},
        SensorType.LIGHT:        {"warning": 10000, "critical": 50000, "unit": "lux"},
        SensorType.POWER_METER:  {"warning": 3000,  "critical": 5000,  "unit": "W"},
    }

    def __init__(self):
        self.alerts:      list[Alert]             = []
        self.thresholds:  dict                    = self.DEFAULT_THRESHOLDS.copy()
        self._lock:       threading.Lock          = threading.Lock()

    def check_and_alert(self, device: IoTDevice, reading: SensorReading) -> Optional[Alert]:
        thresholds = self.thresholds.get(device.sensor_type)
        if not thresholds:
            return None

        level = None
        if reading.value >= thresholds["critical"]:
            level = AlertLevel.CRITICAL
        elif reading.value >= thresholds["warning"]:
            level = AlertLevel.WARNING

        if level:
            alert = Alert(
                alert_id  = str(uuid.uuid4())[:8],
                device_id = device.device_id,
                level     = level,
                message   = (f"[{level.value.upper()}] {device.name} @ {device.location}: "
                             f"{reading.value}{thresholds['unit']} "
                             f"(soglia {level.value}: {thresholds[level.value]}{thresholds['unit']})"),
                value     = reading.value,
            )
            with self._lock:
                self.alerts.append(alert)
            logger.warning(alert.message)
            return alert
        return None

    def get_active_alerts(self) -> list:
        return [a for a in self.alerts if not a.resolved]

    def resolve_alert(self, alert_id: str) -> bool:
        for a in self.alerts:
            if a.alert_id == alert_id:
                a.resolved = True
                return True
        return False

    def set_threshold(self, sensor_type: SensorType, warning: float, critical: float):
        if sensor_type in self.thresholds:
            self.thresholds[sensor_type]["warning"]  = warning
            self.thresholds[sensor_type]["critical"] = critical
            logger.info(f"Soglie aggiornate per {sensor_type.value}: warn={warning}, crit={critical}")


# ═══════════════════════════════════════════════════════════════
#  SERVER CONTROLLER PRINCIPALE
# ═══════════════════════════════════════════════════════════════

class IoTServerController:
    """
    Controller centrale del server IoT.
    Gestisce utenti, dispositivi, letture e allarmi.
    """

    def __init__(self, server_name: str = "IoT-Server-01"):
        self.server_name    = server_name
        self.start_time     = datetime.now()

        self._users:        dict[str, User]      = {}   # user_id  → User
        self._devices:      dict[str, IoTDevice] = {}   # device_id → IoTDevice
        self._user_index:   dict[str, str]       = {}   # username → user_id
        self._event_log:    deque                = deque(maxlen=500)
        self.alert_manager: AlertManager         = AlertManager()
        self._lock:         threading.Lock       = threading.Lock()
        self._sim_thread:   Optional[threading.Thread] = None
        self._running:      bool                 = False

        self._log(f"Server '{server_name}' avviato.")

    # ── Logging interno ─────────────────────────────────────────
    def _log(self, msg: str, level: str = "INFO"):
        entry = {"ts": datetime.now().isoformat(), "level": level, "msg": msg}
        self._event_log.append(entry)
        getattr(logger, level.lower(), logger.info)(msg)

    # ══════════════════════════════════════════════════════════
    #  GESTIONE UTENTI
    # ══════════════════════════════════════════════════════════

    def register_user(self, username: str, email: str, role: UserRole = UserRole.VIEWER) -> User:
        if username in self._user_index:
            raise ValueError(f"Username '{username}' già esistente.")
        user = User(
            user_id  = str(uuid.uuid4())[:12],
            username = username,
            email    = email,
            role     = role,
        )
        with self._lock:
            self._users[user.user_id]       = user
            self._user_index[username]      = user.user_id
        self._log(f"Utente registrato: {username} [{role.value}]")
        return user

    def login_user(self, username: str) -> Optional[User]:
        uid = self._user_index.get(username)
        if uid and self._users[uid].active:
            self._users[uid].last_login = datetime.now().isoformat()
            self._log(f"Login: {username}")
            return self._users[uid]
        self._log(f"Login fallito: {username}", "WARNING")
        return None

    def deactivate_user(self, username: str) -> bool:
        uid = self._user_index.get(username)
        if uid:
            self._users[uid].active = False
            self._log(f"Utente disattivato: {username}", "WARNING")
            return True
        return False

    def get_all_users(self) -> list:
        return [u.to_dict() for u in self._users.values()]

    # ══════════════════════════════════════════════════════════
    #  GESTIONE DISPOSITIVI / SENSORI
    # ══════════════════════════════════════════════════════════

    def register_device(self, name: str, sensor_type: SensorType,
                        location: str, owner_username: str,
                        ip: str = "") -> IoTDevice:
        uid = self._user_index.get(owner_username)
        if not uid:
            raise ValueError(f"Utente '{owner_username}' non trovato.")

        device = IoTDevice(
            device_id   = f"DEV-{str(uuid.uuid4())[:8].upper()}",
            name        = name,
            sensor_type = sensor_type,
            location    = location,
            owner_id    = uid,
            ip_address  = ip or f"192.168.1.{random.randint(10,254)}",
        )
        with self._lock:
            self._devices[device.device_id]   = device
            self._users[uid].devices.append(device.device_id)
        self._log(f"Dispositivo registrato: {name} [{sensor_type.value}] @ {location}")
        return device

    def remove_device(self, device_id: str) -> bool:
        device = self._devices.get(device_id)
        if device:
            with self._lock:
                user = self._users.get(device.owner_id)
                if user and device_id in user.devices:
                    user.devices.remove(device_id)
                del self._devices[device_id]
            self._log(f"Dispositivo rimosso: {device_id}", "WARNING")
            return True
        return False

    def set_device_status(self, device_id: str, status: DeviceStatus):
        if device_id in self._devices:
            self._devices[device_id].status = status
            self._log(f"Stato dispositivo {device_id} → {status.value}")

    def get_devices_by_user(self, username: str) -> list:
        uid = self._user_index.get(username)
        if not uid:
            return []
        return [self._devices[did].to_dict()
                for did in self._users[uid].devices
                if did in self._devices]

    def get_devices_by_location(self, location: str) -> list:
        return [d.to_dict() for d in self._devices.values()
                if d.location.lower() == location.lower()]

    def get_all_devices(self) -> list:
        return [d.to_dict() for d in self._devices.values()]

    # ══════════════════════════════════════════════════════════
    #  RICEZIONE DATI DAI SENSORI
    # ══════════════════════════════════════════════════════════

    def receive_data(self, device_id: str, value: float) -> dict:
        device = self._devices.get(device_id)
        if not device:
            return {"error": f"Dispositivo {device_id} non trovato"}
        if device.status == DeviceStatus.OFFLINE:
            return {"error": f"Dispositivo {device_id} è OFFLINE"}

        # Unità di misura per tipo
        units = {
            SensorType.TEMPERATURE: "°C",
            SensorType.HUMIDITY:    "%",
            SensorType.PRESSURE:    "hPa",
            SensorType.CO2:         "ppm",
            SensorType.LIGHT:       "lux",
            SensorType.MOTION:      "bool",
            SensorType.POWER_METER: "W",
            SensorType.SMART_PLUG:  "W",
            SensorType.DOOR_SENSOR: "bool",
            SensorType.CAMERA:      "fps",
        }
        unit = units.get(device.sensor_type, "?")
        reading = device.add_reading(value, unit)

        # Controllo allarmi
        alert = self.alert_manager.check_and_alert(device, reading)

        return {
            "status":  "ok",
            "device":  device_id,
            "reading": reading.to_dict(),
            "alert":   alert.to_dict() if alert else None,
        }

    # ══════════════════════════════════════════════════════════
    #  STATISTICHE E REPORT
    # ══════════════════════════════════════════════════════════

    def server_status(self) -> dict:
        uptime = datetime.now() - self.start_time
        online  = sum(1 for d in self._devices.values() if d.status == DeviceStatus.ONLINE)
        offline = sum(1 for d in self._devices.values() if d.status == DeviceStatus.OFFLINE)
        errors  = sum(1 for d in self._devices.values() if d.status == DeviceStatus.ERROR)

        return {
            "server":          self.server_name,
            "uptime":          str(uptime).split(".")[0],
            "timestamp":       datetime.now().isoformat(),
            "users_total":     len(self._users),
            "users_active":    sum(1 for u in self._users.values() if u.active),
            "devices_total":   len(self._devices),
            "devices_online":  online,
            "devices_offline": offline,
            "devices_error":   errors,
            "active_alerts":   len(self.alert_manager.get_active_alerts()),
            "events_logged":   len(self._event_log),
        }

    def network_map(self) -> dict:
        """Mappa della rete: posizioni → dispositivi."""
        net = defaultdict(list)
        for d in self._devices.values():
            net[d.location].append({
                "id":     d.device_id,
                "name":   d.name,
                "type":   d.sensor_type.value,
                "status": d.status.value,
                "ip":     d.ip_address,
            })
        return dict(net)

    def sensor_summary(self) -> list:
        """Riepilogo per tipo di sensore."""
        by_type = defaultdict(list)
        for d in self._devices.values():
            by_type[d.sensor_type].append(d)

        summary = []
        for stype, devices in by_type.items():
            vals = [d.get_latest().value for d in devices if d.get_latest()]
            summary.append({
                "type":    stype.value,
                "count":   len(devices),
                "online":  sum(1 for d in devices if d.status == DeviceStatus.ONLINE),
                "avg_val": round(sum(vals)/len(vals), 2) if vals else None,
                "min_val": min(vals) if vals else None,
                "max_val": max(vals) if vals else None,
            })
        return sorted(summary, key=lambda x: x["type"])

    def get_event_log(self, last_n: int = 20) -> list:
        return list(self._event_log)[-last_n:]

    # ══════════════════════════════════════════════════════════
    #  SIMULAZIONE DATI (thread background)
    # ══════════════════════════════════════════════════════════

    def _simulate_readings(self):
        """Genera letture simulate per tutti i dispositivi online."""
        generators = {
            SensorType.TEMPERATURE: lambda: random.gauss(22, 5),
            SensorType.HUMIDITY:    lambda: random.uniform(30, 90),
            SensorType.PRESSURE:    lambda: random.uniform(990, 1040),
            SensorType.CO2:         lambda: random.uniform(400, 1800),
            SensorType.LIGHT:       lambda: random.uniform(0, 12000),
            SensorType.MOTION:      lambda: random.choice([0, 1]),
            SensorType.POWER_METER: lambda: random.uniform(50, 4500),
            SensorType.SMART_PLUG:  lambda: random.uniform(0, 2000),
            SensorType.DOOR_SENSOR: lambda: random.choice([0, 1]),
            SensorType.CAMERA:      lambda: random.uniform(20, 30),
        }
        while self._running:
            with self._lock:
                devices = list(self._devices.values())
            for device in devices:
                if device.status == DeviceStatus.ONLINE:
                    gen = generators.get(device.sensor_type)
                    if gen:
                        val = gen()
                        self.receive_data(device.device_id, val)
            time.sleep(2)

    def start_simulation(self):
        if not self._running:
            self._running = True
            self._sim_thread = threading.Thread(
                target=self._simulate_readings, daemon=True, name="SimThread"
            )
            self._sim_thread.start()
            self._log("Simulazione dati avviata.")

    def stop_simulation(self):
        self._running = False
        self._log("Simulazione dati fermata.", "WARNING")


# ═══════════════════════════════════════════════════════════════
#  DEMO INTERATTIVA
# ═══════════════════════════════════════════════════════════════

def demo():
    print("\n" + "═"*65)
    print("   IoT SERVER CONTROLLER — Demo")
    print("═"*65 + "\n")

    server = IoTServerController("Sede-Principale-01")

    # ── Registra utenti ──────────────────────────────────────
    print("▶  Registrazione utenti...")
    admin   = server.register_user("admin_luca",   "luca@azienda.it",   UserRole.ADMIN)
    op1     = server.register_user("mario_ops",    "mario@azienda.it",  UserRole.OPERATOR)
    op2     = server.register_user("sara_tech",    "sara@azienda.it",   UserRole.OPERATOR)
    viewer  = server.register_user("guest_viewer", "guest@azienda.it",  UserRole.VIEWER)

    # ── Registra dispositivi ─────────────────────────────────
    print("▶  Registrazione dispositivi IoT...")
    devices_cfg = [
        ("Termometro Sala Server",   SensorType.TEMPERATURE, "Sala Server",   "admin_luca"),
        ("Umidità Sala Server",      SensorType.HUMIDITY,    "Sala Server",   "admin_luca"),
        ("Rilevatore CO2 Ufficio A", SensorType.CO2,         "Ufficio A",     "mario_ops"),
        ("Luce Ufficio A",           SensorType.LIGHT,       "Ufficio A",     "mario_ops"),
        ("Termometro Ufficio B",     SensorType.TEMPERATURE, "Ufficio B",     "sara_tech"),
        ("Sensore Movimento Ingresso",SensorType.MOTION,     "Ingresso",      "sara_tech"),
        ("Porta Principale",         SensorType.DOOR_SENSOR, "Ingresso",      "admin_luca"),
        ("Contatore Energia Totale", SensorType.POWER_METER, "Quadro Elettrico","admin_luca"),
        ("Smart Plug Stampante",     SensorType.SMART_PLUG,  "Ufficio A",     "mario_ops"),
        ("Camera Parcheggio",        SensorType.CAMERA,      "Esterno",       "admin_luca"),
        ("Pressione Atmosferica",    SensorType.PRESSURE,    "Tetto",         "sara_tech"),
        ("Termometro Magazzino",     SensorType.TEMPERATURE, "Magazzino",     "mario_ops"),
    ]
    registered_devices = []
    for name, stype, loc, owner in devices_cfg:
        dev = server.register_device(name, stype, loc, owner)
        registered_devices.append(dev)

    # ── Avvia simulazione ────────────────────────────────────
    print("▶  Avvio simulazione dati (5 secondi)...")
    server.start_simulation()
    time.sleep(5)
    server.stop_simulation()

    # ── Stampa stato server ──────────────────────────────────
    status = server.server_status()
    print("\n" + "─"*50)
    print("  📊 STATO DEL SERVER")
    print("─"*50)
    for k, v in status.items():
        print(f"  {k:<22} : {v}")

    # ── Mappa di rete ────────────────────────────────────────
    print("\n" + "─"*50)
    print("  🌐 MAPPA DI RETE (per location)")
    print("─"*50)
    net = server.network_map()
    for location, devs in net.items():
        print(f"\n  📍 {location}  ({len(devs)} dispositivi)")
        for d in devs:
            icon = {"online":"🟢","offline":"🔴","error":"🟡"}.get(d["status"],"⚪")
            print(f"     {icon} [{d['type']:<12}] {d['name']:<30} {d['ip']}")

    # ── Riepilogo sensori ────────────────────────────────────
    print("\n" + "─"*50)
    print("  📡 RIEPILOGO PER TIPO SENSORE")
    print("─"*50)
    print(f"  {'Tipo':<16} {'Totale':>6} {'Online':>7} {'Media':>9} {'Min':>8} {'Max':>8}")
    print("  " + "-"*58)
    for s in server.sensor_summary():
        avg = f"{s['avg_val']:.1f}" if s['avg_val'] is not None else "—"
        mn  = f"{s['min_val']:.1f}" if s['min_val'] is not None else "—"
        mx  = f"{s['max_val']:.1f}" if s['max_val'] is not None else "—"
        print(f"  {s['type']:<16} {s['count']:>6} {s['online']:>7} {avg:>9} {mn:>8} {mx:>8}")

    # ── Utenti e loro dispositivi ────────────────────────────
    print("\n" + "─"*50)
    print("  👥 UTENTI REGISTRATI")
    print("─"*50)
    for u in server.get_all_users():
        role_icon = {"admin":"🔑","operator":"🔧","viewer":"👁"}.get(u["role"],"?")
        print(f"  {role_icon} {u['username']:<20} {u['email']:<30} "
              f"dispositivi: {u['device_count']}")

    # ── Alert attivi ─────────────────────────────────────────
    alerts = server.alert_manager.get_active_alerts()
    print(f"\n" + "─"*50)
    print(f"  🚨 ALERT ATTIVI ({len(alerts)})")
    print("─"*50)
    if alerts:
        for a in alerts[-8:]:
            icon = "🔴" if a.level == AlertLevel.CRITICAL else "🟡"
            print(f"  {icon} [{a.timestamp[11:19]}] {a.message}")
    else:
        print("  ✅ Nessun alert attivo.")

    # ── Dispositivi utente specifico ─────────────────────────
    print("\n" + "─"*50)
    print("  🔧 DISPOSITIVI DI mario_ops")
    print("─"*50)
    for d in server.get_devices_by_user("mario_ops"):
        latest = d["latest"]
        val_str = f"{latest['value']} {latest['unit']}" if latest else "—"
        print(f"  • {d['name']:<35} ultimo: {val_str}")

    # ── Invio manuale dato anomalo ───────────────────────────
    print("\n" + "─"*50)
    print("  🧪 TEST: Invio lettura anomala (Temp=50°C)")
    print("─"*50)
    first_temp = next(
        (d for d in registered_devices if d.sensor_type == SensorType.TEMPERATURE), None
    )
    if first_temp:
        result = server.receive_data(first_temp.device_id, 50.0)
        if result.get("alert"):
            a = result["alert"]
            print(f"  ⚠  Alert generato: {a['message']}")
        else:
            print(f"  ✅ Lettura registrata, nessun alert.")

    # ── Log eventi ───────────────────────────────────────────
    print("\n" + "─"*50)
    print("  📋 ULTIMI 8 EVENTI LOG")
    print("─"*50)
    for entry in server.get_event_log(last_n=8):
        lvl_icon = {"INFO":"ℹ","WARNING":"⚠","ERROR":"✖"}.get(entry["level"],"•")
        print(f"  {lvl_icon} [{entry['ts'][11:19]}] {entry['msg']}")

    print("\n" + "═"*65)
    print("  ✅  Demo completata.")
    print("═"*65 + "\n")

    return server


if __name__ == "__main__":
    server = demo()
