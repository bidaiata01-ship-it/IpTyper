#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
meen.py - "who's this on my network?"
Guess what a LAN device is (Windows / macOS / iPhone / Android / Linux / router / console)
from the terminal only. Pure Python standard library, no root/admin needed.

  python meen.py 192.168.1.23     identify one device
  python meen.py --scan           find every device on your network and guess each one
  python meen.py --scan 10.0.0.0/24
  python meen.py --update-oui     download the MAC-vendor database once (then works offline)
  python meen.py --watch          live monitor: colored alerts when devices join / leave / change IP
  python meen.py --CHeaders 3     3 randomly generated browser header sets
  python meen.py --CHeaders --browser firefox --mobile --format curl
  python meen.py --gq             QR code of your current Wi-Fi (scan it to join)
  python meen.py --share file.pdf send a file/folder to your phone: scan the QR, it downloads
  python meen.py --lag            live check: is the lag from your Wi-Fi or your provider?

How it guesses (each clue adds points to a candidate OS):
  * TTL of the ping reply      Windows starts at 128, Apple/Android/Linux at 64, routers often 255
  * MAC address -> maker       Apple, Samsung, Xiaomi, Intel, TP-Link ...
  * Random (private) MAC       modern phones hide their real MAC on Wi-Fi
  * Open ports                 135/445/3389 = Windows, 62078 = iPhone/iPad, 5555 = Android ...
  * NetBIOS name (UDP 137)     Windows PCs answer with their computer name
  * mDNS / Bonjour (UDP 5353)  Apple devices answer with names like "Ahmeds-iPhone.local"
                               and Macs even tell their model (MacBookPro18,3)
  * Reverse DNS from router    DHCP names like "Galaxy-S23" or "DESKTOP-4KQ2M1"

Only use it on networks you own or are allowed to test.
"""
import argparse
import concurrent.futures as cf
import csv
import ipaddress
import json
import os
import platform
import random
import re
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OUI_FILE = os.path.join(HERE, "oui.csv")
CACHE_FILE = os.path.join(HERE, ".meen_vendor_cache.json")
OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
IS_WIN = os.name == "nt"
IS_WSL = "microsoft" in platform.uname().release.lower()

# ----------------------------------------------------------------- colors
if IS_WIN:
    os.system("")  # turns on ANSI colors in Windows 10+ consoles
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")   # bars, QR blocks, Arabic file names
    except Exception:
        pass
USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
_C = dict(r="\033[91m", g="\033[92m", y="\033[93m", b="\033[94m", m="\033[95m",
          c="\033[96m", w="\033[97m", d="\033[2m", B="\033[1m",
          # background "badges" for --watch events
          G="\033[42;30m", R="\033[41;97m", Y="\033[43;30m", M="\033[45;97m", C="\033[46;30m")


def col(text, *styles):
    if not USE_COLOR:
        return str(text)
    return "".join(_C[s] for s in styles) + str(text) + "\033[0m"


def run(cmd, timeout=5):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="ignore",
                              timeout=timeout).stdout
    except Exception:
        return ""


# ----------------------------------------------------------------- ping / TTL
def ping(ip, timeout=1.0):
    """Return the TTL of the echo reply, or None if no reply."""
    if IS_WIN:
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    elif sys.platform == "darwin":
        cmd = ["ping", "-c", "1", "-t", str(max(1, int(timeout))), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), ip]
    m = re.search(r"ttl[=:]\s*(\d+)", run(cmd, timeout + 2), re.I)
    return int(m.group(1)) if m else None


# ----------------------------------------------------------------- ARP / MAC
_MAC_RE = re.compile(r"\b([0-9a-f]{1,2}[:-]){5}[0-9a-f]{1,2}\b", re.I)


def norm_mac(mac):
    parts = re.split(r"[:-]", mac.lower())
    return ":".join(p.zfill(2) for p in parts)


def arp_table():
    """ip -> mac from the OS neighbour cache."""
    table = {}
    if not IS_WIN and os.path.exists("/proc/net/arp"):
        try:
            with open("/proc/net/arp") as f:
                for line in f.read().splitlines()[1:]:
                    p = line.split()
                    if len(p) >= 4 and p[3] != "00:00:00:00:00:00":
                        table[p[0]] = p[3].lower()
        except Exception:
            pass
    if not table:
        for line in run(["arp", "-a"]).splitlines():
            ipm = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
            mm = _MAC_RE.search(line)
            if ipm and mm:
                table[ipm.group(1)] = norm_mac(mm.group(0))
    # drop broadcast / multicast entries
    return {ip: mac for ip, mac in table.items()
            if mac != "ff:ff:ff:ff:ff:ff" and not mac.startswith("01:00:5e")}


def is_random_mac(mac):
    """Locally-administered bit set -> randomized 'private Wi-Fi address'."""
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except Exception:
        return False


# ----------------------------------------------------------------- MAC vendor
_oui_db = None
_cache = None
_last_api = 0.0


def load_oui():
    global _oui_db
    if _oui_db is None:
        _oui_db = {}
        if os.path.exists(OUI_FILE):
            with open(OUI_FILE, newline="", encoding="utf-8", errors="ignore") as f:
                for row in csv.reader(f):
                    if len(row) >= 3 and len(row[1]) == 6:
                        _oui_db[row[1].upper()] = row[2].strip()
    return _oui_db


def _load_cache():
    global _cache
    if _cache is None:
        try:
            with open(CACHE_FILE, encoding="utf-8") as f:
                _cache = json.load(f)
        except Exception:
            _cache = {}
    return _cache


def _save_cache():
    try:
        with open(CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(_cache, f)
    except Exception:
        pass


def vendor_of(mac, online=True):
    if not mac or is_random_mac(mac):
        return None
    key = mac.replace(":", "").upper()[:6]
    db = load_oui()
    if key in db:
        return db[key]
    cache = _load_cache()
    if key in cache:
        return cache[key] or None
    if not online:
        return None
    global _last_api
    wait = 1.1 - (time.time() - _last_api)  # free API allows ~1 request/second
    if wait > 0:
        time.sleep(wait)
    try:
        req = urllib.request.Request("https://api.macvendors.com/" + mac,
                                     headers={"User-Agent": "meen/1.0"})
        with urllib.request.urlopen(req, timeout=4) as r:
            v = r.read().decode("utf-8", "ignore").strip()
    except urllib.error.HTTPError as e:
        v = "" if e.code == 404 else None
    except Exception:
        v = None
    _last_api = time.time()
    if v is not None:
        cache[key] = v
        _save_cache()
    return v or None


def update_oui():
    print("Downloading IEEE vendor list ...")
    req = urllib.request.Request(OUI_URL, headers={"User-Agent": "Mozilla/5.0 meen/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read()
    with open(OUI_FILE, "wb") as f:
        f.write(data)
    print(col(f"Saved {len(data) // 1024} KB to {OUI_FILE} - vendor lookups now work offline.", "g"))


# ----------------------------------------------------------------- TCP ports
PORTS = {
    135: "msrpc", 139: "netbios", 445: "smb", 3389: "rdp", 5985: "winrm",
    22: "ssh", 548: "afp", 5000: "airplay", 7000: "airplay", 62078: "iphone-sync",
    5555: "adb", 8008: "cast", 8009: "cast", 53: "dns", 80: "http", 443: "https",
    9100: "printer", 631: "ipp", 554: "rtsp", 5900: "vnc", 1900: "upnp",
}


def tcp_open(ip, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((ip, port)) == 0
    except Exception:
        return False
    finally:
        s.close()


def open_ports(ip, timeout=0.6):
    with cf.ThreadPoolExecutor(len(PORTS)) as ex:
        res = list(ex.map(lambda p: tcp_open(ip, p, timeout), PORTS))
    return [p for p, ok in zip(PORTS, res) if ok]


# ----------------------------------------------------------------- NetBIOS (UDP 137)
def parse_nbstat(data):
    """Parse a NetBIOS node-status reply -> {'name':..., 'group':...}."""
    off = 12 + 34 + 10          # header + answer name + type/class/ttl/rdlength
    count = data[off]
    off += 1
    name = group = None
    for _ in range(count):
        raw = data[off:off + 18]
        if len(raw) < 18:
            break
        nm = raw[:15].decode("ascii", "ignore").strip()
        suffix = raw[15]
        is_group = struct.unpack(">H", raw[16:18])[0] & 0x8000
        if suffix == 0x00 and not is_group and not name:
            name = nm
        elif suffix == 0x00 and is_group and not group:
            group = nm
        off += 18
    return {"name": name, "group": group} if (name or group) else None


def netbios(ip, timeout=1.0):
    tid = random.randint(0, 0xFFFF)
    qname = b"\x20" + b"CK" + b"A" * 30 + b"\x00"      # "*" encoded, padded with NULs
    pkt = struct.pack(">HHHHHH", tid, 0, 1, 0, 0, 0) + qname + struct.pack(">HH", 0x21, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (ip, 137))
        data, _ = s.recvfrom(2048)
        return parse_nbstat(data)
    except Exception:
        return None
    finally:
        s.close()


# ----------------------------------------------------------------- mDNS / Bonjour (UDP 5353)
def encode_name(name):
    out = b""
    for label in name.strip(".").split("."):
        b = label.encode("utf-8")
        out += bytes([len(b)]) + b
    return out + b"\x00"


def read_name(data, off):
    labels, end, hops = [], None, 0
    while hops < 60:
        hops += 1
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            if end is None:
                end = off + 2
            off = struct.unpack(">H", data[off:off + 2])[0] & 0x3FFF
            continue
        labels.append(data[off + 1:off + 1 + ln].decode("utf-8", "ignore"))
        off += 1 + ln
    return ".".join(labels), (end if end is not None else off)


def parse_records(data):
    """DNS message -> list of (name, type, value) for every answer/authority/additional RR."""
    recs = []
    qd, an, ns, ar = struct.unpack(">HHHH", data[4:12])
    off = 12
    for _ in range(qd):
        _, off = read_name(data, off)
        off += 4
    for _ in range(an + ns + ar):
        name, off = read_name(data, off)
        typ, _cls, _ttl, rdl = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        rd = data[off:off + rdl]
        if typ == 12:                                   # PTR
            val = read_name(data, off)[0]
        elif typ == 16:                                 # TXT
            val, i = [], 0
            while i < len(rd):
                ln = rd[i]
                val.append(rd[i + 1:i + 1 + ln].decode("utf-8", "ignore"))
                i += 1 + ln
        elif typ == 1 and rdl == 4:                     # A
            val = socket.inet_ntoa(rd)
        elif typ == 33:                                 # SRV
            val = read_name(data, off + 6)[0]
        else:
            val = None
        recs.append((name, typ, val))
        off += rdl
    return recs


def mdns_query(ip, qname, qtype, timeout=1.0):
    tid = random.randint(1, 0xFFFF)
    pkt = struct.pack(">HHHHHH", tid, 0, 1, 0, 0, 0) + encode_name(qname) + struct.pack(">HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (ip, 5353))
        data, _ = s.recvfrom(9000)
        return parse_records(data)
    except Exception:
        return []
    finally:
        s.close()


def mdns_info(ip):
    info = {}
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    for _n, t, v in mdns_query(ip, rev, 12):
        if t == 12 and v:
            info["host"] = v
            break
    if not info:
        return None              # nothing speaks Bonjour here, skip the model query
    recs = mdns_query(ip, "_device-info._tcp.local", 12)
    instances = [v for _n, t, v in recs if t == 12 and v]
    txts = [v for _n, t, v in recs if t == 16 and v]
    if not txts and instances:
        txts = [v for _n, t, v in mdns_query(ip, instances[0], 16) if t == 16 and v]
    for txt in txts:
        for kv in txt:
            if kv.lower().startswith("model="):
                info["model"] = kv[6:]
    return info


# ----------------------------------------------------------------- reverse DNS
_rdns_pool = cf.ThreadPoolExecutor(32)


def rdns(ip, timeout=1.5):
    f = _rdns_pool.submit(socket.gethostbyaddr, ip)
    try:
        name = f.result(timeout=timeout)[0]
        return None if name == ip else name
    except Exception:
        return None


# ----------------------------------------------------------------- network helpers
def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))   # no packet is actually sent
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def default_gateway():
    try:
        if IS_WIN:
            m = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)",
                          run(["route", "print", "-4", "0.0.0.0"]), re.M)
            return m.group(1) if m else None
        if os.path.exists("/proc/net/route"):
            with open("/proc/net/route") as f:
                for line in f.read().splitlines()[1:]:
                    p = line.split()
                    if p[1] == "00000000" and int(p[3], 16) & 2:
                        return socket.inet_ntoa(struct.pack("<I", int(p[2], 16)))
        m = re.search(r"^default\s+(\d+\.\d+\.\d+\.\d+)", run(["netstat", "-rn"]), re.M)
        return m.group(1) if m else None
    except Exception:
        return None


# ----------------------------------------------------------------- the guessing brain
CATS = ["Windows", "macOS", "iPhone/iPad", "Android", "Linux", "Router/IoT", "Console"]

NAME_HINTS = [
    (r"iphone|ipad|ipod", "iPhone/iPad", 7),
    (r"macbook|imac|mac-?mini|mac-?pro|mac-?studio|\bmac\b", "macOS", 7),
    (r"android|galaxy|\bsm-[a-z]\d|redmi|xiaomi|\bmi-|poco|pixel|oneplus|honor|oppo|vivo|realme|infinix|tecno", "Android", 6),
    (r"^desktop-|^laptop-|windows|\bwin-", "Windows", 6),
    (r"raspberry|ubuntu|debian|fedora|kali|archlinux|\bpi\b", "Linux", 5),
    (r"router|gateway|modem|\bstc\b|mobily|zain|archer|tplink|tp-link|fritz|\bhg\d|dlink|netgear|tv\b|chromecast|printer", "Router/IoT", 5),
    (r"playstation|\bps[345]\b|xbox|nintendo|switch", "Console", 6),
]

MODEL_HINTS = [
    (r"^(macbook|imac|macmini|macpro|mac\d)", "macOS", 8),
    (r"^(iphone|ipad|ipod)", "iPhone/iPad", 8),
    (r"^(appletv|audioaccessory|homepod)", "Router/IoT", 8),
]

VENDOR_HINTS = [
    (r"\bapple\b", {"macOS": 3, "iPhone/iPad": 3}),
    (r"samsung|xiaomi|huawei device|oppo|vivo|oneplus|realme|motorola|honor|google|nothing tech|transsion|hmd global", {"Android": 4}),
    (r"intel|realtek|dell|hewlett|\bhp inc|lenovo|asustek|micro-star|gigabyte|liteon|azurewave|microsoft|qualcomm atheros|rivet|chicony|wistron|compal|quanta|hon hai", {"Windows": 3, "Linux": 1}),
    (r"raspberry", {"Linux": 6}),
    (r"tp-link|zte|netgear|d-link|ubiquiti|cisco|mikrotik|arris|sagemcom|technicolor|nokia|tenda|linksys|huawei technologies|fiberhome|zyxel", {"Router/IoT": 4}),
    (r"espressif|tuya|amazon|sonos|roku|hikvision|dahua|lg electronics|tcl|hisense|canon|epson|brother", {"Router/IoT": 4}),
    (r"sony interactive|nintendo", {"Console": 6}),
]


def guess(ev):
    s = dict.fromkeys(CATS, 0.0)
    why = []

    def add(cat, pts, reason):
        s[cat] += pts
        why.append(reason)

    ttl, ports = ev.get("ttl"), set(ev.get("ports") or [])
    unixy = ["macOS", "iPhone/iPad", "Android", "Linux"]

    if ev.get("is_gateway"):
        add("Router/IoT", 8, "it is your default gateway (the router)")
    if ttl:
        if 64 < ttl <= 128:
            add("Windows", 4, f"TTL {ttl} -> starts at 128 = Windows")
        elif ttl <= 64:
            for c in unixy:
                s[c] += 1.5
            why.append(f"TTL {ttl} -> starts at 64 = Apple/Android/Linux family")
        else:
            add("Router/IoT", 3, f"TTL {ttl} -> starts at 255 = router / network gear")

    if 62078 in ports:
        add("iPhone/iPad", 8, "port 62078 open (iPhone/iPad sync service)")
    if 135 in ports:
        add("Windows", 5, "port 135 open (Windows RPC)")
    if 3389 in ports:
        add("Windows", 4, "port 3389 open (Remote Desktop)")
    if 5985 in ports:
        add("Windows", 3, "port 5985 open (WinRM)")
    if 445 in ports or 139 in ports:
        if ttl and ttl <= 64:
            s["macOS"] += 1
            s["Linux"] += 1
            why.append("file sharing (SMB) with TTL 64 -> Mac or Linux/Samba")
        else:
            add("Windows", 2, "file sharing (SMB) open")
    if 548 in ports:
        add("macOS", 4, "port 548 open (Apple file sharing)")
    if (5000 in ports or 7000 in ports) and 62078 not in ports:
        add("macOS", 2, "AirPlay receiver ports open")
    if 5555 in ports:
        add("Android", 5, "port 5555 open (Android debug / ADB)")
    if 8008 in ports or 8009 in ports:
        add("Router/IoT", 4, "Google Cast ports open (TV / Chromecast)")
    if 22 in ports and ttl and ttl <= 64:
        s["Linux"] += 2
        s["macOS"] += 1
        why.append("SSH open with TTL 64 -> Linux (or a Mac)")
    if 9100 in ports or 631 in ports:
        add("Router/IoT", 4, "printer ports open")
    if 53 in ports:
        add("Router/IoT", 3, "DNS server port open (routers do this)")

    nb = ev.get("netbios")
    if nb:
        if ttl and ttl <= 64:
            add("Linux", 1, "answers NetBIOS but TTL 64 -> Samba box")
        else:
            add("Windows", 3, f"answers NetBIOS as '{nb.get('name') or nb.get('group')}'")

    model = (ev.get("model") or "").lower()
    for rx, cat, pts in MODEL_HINTS:
        if model and re.search(rx, model):
            add(cat, pts, f"Bonjour model = {ev['model']}")
    if ev.get("mdns_host") and not model:
        for c in ("macOS", "iPhone/iPad"):
            s[c] += 1
        why.append("answers Bonjour/mDNS (very common on Apple)")

    names = " ".join(filter(None, [ev.get("mdns_host"), ev.get("dns_name"),
                                   (nb or {}).get("name")])).lower()
    for rx, cat, pts in NAME_HINTS:
        if names and re.search(rx, names):
            add(cat, pts, f"device name looks like {cat}")

    vendor = (ev.get("vendor") or "").lower()
    for rx, pts_map in VENDOR_HINTS:
        if vendor and re.search(rx, vendor):
            for c, p in pts_map.items():
                s[c] += p
            why.append(f"network card made by {ev['vendor']}")
            break

    if ev.get("random_mac"):
        s["iPhone/iPad"] += 2.5
        s["Android"] += 2.5
        s["Windows"] += 0.5
        why.append("random/private MAC -> almost always a phone or tablet")

    ranked = sorted(s.items(), key=lambda kv: kv[1], reverse=True)
    (top, a), (second, b) = ranked[0], ranked[1]
    if a <= 0:
        return "Unknown", "none", why, s
    label = top
    if {top, second} == {"iPhone/iPad", "Android"} and abs(a - b) < 1:
        label = "Phone (iPhone or Android)"
    elif {top, second} == {"macOS", "iPhone/iPad"} and abs(a - b) < 1:
        label = "Apple device (Mac or iPhone)"
    gap = a - b
    conf = "high" if a >= 7 and gap >= 3 else "medium" if gap >= 1.5 else "low"
    if label != top:
        conf = "medium" if a >= 4 else "low"
    return label, conf, why, s


# ----------------------------------------------------------------- collect evidence
def identify(ip, online=True, gateway=None, arp=None):
    ev = {"ip": ip}
    with cf.ThreadPoolExecutor(5) as ex:
        f_ttl = ex.submit(ping, ip)
        f_ports = ex.submit(open_ports, ip)
        f_nb = ex.submit(netbios, ip)
        f_md = ex.submit(mdns_info, ip)
        f_dns = ex.submit(rdns, ip)
        ev["ttl"] = f_ttl.result()
        ev["ports"] = f_ports.result()
        ev["netbios"] = f_nb.result()
        md = f_md.result() or {}
        ev["mdns_host"], ev["model"] = md.get("host"), md.get("model")
        ev["dns_name"] = f_dns.result()
    if arp is None or ip not in arp:
        arp = arp_table()                 # the ping above filled the ARP cache
    mac = arp.get(ip)
    ev["mac"] = mac
    ev["random_mac"] = bool(mac and is_random_mac(mac))
    ev["vendor"] = vendor_of(mac, online) if mac else None
    ev["is_gateway"] = ip == (gateway if gateway is not None else default_gateway())
    ev["guess"], ev["confidence"], ev["why"], ev["scores"] = guess(ev)
    return ev


# ----------------------------------------------------------------- output
CAT_COLOR = {"Windows": "b", "macOS": "c", "iPhone/iPad": "c", "Android": "g",
             "Linux": "y", "Router/IoT": "m", "Console": "r"}
CONF_COLOR = {"high": "g", "medium": "y", "low": "r", "none": "d"}


def guess_color(label):
    for k, v in CAT_COLOR.items():
        if label.startswith(k.split("/")[0]):
            return v
    return "g" if label.startswith("Phone") else "c" if label.startswith("Apple") else "d"


def show(ev):
    dash = col("-", "d")
    print()
    print(col(f"  >> {ev['ip']}", "B"))
    mac = ev["mac"] or col("not found (another subnet, or this is you)", "d")
    if ev["random_mac"]:
        mac += col("  (random/private MAC)", "y")
    print(f"  MAC       : {mac}")
    print(f"  Vendor    : {ev['vendor'] or dash}")
    print(f"  TTL       : {ev['ttl'] or col('no ping reply (firewall or asleep)', 'd')}")
    names = [n for n in (ev["mdns_host"], ev["dns_name"]) if n]
    if ev["netbios"]:
        nb = ev["netbios"]
        names.append(f"{nb.get('name') or '?'} (workgroup {nb.get('group') or '?'})")
    print(f"  Name      : {' | '.join(names) if names else dash}")
    if ev["model"]:
        print(f"  Model     : {ev['model']}")
    ports = ", ".join(f"{p}/{PORTS[p]}" for p in ev["ports"])
    print(f"  Open ports: {ports or dash}")
    print("  " + col("-" * 44, "d"))
    g = ev["guess"]
    print(f"  Verdict   : {col(g, 'B', guess_color(g))}   "
          f"confidence: {col(ev['confidence'], CONF_COLOR[ev['confidence']])}")
    for w in ev["why"]:
        print(col(f"     + {w}", "d"))
    if g == "Unknown":
        print(col("     The device gave no clues. Phones that are locked/asleep often answer nothing;"
                  " wake it up and try again.", "y"))
    print()


def show_table(rows):
    print()
    hdr = f"  {'IP':<16}{'MAC':<19}{'Vendor':<24}{'Guess':<28}Name"
    print(col(hdr, "B"))
    print(col("  " + "-" * (len(hdr) + 6), "d"))
    for ev in rows:
        name = ev["mdns_host"] or ev["dns_name"] or ((ev["netbios"] or {}).get("name")) or ""
        vendor = (ev["vendor"] or ("(private MAC)" if ev["random_mac"] else ""))[:22]
        g = f"{ev['guess']} ({ev['confidence']})"
        print(f"  {ev['ip']:<16}{(ev['mac'] or '-'):<19}{vendor:<24}"
              f"{col(f'{g:<28}', guess_color(ev['guess']))}{name}")
    print()


# ----------------------------------------------------------------- scan
def _poke(ip):
    """A tiny UDP packet forces the OS to ARP the host even if it blocks ping."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b"\x00", (ip, 9))
        s.close()
    except Exception:
        pass


def ip_key(ip):
    return tuple(map(int, ip.split(".")))


def resolve_range(cidr):
    me = local_ip()
    if cidr == "auto":
        cidr = str(ipaddress.ip_network(me + "/24", strict=False))
    net = ipaddress.ip_network(cidr, strict=False)
    hosts = [str(h) for h in net.hosts()]
    if len(hosts) > 1024:
        sys.exit("That range is too big; use a /22 or smaller.")
    return cidr, hosts, me


def sweep(hosts, me):
    """One pass over the range -> (sorted list of live IPs, arp table)."""
    for h in hosts:
        _poke(h)
    with cf.ThreadPoolExecutor(64) as ex:
        ttls = dict(zip(hosts, ex.map(lambda h: ping(h, 1.0), hosts)))
    time.sleep(0.5)
    arp = arp_table()
    hs = set(hosts)
    alive = {h for h, t in ttls.items() if t} | {h for h in arp if h in hs}
    alive.discard(me)
    return sorted(alive, key=ip_key), arp


def scan(cidr, online=True):
    cidr, hosts, me = resolve_range(cidr)
    print(col(f"  Scanning {cidr} ({len(hosts)} addresses) from {me} ...", "c"))
    alive, arp = sweep(hosts, me)
    print(col(f"  Found {len(alive)} device(s). Fingerprinting ...", "c"))
    gw = default_gateway()
    with cf.ThreadPoolExecutor(16) as ex:
        rows = list(ex.map(lambda h: identify(h, online=False, gateway=gw, arp=arp), alive))
    if online:   # vendor API is rate-limited, so look vendors up one by one afterwards
        for ev in rows:
            if ev["mac"] and not ev["vendor"] and not ev["random_mac"]:
                ev["vendor"] = vendor_of(ev["mac"], True)
                ev["guess"], ev["confidence"], ev["why"], ev["scores"] = guess(ev)
    return rows


# ----------------------------------------------------------------- watch
KNOWN_FILE = os.path.join(HERE, ".meen_known.json")


def _now():
    return time.strftime("%H:%M:%S")


def _status(text):
    """Rewrite the bottom status line in place."""
    if USE_COLOR:
        sys.stdout.write("\r\033[K" + col(text, "d"))
        sys.stdout.flush()


def _clear_status():
    if USE_COLOR:
        sys.stdout.write("\r\033[K")


def _describe(ev):
    name = ev["mdns_host"] or ev["dns_name"] or ((ev["netbios"] or {}).get("name")) or ""
    extra = []
    if ev["vendor"]:
        extra.append(ev["vendor"][:28])
    elif ev["random_mac"]:
        extra.append("private MAC")
    tail = col(f"  {name}" if name else "", "w") + col(f"  ({', '.join(extra)})" if extra else "", "d")
    g = ev["guess"]
    return f"{ev['ip']:<16}{col(f'{g:<27}', 'B', guess_color(g))}{tail}"


def _event(badge, style, text, bell=False):
    _clear_status()
    print(f"  {col(_now(), 'd')}  {col(f' {badge:<9}', style)}  {text}" + ("\a" if bell else ""))


def watch(cidr, interval=15, online=True, gone_after=3, bell=True):
    cidr, hosts, me = resolve_range(cidr)
    gw = default_gateway()
    try:
        with open(KNOWN_FILE, encoding="utf-8") as f:
            known = json.load(f)          # mac/ip -> {"first_seen", "name", "guess"}
    except Exception:
        known = {}

    def remember(key, ev):
        if key not in known:
            known[key] = {"first_seen": time.strftime("%Y-%m-%d %H:%M"),
                          "name": ev["mdns_host"] or ev["dns_name"], "guess": ev["guess"]}
            try:
                with open(KNOWN_FILE, "w", encoding="utf-8") as f:
                    json.dump(known, f, indent=1)
            except Exception:
                pass

    def fingerprint(ips, arp):
        with cf.ThreadPoolExecutor(16) as ex:
            evs = list(ex.map(lambda h: identify(h, online=False, gateway=gw, arp=arp), ips))
        if online:
            for ev in evs:
                if ev["mac"] and not ev["vendor"] and not ev["random_mac"]:
                    ev["vendor"] = vendor_of(ev["mac"], True)
                    ev["guess"], ev["confidence"], ev["why"], ev["scores"] = guess(ev)
        return evs

    print(col(f"\n  Watching {cidr} from {me} - checking every {interval}s.  Ctrl+C to stop.", "c"))
    legend = "  ".join(col(k, "B", v) for k, v in CAT_COLOR.items())
    print("  " + legend)
    print("  " + "  ".join([col(" NEW ", "M") + " never seen before", col(" JOINED ", "G") + " came back",
                           col(" LEFT ", "R") + " gone", col(" MOVED ", "Y") + " changed IP"]))
    print()

    present = {}                          # key -> {"ip", "ev", "missed"}
    alive, arp = sweep(hosts, me)
    first = True
    while True:
        seen_keys = set()
        new_ips = []
        for ip in alive:
            key = arp.get(ip) or ip       # follow devices by MAC so IP changes are caught
            seen_keys.add(key)
            if key in present:
                p = present[key]
                p["missed"] = 0
                if p["ip"] != ip:
                    _event("MOVED", "Y", f"{p['ip']} -> {_describe(dict(p['ev'], ip=ip))}")
                    p["ip"] = p["ev"]["ip"] = ip
            else:
                new_ips.append((key, ip))

        if new_ips:
            evs = fingerprint([ip for _, ip in new_ips], arp)
            for (key, ip), ev in sorted(zip(new_ips, evs), key=lambda x: ip_key(x[0][1])):
                present[key] = {"ip": ip, "ev": ev, "missed": 0}
                if first:
                    _event("ONLINE", "C", _describe(ev))
                elif key not in known:
                    _event("NEW", "M", _describe(ev) + col("   <- never seen before!", "B", "m"), bell)
                else:
                    _event("JOINED", "G", _describe(ev))
                remember(key, ev)

        for key in list(present):
            if key not in seen_keys:
                present[key]["missed"] += 1
                if present[key]["missed"] >= gone_after:
                    _event("LEFT", "R", _describe(present[key]["ev"]))
                    del present[key]

        if first:
            print(col(f"  {'-' * 60}\n  {len(present)} device(s) online. Waiting for changes ...\n", "d"))
            first = False

        for left in range(interval, 0, -1):
            _status(f"  [{_now()}] {len(present)} online - next check in {left:>2}s")
            time.sleep(1)
        _status(f"  [{_now()}] {len(present)} online - checking ...")
        alive, arp = sweep(hosts, me)


# ----------------------------------------------------------------- --CHeaders (random headers)
# Nothing here is copied from a list of real header sets: every value is assembled from parts
# (versions, build numbers, phone models, language mixes, GREASE brands) chosen at random,
# while keeping each set self-consistent (a Chrome UA gets Chrome client hints, etc).
_rng = random.SystemRandom()


def _grease_brand():
    """Chromium's fake 'Not A Brand' entry is randomized on purpose - so we randomize it too."""
    p = _rng.choice(" ()-./:;=?_")
    q = _rng.choice(" ()-./:;=?_")
    return f"Not{p}A{q}Brand", _rng.choice(["8", "24", "99"])


def _win_os():
    return "Windows NT 10.0; Win64; x64"


def _mac_os(safari=False):
    if safari:
        return f"Macintosh; Intel Mac OS X 10_15_{_rng.randint(6, 7)}"
    return "Macintosh; Intel Mac OS X 10_15_7"


def _android_model():
    kind = _rng.randint(0, 3)
    L = "ABCDEFGHJKLMNPRSTUVWXYZ"
    if kind == 0:   # Samsung style: SM-S918B
        return f"SM-{_rng.choice('SAGMNF')}{_rng.randint(100, 999)}{_rng.choice('BFUNW')}"
    if kind == 1:   # Pixel
        return f"Pixel {_rng.randint(6, 9)}{_rng.choice(['', ' Pro', 'a'])}"
    if kind == 2:   # Xiaomi style: 2211133G
        return f"2{_rng.randint(1, 4)}{_rng.randint(0, 1)}{_rng.randint(1, 9)}{_rng.randint(100, 999)}{_rng.choice(L)}{_rng.choice(['', 'G', 'C'])}"
    return f"{_rng.choice(['CPH', 'RMX', 'V2'])}{_rng.randint(2000, 2699)}"  # Oppo / Realme / vivo


def _languages():
    langs = {"ar": ["SA", "AE", "KW", "EG", "QA", "BH", "OM", "JO"], "en": ["US", "GB", "CA", "AU"],
             "fr": ["FR", "CA"], "es": ["ES", "MX"], "de": ["DE", "AT"], "tr": ["TR"], "ur": ["PK"]}
    first = _rng.choice(["ar", "ar", "en", "en", "fr", "es", "de", "tr", "ur"])
    picks = [first] + _rng.sample([l for l in langs if l != first], _rng.randint(0, 2))
    if first != "en" and "en" not in picks and _rng.random() < 0.7:
        picks.append("en")
    parts, q = [], 1.0
    for lang in picks:
        tags = [f"{lang}-{_rng.choice(langs[lang])}", lang] if _rng.random() < 0.8 else [lang]
        for t in tags:
            parts.append(t if q == 1.0 else f"{t};q={q:.1f}")
            q = round(q - 0.1, 1)
    return ",".join(parts)


def _public_ip():
    while True:
        ip = ipaddress.IPv4Address(_rng.getrandbits(32))
        if ip.is_global and not ip.is_multicast:
            return str(ip)


def make_headers(browser=None, mobile=None, spoof_ip=False, referer=None):
    browser = browser or _rng.choice(["chrome", "chrome", "chrome", "edge", "firefox", "safari"])
    if mobile is None:
        mobile = _rng.random() < 0.4 and browser != "edge"
    h = {}
    ch_major = _rng.randint(122, 133)
    html_accept = ("text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,"
                   "image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7")

    if browser in ("chrome", "edge"):
        if mobile:
            os_part, platform_ = f"Linux; Android {_rng.randint(11, 15)}; {_android_model()}", "Android"
        else:
            os_part, platform_ = _rng.choice([(_win_os(), "Windows"), (_mac_os(), "macOS")])
        ua = (f"Mozilla/5.0 ({os_part}) AppleWebKit/537.36 (KHTML, like Gecko) "
              f"Chrome/{ch_major}.0.0.0 {'Mobile ' if mobile else ''}Safari/537.36")
        brand = "Google Chrome"
        if browser == "edge":
            ua += f" Edg/{ch_major}.0.{_rng.randint(2000, 2900)}.{_rng.randint(10, 130)}"
            brand = "Microsoft Edge"
        g_name, g_ver = _grease_brand()
        brands = [f'"{g_name}";v="{g_ver}"', f'"Chromium";v="{ch_major}"', f'"{brand}";v="{ch_major}"']
        _rng.shuffle(brands)
        h["sec-ch-ua"] = ", ".join(brands)
        h["sec-ch-ua-mobile"] = "?1" if mobile else "?0"
        h["sec-ch-ua-platform"] = f'"{platform_}"'
        h["Upgrade-Insecure-Requests"] = "1"
        h["User-Agent"] = ua
        h["Accept"] = html_accept
        h["Sec-Fetch-Site"] = "none" if not referer else "cross-site"
        h["Sec-Fetch-Mode"] = "navigate"
        h["Sec-Fetch-User"] = "?1"
        h["Sec-Fetch-Dest"] = "document"
        h["Accept-Encoding"] = "gzip, deflate, br, zstd" if ch_major >= 123 else "gzip, deflate, br"
        h["Accept-Language"] = _languages()

    elif browser == "firefox":
        v = _rng.randint(120, 134)
        if mobile:
            os_part = f"Android {_rng.randint(11, 15)}; Mobile; rv:{v}.0"
            ua = f"Mozilla/5.0 ({os_part}) Gecko/{v}.0 Firefox/{v}.0"
        else:
            os_part = _rng.choice([_win_os(), "Macintosh; Intel Mac OS X 10.15", "X11; Linux x86_64",
                                   "X11; Ubuntu; Linux x86_64"])
            ua = f"Mozilla/5.0 ({os_part}; rv:{v}.0) Gecko/20100101 Firefox/{v}.0"
        h["User-Agent"] = ua
        h["Accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        h["Accept-Language"] = _languages()
        h["Accept-Encoding"] = "gzip, deflate, br, zstd" if v >= 126 else "gzip, deflate, br"
        if _rng.random() < 0.3:
            h["DNT"] = "1"
        h["Upgrade-Insecure-Requests"] = "1"
        h["Sec-Fetch-Dest"] = "document"
        h["Sec-Fetch-Mode"] = "navigate"
        h["Sec-Fetch-Site"] = "none" if not referer else "cross-site"
        h["Sec-Fetch-User"] = "?1"

    else:  # safari
        major, minor = _rng.randint(16, 18), _rng.randint(0, 6)
        ver = f"{major}.{minor}" + (f".{_rng.randint(1, 3)}" if _rng.random() < 0.3 else "")
        if mobile:
            dev = _rng.choice(["iPhone", "iPhone", "iPad"])
            cpu = "iPhone OS" if dev == "iPhone" else "OS"
            ua = (f"Mozilla/5.0 ({dev}; CPU {cpu} {ver.replace('.', '_')} like Mac OS X) "
                  f"AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{ver} Mobile/15E148 Safari/604.1")
        else:
            ua = (f"Mozilla/5.0 ({_mac_os(True)}) AppleWebKit/605.1.15 "
                  f"(KHTML, like Gecko) Version/{ver} Safari/605.1.15")
        h["Accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        h["Sec-Fetch-Site"] = "none" if not referer else "cross-site"
        h["Sec-Fetch-Mode"] = "navigate"
        h["User-Agent"] = ua
        h["Accept-Language"] = _languages()
        h["Sec-Fetch-Dest"] = "document"
        h["Accept-Encoding"] = "gzip, deflate, br"

    if referer:
        h["Referer"] = referer
    if _rng.random() < 0.25:
        h["Cache-Control"] = _rng.choice(["max-age=0", "no-cache"])
        if h["Cache-Control"] == "no-cache":
            h["Pragma"] = "no-cache"
    h["Connection"] = "keep-alive"
    if spoof_ip:
        ip = _public_ip()
        h["X-Forwarded-For"] = ip
        h["X-Real-IP"] = ip
    return h


def print_headers(sets, fmt):
    if fmt == "json":
        print(json.dumps(sets if len(sets) > 1 else sets[0], indent=2))
        return
    for i, h in enumerate(sets):
        if len(sets) > 1 and fmt in ("raw", "python"):
            print(col(f"# --- set {i + 1} ---", "d"))
        if fmt == "raw":
            for k, v in h.items():
                print(f"{col(k, 'c')}: {v}")
        elif fmt == "curl":
            print("curl " + " ".join("-H " + json.dumps(f"{k}: {v}") for k, v in h.items()) + " URL")
        elif fmt == "ffuf":
            print("ffuf -u URL/FUZZ -w wordlist.txt " +
                  " ".join("-H " + json.dumps(f"{k}: {v}") for k, v in h.items()))
        elif fmt == "python":
            print("headers = " + json.dumps(h, indent=4))
        if fmt in ("raw", "python") and i < len(sets) - 1:
            print()


# ----------------------------------------------------------------- --gq (Wi-Fi QR code)
def wifi_qr():
    """Build a QR code for the Wi-Fi you're connected to; scanning it joins the network."""
    try:
        import networks_cmd
    except ImportError:
        sys.exit(col("  networks_cmd is not installed/importable here.", "r"))
    try:
        import wifi_qrcode_generator
    except ImportError:
        sys.exit(col("  Missing library:  pip install wifi-qrcode-generator", "r"))

    ssid = networks_cmd.current_wifi()
    if not ssid:
        sys.exit(col("  You're not connected to any Wi-Fi right now.", "r"))
    password = networks_cmd.get_password(networks_cmd.current_wifi())
    auth = "WPA" if password else "nopass"

    # v1.x:  generator.wifi_qrcode(...) -> qrcode.QRCode   |   v0.x: wifi_qrcode(...) -> PIL image
    try:
        from wifi_qrcode_generator import generator
        qr = generator.wifi_qrcode(ssid=ssid, hidden=False, authentication_type=auth,
                                   password=password or "")
        img = qr.make_image()
    except ImportError:
        img = wifi_qrcode_generator.wifi_qrcode(ssid, False, auth, password or "")

    print(col(f"  Wi-Fi QR for '{ssid}' ({auth}) - scan it with a phone camera to join.", "g"))
    try:
        img.show()
    except Exception:
        out = os.path.join(os.getcwd(), f"wifi_{re.sub(r'[^A-Za-z0-9_-]', '_', ssid)}.png")
        img.save(out)
        print(col(f"  Couldn't open an image viewer, saved it to {out}", "y"))


# ----------------------------------------------------------------- --share (send a file by QR)
def _human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def _print_qr(text):
    try:
        import qrcode
    except ImportError:
        print(col("  (pip install qrcode  to get a scannable QR code here)", "d"))
        return
    qr = qrcode.QRCode(border=2)
    qr.add_data(text)
    qr.make(fit=True)
    try:
        qr.print_ascii(invert=True)
    except Exception:
        qr.make_image().show()


def share(path, port=8000, once=False):
    import http.server
    import secrets
    import shutil
    import tempfile
    import threading
    import urllib.parse
    import mimetypes

    path = os.path.abspath(path)
    if not os.path.exists(path):
        sys.exit(col(f"  Not found: {path}", "r"))
    tmpdir = None
    if os.path.isdir(path):
        tmpdir = tempfile.mkdtemp(prefix="meen_")
        base = os.path.join(tmpdir, os.path.basename(path.rstrip("\\/")) or "folder")
        print(col(f"  Zipping folder ...", "c"))
        file_path = shutil.make_archive(base, "zip", path)
    else:
        file_path = path
    name = os.path.basename(file_path)
    size = os.path.getsize(file_path)
    token = secrets.token_urlsafe(6)          # random part, so nobody can guess the link
    url_path = f"/{token}/{urllib.parse.quote(name)}"
    ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
    ascii_name = re.sub(r"[^A-Za-z0-9._ -]", "_", name)
    gw = default_gateway()
    _who_pool = cf.ThreadPoolExecutor(4)

    def who(ip):
        try:
            ev = identify(ip, online=False, gateway=gw)
            label = ev["mdns_host"] or ev["dns_name"] or ""
            return f"{col(ev['guess'], 'B', guess_color(ev['guess']))} {col(label, 'd')}".rstrip()
        except Exception:
            return ""

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            p = urllib.parse.urlparse(self.path).path
            if p in (f"/{token}", f"/{token}/"):
                self.send_response(302)
                self.send_header("Location", url_path)
                self.end_headers()
                return
            if p != urllib.parse.unquote(url_path) and p != url_path:
                self.send_error(404)
                return
            ip = self.client_address[0]
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(size))
            self.send_header("Content-Disposition", f'attachment; filename="{ascii_name}"; '
                             f"filename*=UTF-8''{urllib.parse.quote(name)}")
            self.end_headers()
            started, sent = time.time(), 0
            device = _who_pool.submit(who, ip)          # fingerprint in the background
            print(f"  {col(_now(), 'd')}  {col(' START ', 'C')}  {ip:<16}{_human(size)}")
            try:
                with open(file_path, "rb") as f:
                    while True:
                        chunk = f.read(256 * 1024)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        sent += len(chunk)
            except (ConnectionError, OSError):
                print(f"  {col(_now(), 'd')}  {col(' STOPPED ', 'R')}  {ip:<16}"
                      f"cancelled at {_human(sent)} / {_human(size)}")
                return
            secs = max(time.time() - started, 0.01)
            try:
                dev = device.result(timeout=3)
            except Exception:
                dev = ""
            print(f"  {col(_now(), 'd')}  {col(' DONE ', 'G')}  {ip:<16}"
                  f"got it in {secs:.1f}s ({_human(size / secs)}/s)   {dev}")
            if once:
                threading.Thread(target=server.shutdown, daemon=True).start()

    try:
        server = http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
    except OSError:
        server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), Handler)   # port busy -> any free one
    url = f"http://{local_ip()}:{server.server_address[1]}{url_path}"

    print()
    print(col(f"  Sharing: {name}  ({_human(size)})", "B"))
    print(col("  Scan with your phone camera (same Wi-Fi) or open the link:", "c"))
    print()
    _print_qr(url)
    print(f"  {col(url, 'B', 'g')}")
    print(col(f"\n  {'Stops after the first download.' if once else 'Ctrl+C to stop sharing.'}"
              "  On Windows, allow it if the firewall asks (Private networks).\n", "d"))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)
        print(col("\n  Sharing stopped.", "y"))


# ----------------------------------------------------------------- --lag (where does the lag come from?)
def ping_ms(ip, timeout=1.0):
    """Round-trip time in ms, or None if the packet was lost. Works with localized Windows ping."""
    if IS_WIN:
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    elif sys.platform == "darwin":
        cmd = ["ping", "-c", "1", "-t", str(max(1, int(timeout))), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), ip]
    return parse_ping_ms(run(cmd, timeout + 2))


def parse_ping_ms(out):
    m = re.search(r"time\s*([=<])\s*([\d.]+)", out, re.I)
    if m:
        v = float(m.group(2))
        return 0.5 if m.group(1) == "<" and v <= 1 else v
    for line in out.splitlines():                 # localized Windows: bytes=32 <word>=12ms TTL=118
        if re.search(r"ttl\s*=", line, re.I):
            vals = re.findall(r"([=<])\s*([\d.]+)", line)
            if len(vals) >= 3:
                sign, v = vals[1]
                return 0.5 if sign == "<" else float(v)
    return None


_BARS = "▁▂▃▄▅▆▇█"
_LEVELS = [5, 10, 20, 35, 60, 100, 180]      # ms thresholds for bar height


def _ms_color(ms):
    return "r" if ms is None or ms >= 100 else "y" if ms >= 50 else "g"


def _spark(history):
    out = []
    for ms in history:
        if ms is None:
            out.append(col("x", "B", "r"))
        else:
            lvl = sum(ms >= t for t in _LEVELS)
            out.append(col(_BARS[lvl], _ms_color(ms)))
    return "".join(out)


def _stats(history):
    got = [x for x in history if x is not None]
    loss = 100 * (len(history) - len(got)) / len(history) if history else 0
    if not got:
        return None, None, loss
    avg = sum(got) / len(got)
    jitter = (sum(abs(a - b) for a, b in zip(got, got[1:])) / (len(got) - 1)) if len(got) > 1 else 0
    return avg, jitter, loss


def lag_verdict(r_hist, i_hist):
    """Plain-language diagnosis -> (color, headline, advice)."""
    ra, rj, rl = _stats(r_hist) if r_hist is not None else (None, None, 0)
    ia, ij, il = _stats(i_hist)
    if ia is None and (ra is None and r_hist is not None):
        return "r", "NO CONNECTION AT ALL", "You can't even reach your router. Check the Wi-Fi is connected."
    if r_hist is not None and (rl >= 10 or (ra or 0) >= 40 or (rj or 0) >= 25):
        return ("r", "THE PROBLEM IS YOUR WI-FI / ROUTER (inside your house)",
                "Even the router is slow or dropping. Move closer to it, use a cable, "
                "or restart it. Someone downloading on the same Wi-Fi also causes this.")
    if ia is None:
        return ("r", "THE INTERNET IS DOWN (outside your house)",
                "Your router answers fine but nothing gets past it. Restart the router; "
                "if it stays down, the problem is from your internet provider.")
    if il >= 3:
        return ("r", "THE INTERNET IS DROPPING PACKETS (your provider)",
                f"{il:.0f}% of packets are lost after the router. Your Wi-Fi is fine - "
                "this is the line or the provider. In games this feels like teleporting.")
    if ij >= 30 or ia - (ra or 0) >= 120:
        return ("y", "THE INTERNET IS UNSTABLE (your provider)",
                "Your Wi-Fi is fine, but the delay jumps around outside your house. "
                "Calls stutter and games feel laggy.")
    if ia >= 80:
        return ("y", "HIGH PING, BUT STABLE",
                "Browsing and videos are fine; fast online games will feel a little late.")
    return "g", "ALL GOOD", "Smooth for gaming, calls and streaming."


def _game_rating(ms):
    if ms is None:
        return col("--", "d")
    if ms < 30:
        return col("Excellent", "g")
    if ms < 60:
        return col("Good", "g")
    if ms < 100:
        return col("Playable", "y")
    return col("Bad", "r")


def lag(target="1.1.1.1", width=36):
    gw = default_gateway()
    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        sys.exit(col(f"  Can't resolve {target}", "r"))
    r_hist = [] if gw else None
    i_hist = []
    drawn = 0
    print(col("\n  LAG CHECK - where does the lag come from?   Ctrl+C to stop", "B"))
    print(col("  Router   = your Wi-Fi inside the house.\n"
              "  Internet = everything after the router (your provider and beyond).\n"
              "  Router red -> your Wi-Fi is the problem.  Only Internet red -> your provider.\n", "d"))
    if not gw:
        print(col("  (couldn't find your router's address - showing the internet only)\n", "y"))

    def row(label, hist):
        last = hist[-1] if hist else None
        avg, jit, loss = _stats(hist)
        now = col(f"{last:>5.0f} ms", "B", _ms_color(last)) if last is not None else col(" lost   ", "B", "r")
        info = (f"avg {avg:>4.0f}  jitter {jit:>3.0f}  loss {loss:>3.0f}%" if avg is not None
                else f"avg   --  jitter  --  loss {loss:>3.0f}%")
        pad = " " * (width - len(hist))
        return f"  {label:<26}{now}  {pad}{_spark(hist)}  {col(info, 'd')}"

    try:
        with cf.ThreadPoolExecutor(2) as ex:
            while True:
                t0 = time.time()
                f_r = ex.submit(ping_ms, gw) if gw else None
                f_i = ex.submit(ping_ms, target_ip)
                if f_r:
                    r_hist.append(f_r.result())
                    del r_hist[:-width]
                i_hist.append(f_i.result())
                del i_hist[:-width]

                c, head, advice = lag_verdict(r_hist, i_hist)
                lines = []
                if gw:
                    lines.append(row(f"You -> Router ({gw})", r_hist))
                lines.append(row(f"You -> Internet ({target})", i_hist))
                lines.append("")
                ia = _stats(i_hist)[0]
                lines.append(f"  For gaming: {_game_rating(ia)}      {col(time.strftime('%H:%M:%S'), 'd')}")
                lines.append(f"  {col(' ' + head + ' ', 'B', c)}")
                lines.append(f"  {advice}")
                if USE_COLOR and drawn:
                    sys.stdout.write(f"\033[{drawn}A")
                for ln in lines:
                    sys.stdout.write(("\r\033[K" if USE_COLOR else "") + ln + "\n")
                sys.stdout.flush()
                drawn = len(lines) if USE_COLOR else 0
                time.sleep(max(0, 1 - (time.time() - t0)))
    except KeyboardInterrupt:
        print(col("\n  Stopped.", "y"))


# ----------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Guess what a device on your LAN is.")
    ap.add_argument("target", nargs="?", help="IP address to identify")
    ap.add_argument("-s", "--scan", nargs="?", const="auto", metavar="CIDR",
                    help="scan your network (default: your /24)")
    ap.add_argument("-v", "--verbose", action="store_true", help="with --scan: full report per device")
    ap.add_argument("--offline", action="store_true", help="never call the online vendor API")
    ap.add_argument("--update-oui", action="store_true", help="download the IEEE MAC vendor list")
    ap.add_argument("--json", action="store_true", help="print JSON instead")
    w = ap.add_argument_group("watch mode")
    w.add_argument("-w", "--watch", nargs="?", const="auto", metavar="CIDR",
                   help="keep watching the network and alert on devices joining/leaving")
    w.add_argument("--every", type=int, default=15, metavar="SEC", help="seconds between checks (15)")
    w.add_argument("--gone-after", type=int, default=3, metavar="N",
                   help="mark a device LEFT after N missed checks (3)")
    w.add_argument("--quiet", action="store_true", help="no beep on new devices")
    hg = ap.add_argument_group("random headers")
    hg.add_argument("--CHeaders", "--cheaders", dest="cheaders", nargs="?", type=int, const=1,
                    metavar="N", help="generate N random, self-consistent browser header sets")
    hg.add_argument("--browser", choices=["chrome", "edge", "firefox", "safari"])
    hg.add_argument("--mobile", action="store_true", default=None, help="force a mobile device")
    hg.add_argument("--desktop", dest="mobile", action="store_false", help="force a desktop")
    hg.add_argument("--spoof-ip", action="store_true", help="add random X-Forwarded-For / X-Real-IP")
    hg.add_argument("--referer", metavar="URL")
    hg.add_argument("--format", choices=["raw", "curl", "ffuf", "python", "json"], default="raw")
    ap.add_argument("--gq", action="store_true",
                    help="show a QR code that joins the Wi-Fi you're connected to")
    sh = ap.add_argument_group("share / lag")
    sh.add_argument("--share", metavar="PATH", help="share a file or folder on your Wi-Fi with a QR code")
    sh.add_argument("--port", type=int, default=8000, help="port for --share (8000)")
    sh.add_argument("--once", action="store_true", help="stop sharing after the first download")
    sh.add_argument("--lag", nargs="?", const="1.1.1.1", metavar="HOST",
                    help="live lag check: is it your Wi-Fi or your internet provider?")
    a = ap.parse_args()

    if a.share:
        share(a.share, a.port, a.once)
        return
    if a.lag:
        lag(a.lag)
        return

    if a.gq:
        wifi_qr()
        return

    if a.cheaders:
        sets = [make_headers(a.browser, a.mobile, a.spoof_ip, a.referer) for _ in range(a.cheaders)]
        print_headers(sets, "json" if a.json else a.format)
        return

    if IS_WSL and not a.json:
        print(col("  Note: you're inside WSL. WSL2 sits behind a NAT, so MAC addresses and TTLs\n"
                  "  of other devices are hidden. Run it with Windows Python for real results:\n"
                  "     py meen.py ...", "y"))

    if a.update_oui:
        update_oui()
        if not (a.target or a.scan or a.watch):
            return
    if not (a.target or a.scan or a.watch):
        ap.print_help()
        return

    online = not a.offline
    if a.watch:
        watch(a.watch, max(3, a.every), online, max(1, a.gone_after), not a.quiet)
        return
    if a.scan:
        rows = scan(a.scan, online)
        if a.json:
            print(json.dumps(rows, indent=2))
        elif a.verbose:
            for ev in rows:
                show(ev)
        else:
            show_table(rows)
        return

    try:
        ip = socket.gethostbyname(a.target)
    except socket.gaierror:
        sys.exit(f"Can't resolve {a.target}")
    ev = identify(ip, online)
    print(json.dumps(ev, indent=2)) if a.json else show(ev)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n  stopped.")
