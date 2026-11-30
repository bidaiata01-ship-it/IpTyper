# IpTyper

**A Python network device identification and monitoring tool.**

IpTyper is a command-line utility designed to identify devices connected to your local network, monitor network activity, share files, check latency, and generate realistic browser HTTP headers.

It uses Python's standard library for its core functionality.

---

## Features

- **Device Identification:** Guess device operating systems using TTL, MAC addresses, vendor information, open ports, DNS, NetBIOS, and mDNS.
- **Network Scanner:** Discover active devices on your local network.
- **Live Monitor:** Detect devices joining, leaving, or changing IP addresses.
- **MAC Vendor Lookup:** Identify network card manufacturers.
- **Browser Headers Generator:** Generate browser header sets for Chrome, Edge, Firefox, and Safari.
- **Wi-Fi QR Generator:** Generate a QR code for your current Wi-Fi connection.
- **File Sharing:** Share files and folders over your local network using a QR code.
- **Network Lag Monitor:** Check latency to help distinguish local network problems from internet connection problems.

## Requirements

- Python 3.9 or newer.
- Windows, Linux, or macOS.
- Network connection for online MAC vendor lookups.

### Required dependencies

Install the required `networks-cmd` package from PyPI:

```bash
pip install networks-cmd
```

### Optional dependencies

Some features require additional packages:

```bash
pip install qrcode
pip install wifi-qrcode-generator
```

The Wi-Fi QR feature requires the `networks-cmd` module.

The main network identification and scanning features do not require third-party Python packages.

---

## Installation

Clone the repository:

```bash
git clone YOUR_REPOSITORY_URL
```

Enter the project directory:

```bash
cd IpTyper
```

Run the program:

**Windows:**

```bash
py IpTyper.py
```

**Linux / macOS:**

```bash
python3 IpTyper.py
```

---

## Usage

### 1. Identify a device

Identify a specific IP address:

```bash
python IpTyper.py 192.168.1.23
```

Output includes:

- IP address
- MAC address
- Manufacturer
- TTL
- Device hostname
- Open ports
- Operating system prediction
- Confidence level
- Identification evidence

### 2. Network Scanner

Scan your default local network:

```bash
python IpTyper.py --scan
```

Scan a specific network range:

```bash
python IpTyper.py --scan 192.168.1.0/24
```

Display detailed device reports:

```bash
python IpTyper.py --scan --verbose
```

Export results as JSON:

```bash
python IpTyper.py --scan --json
```

### 3. Live Network Monitor

Monitor your network continuously:

```bash
python IpTyper.py --watch
```

Change the monitoring interval:

```bash
python IpTyper.py --watch --every 10
```

Change how many missed checks are required before marking a device offline:

```bash
python IpTyper.py --watch --gone-after 5
```

Disable notification sounds:

```bash
python IpTyper.py --watch --quiet
```

Stop monitoring using `Ctrl+C`.

### 4. Browser Headers Generator

Generate one header set:

```bash
python IpTyper.py --CHeaders
```

Generate five header sets:

```bash
python IpTyper.py --CHeaders 5
```

Choose a browser:

```bash
python IpTyper.py --CHeaders --browser firefox
```

Generate mobile headers:

```bash
python IpTyper.py --CHeaders --mobile
```

Generate desktop headers:

```bash
python IpTyper.py --CHeaders --desktop
```

Generate JSON output:

```bash
python IpTyper.py --CHeaders --json
```

Available browsers:

- chrome
- edge
- firefox
- safari

Available formats:

- raw
- curl
- ffuf
- python
- json

Example:

```bash
python IpTyper.py --CHeaders --browser chrome --mobile --format curl
```

**Note:** Generated IP headers are simulated values and do not change the actual network connection IP.

### 5. Wi-Fi QR Code

Generate a QR code for your current Wi-Fi:

```bash
python IpTyper.py --gq
```

Scan the generated QR code with a compatible phone camera to connect.

### 6. File Sharing

Share a file:

```bash
python IpTyper.py --share example.pdf
```

Share a folder:

```bash
python IpTyper.py --share Documents
```

Use a custom port:

```bash
python IpTyper.py --share example.pdf --port 8080
```

Stop the sharing server after the first successful download:

```bash
python IpTyper.py --share example.pdf --once
```

The program generates a QR code containing the download link.

### 7. Network Lag Monitor

Start the latency monitor:

```bash
python IpTyper.py --lag
```

Specify a custom destination:

```bash
python IpTyper.py --lag 8.8.8.8
```

---

## Command Reference

| Argument | Description |
|---|---|
| `--scan` | Scan the local network |
| `--verbose` | Show detailed scan results |
| `--offline` | Disable online vendor lookup |
| `--update-oui` | Download IEEE vendor database |
| `--json` | Output JSON |
| `--watch` | Monitor network devices |
| `--every` | Set monitoring interval |
| `--gone-after` | Set missed-check threshold |
| `--quiet` | Disable new-device beep |
| `--CHeaders` | Generate browser headers |
| `--browser` | Select browser |
| `--mobile` | Generate mobile headers |
| `--desktop` | Generate desktop headers |
| `--spoof-ip` | Add simulated forwarding headers |
| `--referer` | Set Referer header |
| `--format` | Select output format |
| `--gq` | Generate Wi-Fi QR |
| `--share` | Share a file or folder |
| `--port` | Set file-sharing port |
| `--once` | Stop after first download |
| `--lag` | Start latency monitor |

---

## Ports and Protocols

IpTyper uses different ports to collect network information.

### TCP Ports

| Port | Service |
|---|---|
| 22 | SSH |
| 53 | DNS |
| 80 | HTTP |
| 135 | Windows RPC |
| 139 | NetBIOS |
| 443 | HTTPS |
| 445 | SMB |
| 5000 | AirPlay |
| 548 | AFP |
| 554 | RTSP |
| 5900 | VNC |
| 631 | IPP |
| 7000 | AirPlay |
| 8008 | Google Cast |
| 8009 | Google Cast |
| 9100 | Printer |
| 5985 | WinRM |
| 3389 | Remote Desktop |
| 5555 | Android ADB |
| 62078 | iPhone Sync |

### UDP Ports

| Port | Protocol |
|---|---|
| 137 | NetBIOS |
| 5353 | mDNS / Bonjour |

### Listening Ports

The file-sharing server listens on:

- **Default:** TCP 8000
- **Custom:** Configurable using `--port`.
- **Binding:** `0.0.0.0` (all network interfaces).

If the selected port is busy, the program automatically attempts to use an available port.

The scanning features do not create a persistent listening server.

---

## Important Notes

- Device identification is based on network fingerprints and is not guaranteed to be accurate.
- Some devices hide their MAC addresses using randomized private MAC addresses.
- Firewalls may prevent devices from responding to probes.
- WSL2 networking may limit access to LAN device information.
- The file-sharing server should only be used on trusted networks.
- Wi-Fi QR codes may contain your network password.
- Only scan networks and devices you own or have permission to inspect.

## License

Add your preferred open-source license here.

---

**IpTyper — Network visibility from your terminal.**

# YOU CAN CONVERT IP TYPER INTO A WINDOWS EXECUTABLE (.EXE)!
