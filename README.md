# Port Inspector

*UDP device discovery and TCP port inspection for the local network, written in C.*

Port Inspector answers two questions about the network you are on: **what devices are here**, and **which TCP services does each one expose**. It finds devices the way they announce themselves (UDP multicast), identifies them, then checks their well-known TCP ports.

```
$ ./port-inspector
Network: 10.89.40.0/24 via eth0 (this host 10.89.40.14)

SSDP        : 2 device(s) answered
mDNS        : 3 device(s) answered
WS-Discovery: 2 device(s) answered

[1] 10.89.40.9
    Device    : Router
    Name      : router
    Product   : Lab Networks LR-1000
    Found by  : SSDP (UDP)
    TCP open  : 53/dns 80/http 443/https 49152/upnp
    TCP other : 24 closed (RST), 0 filtered (no reply)
...
[5] 10.89.40.13
    Device    : IP camera
    WSD types : dn:NetworkVideoTransmitter
    Found by  : WS-Discovery (UDP)
    TCP open  : 80/http 554/rtsp
    TCP other : 24 closed (RST), 2 filtered (no reply)

Discovered 5 devices
```

## How it uses UDP and TCP

| Step | Protocol | What happens |
| --- | --- | --- |
| 1. Local network | - | `getifaddrs()` and the default route give the interface, address and subnet. |
| 2. Discovery | **UDP** multicast | One datagram asks a whole group at once; each device answers with a unicast datagram. No connection, no acknowledgement: the probe is sent twice because a lost datagram is never resent, and the duplicate answers show that UDP does not de-duplicate either. |
| | SSDP | HTTP-formatted `M-SEARCH` to `239.255.255.250:1900`; replies carry `LOCATION` (description URL) and `SERVER`. Used by routers, NAS, TVs. |
| | mDNS / DNS-SD | Binary DNS query to `224.0.0.251:5353` for PTR records; replies carry PTR (service types), SRV (host and port) and A (address) records. Used by computers, printers, Apple and Google devices. |
| | WS-Discovery | SOAP `Probe` to `239.255.255.250:3702`; `ProbeMatches` carry device `Types` and `XAddrs`. Used by printers, Windows PCs, ONVIF cameras. |
| 3. Identification | **TCP** (HTTP) | For SSDP devices, a TCP connection to `LOCATION` and an HTTP GET of the UPnP description: friendly name, manufacturer, model, device type. TCP delivers it as an ordered, reliable byte stream ending with FIN. |
| 4. Port check | **TCP** | A non-blocking `connect()` to 28 well-known ports at once, collected with `poll()`. The handshake tells the state: SYN-ACK = **open**, RST = **closed**, no reply before the timeout = **filtered**. |
| 5. Report | - | Device type (from all announcements), product, hostname, services and port states. |

Only devices that announced themselves are scanned; Port Inspector does not sweep the subnet.

## Build and run

### Build from source (recommended)

```sh
make
./port-inspector              # scan the network of the default route
./port-inspector --explain    # narrate every datagram and connection
./port-inspector -ee          # also list each closed port
./port-inspector -i wlan0 -d 3000 -t 1000
```

Requires Linux and a C11 compiler (`gcc` or `clang`). No root privileges and no libraries beyond libc.

### Prebuilt Linux binaries

Prebuilt Linux binaries for `x86_64` and `ARM64` (`aarch64`, built on Debian 13 against glibc) are attached to **GitHub Releases** (and included under `bin/` in release archives):

```sh
chmod +x port-inspector-linux-x86_64
./port-inspector-linux-x86_64            # Linux x86_64
./port-inspector-linux-arm64             # Linux ARM64 (aarch64)
./port-inspector-linux-x86_64 --explain  # narrate every datagram and connection
```

### Options

| Option | Meaning |
| --- | --- |
| `-i, --interface IF` | interface to use (default: the one holding the default route) |
| `-d, --discovery MS` | how long to collect UDP replies per protocol (default 2000) |
| `-t, --timeout MS` | TCP connect and HTTP timeout per device (default 800) |
| `-e, --explain` | explain mode; repeat for closed ports |
| `-h, --help` | print usage and exit |

### `--explain`

```
== SSDP ==
  UDP> | SSDP M-SEARCH ssdp:all: 94-byte datagram from port 51175 to multicast 239.255.255.250:1900 (copy 1/2)
  UDP  | no connection and no acknowledgement: every listener in the group gets the datagram, ...
  UDP< | SSDP: 209-byte unicast reply from 10.89.40.9:1900
  SSDP | ST=upnp:rootdevice LOCATION=http://10.89.40.9:49152/description.xml
...
== TCP 10.89.40.9 ==
  TCP  | connected to 10.89.40.9:49152 (SYN, SYN-ACK, ACK) to read the UPnP description
  TCP> | HTTP GET /description.xml (104 bytes, delivered in order and retransmitted if lost)
  TCP< | 339 bytes of byte stream until the server closed the connection (FIN)
  UPnP | router / Lab Networks LR-1000 (urn:schemas-upnp-org:device:InternetGatewayDevice:1)
  TCP> | 10.89.40.9: sending a SYN to 28 ports at once (non-blocking connect)
  TCP  | 10.89.40.9:53    dns        SYN -> SYN-ACK, handshake completed: open
...
  TCP  | 10.89.40.13:23    telnet     SYN -> no reply: filtered (dropped by a firewall)
```

## Screenshots

### On a real network

One run on a real Wi-Fi network: 42 devices answered, mostly smart TVs and displays over SSDP and Apple devices and computers over mDNS. The three screenshots are the same run with the terminal scrolled to the top, the middle and the end. The owners' names in host names are pixelated; the whole run, with those names masked, is in [`docs/real-network.txt`](docs/real-network.txt).

![Real network, top](docs/screenshots/real-network-1.png)
![Real network, middle](docs/screenshots/real-network-2.png)
![Real network, end](docs/screenshots/real-network-3.png)

The device type comes from every announcement, not only the first: a TV answers SSDP once per service it offers (DIAL receiver, MediaRenderer, vendor TV type), and all of these service types are kept, together with the SERVER header and the mDNS host name. So a Samsung or LG TV is a *Smart TV* rather than a *Media player*, a Chromecast a *Streaming device*, and a Mac that offers AirPlay a *Computer*.

### In the podman lab

The five lab devices, each found over UDP and checked over TCP:

![Port Inspector in the lab](docs/screenshots/lab-scan.png)

`--explain` on the lab, scrolled back to the end of discovery: the WS-Discovery probe is sent twice and the answers come back duplicated (UDP), then one TCP connection per UPnP device reads its description and the port check shows open (SYN-ACK) and filtered (no reply) ports:

![Port Inspector --explain in the lab](docs/screenshots/lab-explain.png)

## Lab (podman)

`lab/` runs a reproducible demo network: a podman bridge network with five fake devices, built from `lab/responder.c`, which answers SSDP (and serves a UPnP description), mDNS and WS-Discovery and listens on chosen TCP ports.

| Device | Announces | Open TCP ports |
| --- | --- | --- |
| router | SSDP InternetGatewayDevice | 53, 80, 443, 49152 |
| printer | mDNS `_ipp._tcp`, WS-Discovery PrintDeviceType | 80, 443, 631, 9100 |
| nas | SSDP MediaServer, mDNS `_smb._tcp` `_http._tcp` | 22, 80, 445, 5000, 49152 |
| desktop | mDNS `_workstation._tcp` `_ssh._tcp` | 22, 3389 |
| camera | WS-Discovery NetworkVideoTransmitter | 80, 554; nftables drops 23 and 8080 (filtered) |

```sh
lab/run.sh              # build, start the devices, scan with --explain
lab/run.sh scan         # scan again (arguments are passed on)
lab/run.sh down         # remove the devices and the network
```

Rootless podman needs `pasta` (package `passt`) for container networking.

## Layout

| Path | Purpose |
| --- | --- |
| `src/main.c` | options, the five steps, report |
| `src/netinfo.c` | interface, address, subnet, default route |
| `src/udp.c` | multicast socket, probe sending, reply collection |
| `src/ssdp.c`, `src/mdns.c`, `src/wsd.c` | the three UDP discovery protocols (`src/discovery.h`) |
| `src/upnp.c` | UPnP description over TCP/HTTP |
| `src/portscan.c` | TCP connect scan and port states |
| `src/device.c` | device list and device type guess |
| `src/trace.c` | `--explain` output |
| `lab/` | fake device and podman demo network |
| `docs/` | design plan (`plan.md`), report ([`report.md`](docs/report.md), self-contained `report.html`), screenshots and the masked output of a real-network run |
| Releases (`bin/` in archives) | prebuilt Linux binaries (`port-inspector-linux-x86_64`, `port-inspector-linux-arm64`) and `report.pdf` |

## Use responsibly

Scan only networks you own or are allowed to test. Port Inspector only contacts devices that answered its discovery, on a fixed list of 28 ports.

## Development

Built with an agentic AI coding assistant as development partner, for the Computer Networks course (Assignment 4).
