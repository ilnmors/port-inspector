# Port Inspector — Technical Report

*UDP device discovery and TCP port inspection for the local network, written in C.*

> **Author:** ilnmors (Computer Engineering) · **Course:** Computer Networks, Assignment 4 (Build Something Amazing with Agentic AI) · **Date:** 2026-11-25

---

## Problem

A home, office or campus network holds many devices that nobody lists: smart TVs, displays, printers, streaming sticks, laptops. Each one may expose network services such as web consoles, remote control, file sharing or printing. Port Inspector answers two questions about the network you are on:

- **What devices are here?** It asks the network over UDP, the way devices announce themselves.
- **Which TCP services does each one expose?** It checks a fixed list of well-known TCP ports on each device that answered.

The result is an inventory of devices with their type, product and open ports — the first step in checking a local network for exposed services.

## Design: why UDP first, then TCP

| Step | Protocol | What happens |
| --- | --- | --- |
| 1. Local network | - | `getifaddrs()` and the default route give the interface, address and subnet. |
| 2. Discovery | **UDP** multicast | One datagram asks a whole multicast group at once (SSDP, mDNS, WS-Discovery); each device answers with a unicast datagram. |
| 3. Identification | **TCP** (HTTP) | For SSDP devices, a TCP connection fetches the UPnP description: friendly name, manufacturer, model, device type. |
| 4. Port check | **TCP** | A non-blocking `connect()` to 28 well-known ports at once; the handshake tells whether each port is open, closed or filtered. |
| 5. Report | - | Device type, product, host name, services and port states. |

UDP fits discovery: one question has to reach devices whose addresses are not known yet, and only multicast datagrams can do that. TCP fits identification and port checking: the UPnP description is a document that has to arrive complete and in order, and the TCP handshake itself is the measurement of a port.

## How UDP shows up in the program

| Protocol | Multicast group | Question | What the answers carry |
| --- | --- | --- | --- |
| SSDP (UPnP) | `239.255.255.250:1900` | HTTP-formatted `M-SEARCH ssdp:all` | `ST` (device or service type), `LOCATION` (description URL), `SERVER` |
| mDNS / DNS-SD | `224.0.0.251:5353` | binary DNS query for PTR records | PTR (service types), SRV (host and port), A (address) |
| WS-Discovery | `239.255.255.250:3702` | SOAP `Probe` | device `Types` and `XAddrs` |

The program makes the properties of UDP directly observable:

- **No connection and no acknowledgement.** A probe is a single datagram to a group address; nothing confirms that it arrived. A lost datagram is never resent, so the program sends each probe twice.
- **No de-duplication.** Because the probe goes out twice, and because a device answers once per service it offers, the same device answers several times. The program shows these duplicates and merges them by address.
- **Unicast answers to a multicast question.** Each reply comes straight back to the program's own port.

## How TCP shows up in the program

- **Handshake as a measurement.** For each device the program starts 28 non-blocking `connect()` calls at once and collects them with `poll()`. A `SYN-ACK` completes the handshake (**open**), a `RST` refuses it (**closed**), and no answer before the timeout (default 800 ms) marks it **filtered** (the `SYN` was dropped by a firewall).
- **Reliable, ordered byte stream.** The UPnP description is read with an HTTP GET over one TCP connection. The program reads the stream until the server closes the connection (`FIN`); TCP takes care of order and retransmission.

The `--explain` option narrates each datagram and connection so the behaviour of both protocols can be followed line by line:

![--explain on the lab network, scrolled back to the end of discovery and the TCP checks](docs/screenshots/lab-explain.png)

In the capture above, the WS-Discovery probe goes out twice (`copy 1/2`, `2/2`), the printer and the camera each answer twice, and the program marks the repeats as `"UDP does not de-duplicate"`. Then, per device, one TCP connection (`SYN`, `SYN-ACK`, `ACK`) reads the UPnP description of the NAS and the router until `FIN`, and the port check shows open ports (`SYN-ACK`) on every device plus two filtered ports (`23/telnet`, `8080/http-alt`) on the camera whose firewall drops those SYNs.

## Implementation

Written in C11 using only the standard C library: about 1,560 lines including the lab responder. No root privileges are required.

| Path | Purpose |
| --- | --- |
| [`src/main.c`](src/main.c) | options, the five steps, report |
| [`src/netinfo.c`](src/netinfo.c) | interface, address, subnet, default route |
| [`src/udp.c`](src/udp.c) | multicast socket, probe sending, reply collection |
| [`src/ssdp.c`](src/ssdp.c), [`src/mdns.c`](src/mdns.c), [`src/wsd.c`](src/wsd.c) | the three UDP discovery protocols |
| [`src/upnp.c`](src/upnp.c) | UPnP description over TCP/HTTP (with XML entity decoding) |
| [`src/portscan.c`](src/portscan.c) | TCP connect scan and port states |
| [`src/device.c`](src/device.c) | device list and device type |
| [`src/trace.c`](src/trace.c) | `--explain` output |
| [`lab/`](lab/) | fake device ([`responder.c`](lab/responder.c)) and a podman demo network ([`run.sh`](lab/run.sh)) |
| Releases (`bin/` in archives) | prebuilt Linux binaries (`port-inspector-linux-x86_64`, `port-inspector-linux-arm64`) |

Device types are decided from every announcement rather than only the first. A TV answers SSDP once per service it offers (DIAL receiver, MediaRenderer, a vendor TV type), and all of these types are kept alongside the `SERVER` header and mDNS host name. Specific hints are checked before general ones: TVs, Chromecasts and Windows PCs all announce a UPnP `MediaRenderer`, and Macs announce AirPlay, so TV, streaming device and computer hints take priority instead of collapsing everything into *"Media player"*.

## Test 1: reproducible podman lab

[`lab/run.sh`](lab/run.sh) builds a podman bridge network with five fake devices from [`lab/responder.c`](lab/responder.c) and [`Containerfile`](Containerfile). Each container answers SSDP (including UPnP XML over HTTP), mDNS and WS-Discovery and listens on chosen TCP ports. The camera container applies `nftables` rules dropping SYNs to ports `23` and `8080` to demonstrate filtered ports.

| Device | Announces | Open TCP ports |
| --- | --- | --- |
| router | SSDP `InternetGatewayDevice` | 53, 80, 443, 49152 |
| printer | mDNS `_ipp._tcp`, WS-Discovery `PrintDeviceType` | 80, 443, 631, 9100 |
| nas | SSDP `MediaServer`, mDNS `_smb._tcp` `_http._tcp` | 22, 80, 445, 5000, 49152 |
| desktop | mDNS `_workstation._tcp` `_ssh._tcp` | 22, 3389 |
| camera | WS-Discovery `NetworkVideoTransmitter` | 80, 554 (`23` and `8080` filtered) |

All five devices were discovered, typed and checked as configured:

![Scan of the lab network](docs/screenshots/lab-scan.png)

## Test 2: real Wi-Fi network

Port Inspector was also tested on a real Wi-Fi network (a `/21` private network). The three screenshots below show the same run scrolled to the top, middle and end. Owners' names in Mac host names are pixelated; the complete masked output is in [`docs/real-network.txt`](docs/real-network.txt).

![Real network, top: the command, the discovery summary, smart TVs and Apple devices](docs/screenshots/real-network-1.png)
![Real network, middle: Chromecasts (Streaming device) and devices with only opaque mDNS services (Unknown)](docs/screenshots/real-network-2.png)
![Real network, end: the printer, a firewalled device, a Mac and the total](docs/screenshots/real-network-3.png)

| Result | Value |
| --- | --- |
| Devices that answered | 42 (SSDP 25, mDNS 24, WS-Discovery 1; some answered more than one) |
| Device types | Smart TV 22, Apple device 9, Computer 4, Streaming device 2, Smart home device 1, Printer 1, Unknown 3 |
| Most common open port | `8080/http-alt` on 18 devices (17 Samsung TVs/displays and 1 printer) |
| Other open ports | `7000/airplay` 7, `49152/upnp` 7, `8008/chromecast` and `8443/https-alt` 2 each; the printer exposes 80, 443, 515, 631, 8080 and 9100 |
| Firewalled hosts | 6 devices (3 computers, 2 Apple devices, 1 Unknown) sent no `RST` at all: every non-open port was filtered (26 to 28 of 28), the sign of a host firewall dropping SYNs |

The three `Unknown` devices advertised only mDNS services that carry no device type (`_asquic._udp`, `_rdlink._tcp` and a service named by a hardware address).

## Use of agentic AI

An agentic AI coding assistant served as the development partner across planning ([`docs/plan.md`](docs/plan.md)), C implementation, the podman lab, screenshot captures and this report. Every change was built and verified locally against both the podman lab and a real Wi-Fi network. For example, the first real-network run revealed that the same TV model was typed *"Unknown"* or *"Media player"* depending on which SSDP reply arrived first; keeping every SSDP service type and ordering the type hints resolved that issue, and the fix was re-verified against both environments.

## Limitations and responsible use

- Only devices that announce themselves are found; the program does not sweep the subnet, so silent devices remain invisible.
- UDP replies do not always identify a product; devices without type hints are reported as `Unknown`.
- Only 28 well-known TCP ports are checked, and only IPv4 is supported.
- Scan only networks you own or are authorized to test. The program contacts only devices that answered its discovery, on a fixed list of ports.

## Build and run

### Prebuilt Linux binaries

Prebuilt Linux binaries for `x86_64` and `ARM64` (`aarch64`, built on Debian 13 against glibc) are attached to **GitHub Releases** (and included under `bin/` in release archives):

```sh
chmod +x port-inspector-linux-x86_64
./port-inspector-linux-x86_64            # Linux x86_64
./port-inspector-linux-arm64             # Linux ARM64 (aarch64)
./port-inspector-linux-x86_64 --explain  # narrate every datagram and connection
```

### Build from source and podman lab

```sh
make
./port-inspector              # scan the network of the default route
./port-inspector --explain    # narrate every datagram and connection
./port-inspector -i wlan0 -d 3000 -t 1000

lab/run.sh                    # build the lab, start the devices, scan with --explain
lab/run.sh down               # remove the lab
```

Building from source requires Linux and a C11 compiler; the lab requires rootless podman with `pasta` (package `passt`).
