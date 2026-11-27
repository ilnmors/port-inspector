# Port Inspector: UDP Device Discovery and TCP Port Inspection

**Author:** ilnmors (Computer Engineering)
**Course:** Computer Networks, Assignment 4 (Build Something Amazing with Agentic AI)
**Date:** 2026-11-25

## 1. Problem

A home, office or campus network holds many devices that nobody lists: smart TVs, displays, printers, streaming sticks, laptops. Each one may expose network services (web consoles, remote control, file sharing, printing). Port Inspector answers two questions about the network you are on:

- **What devices are here?** It asks the network over UDP, the way devices announce themselves.
- **Which TCP services does each one expose?** It checks a fixed list of well-known TCP ports on each device that answered.

The result is an inventory of devices with their type, product and open ports, which is the first step of checking a network for exposed services.

## 2. Design: why UDP first, then TCP

| Step | Protocol | What happens |
| --- | --- | --- |
| 1. Local network | - | `getifaddrs()` and the default route give the interface, address and subnet. |
| 2. Discovery | **UDP** multicast | One datagram asks a whole multicast group at once (SSDP, mDNS, WS-Discovery); each device answers with a unicast datagram. |
| 3. Identification | **TCP** (HTTP) | For SSDP devices, a TCP connection fetches the UPnP description: friendly name, manufacturer, model, device type. |
| 4. Port check | **TCP** | A non-blocking `connect()` to 28 well-known ports at once; the handshake tells whether each port is open, closed or filtered. |
| 5. Report | - | Device type, product, host name, services and port states. |

UDP fits discovery: one question has to reach devices whose addresses are not known yet, and only multicast datagrams can do that. TCP fits identification and port checking: the description is a document that has to arrive complete and in order, and the TCP handshake itself is the measurement of a port.

## 3. How UDP shows up in the program

| Protocol | Multicast group | Question | What the answers carry |
| --- | --- | --- | --- |
| SSDP (UPnP) | `239.255.255.250:1900` | HTTP-formatted `M-SEARCH ssdp:all` | `ST` (device or service type), `LOCATION` (description URL), `SERVER` |
| mDNS / DNS-SD | `224.0.0.251:5353` | binary DNS query for PTR records | PTR (service types), SRV (host and port), A (address) |
| WS-Discovery | `239.255.255.250:3702` | SOAP `Probe` | device `Types` and `XAddrs` |

The program makes the properties of UDP visible:

- **No connection and no acknowledgement.** A probe is a single datagram to a group address; nothing confirms that it arrived. A lost datagram is never resent, so the program sends each probe twice.
- **No de-duplication.** Because the probe goes out twice, and because a device answers once per service it offers, the same device answers several times. The program shows these duplicates and merges them by address.
- **Unicast answers to a multicast question.** Each reply comes straight back to the program's own port.

## 4. How TCP shows up in the program

- **Handshake as a measurement.** For each device the program starts 28 non-blocking `connect()` calls at once and collects them with `poll()`. A SYN-ACK completes the handshake: **open**. A RST: **closed**. No answer before the timeout (default 800 ms): **filtered**, the SYN was dropped by a firewall.
- **Reliable, ordered byte stream.** The UPnP description is read with an HTTP GET over one TCP connection. The program reads the stream until the server closes the connection (FIN); TCP takes care of order and retransmission.

The `--explain` option narrates each datagram and connection, so the behaviour of both protocols can be followed line by line:

![--explain on the lab network, scrolled back to the end of discovery and the TCP checks](screenshots/lab-explain.png)

The window is scrolled back to the end of discovery. The WS-Discovery probe goes out twice (copy 1/2, 2/2), the printer and the camera each answer twice, and the program marks the repeats as "UDP does not de-duplicate". Then, per device, one TCP connection (SYN, SYN-ACK, ACK) reads the UPnP description of the NAS and of the router until FIN, and the port check shows open ports (SYN-ACK) on every device and two filtered ports (telnet 23, 8080) on the camera, whose firewall drops those SYNs.

## 5. Implementation

The program is written in C11 with only the C library: about 1,560 lines including the lab device. It needs no root privileges.

| Path | Purpose |
| --- | --- |
| `src/main.c` | options, the five steps, report |
| `src/netinfo.c` | interface, address, subnet, default route |
| `src/udp.c` | multicast socket, probe sending, reply collection |
| `src/ssdp.c`, `src/mdns.c`, `src/wsd.c` | the three UDP discovery protocols |
| `src/upnp.c` | UPnP description over TCP/HTTP (with XML entity decoding) |
| `src/portscan.c` | TCP connect scan and port states |
| `src/device.c` | device list and device type |
| `src/trace.c` | `--explain` output |
| `lab/` | fake device (`responder.c`) and a podman demo network |
| Releases (`bin/` in archives) | prebuilt Linux binaries (`port-inspector-linux-x86_64`, `port-inspector-linux-arm64`) |

The device type is decided from every announcement, not only the first. A TV answers SSDP once per service it offers (DIAL receiver, MediaRenderer, a vendor TV type), and all of these types are kept, together with the `SERVER` header and the mDNS host name. Specific hints are checked before general ones. TVs, Chromecasts and Windows PCs all announce a UPnP MediaRenderer, and Macs announce AirPlay. So the TV, streaming device and computer hints come first, and these devices are not all reported as "Media player".

## 6. Test 1: the podman lab

`lab/run.sh` builds a podman bridge network with five fake devices. They are built from `lab/responder.c`, which answers SSDP (and serves a UPnP description), mDNS and WS-Discovery and listens on chosen TCP ports. The camera runs nftables rules that drop SYNs to ports 23 and 8080, to show filtered ports.

| Device | Announces | Open TCP ports |
| --- | --- | --- |
| router | SSDP InternetGatewayDevice | 53, 80, 443, 49152 |
| printer | mDNS `_ipp._tcp`, WS-Discovery PrintDeviceType | 80, 443, 631, 9100 |
| nas | SSDP MediaServer, mDNS `_smb._tcp` `_http._tcp` | 22, 80, 445, 5000, 49152 |
| desktop | mDNS `_workstation._tcp` `_ssh._tcp` | 22, 3389 |
| camera | WS-Discovery NetworkVideoTransmitter | 80, 554 (23 and 8080 filtered) |

All five devices were found, typed and checked as configured:

![Scan of the lab network](screenshots/lab-scan.png)

## 7. Test 2: a real Wi-Fi network

The program was also run on a real Wi-Fi network (a /21 private network). The three screenshots are the same run, with the terminal scrolled to the top, the middle and the end. The owners' names in Mac host names are pixelated; the whole run, with those names masked, is in `docs/real-network.txt`.

![Real network, top: the command, the discovery summary, smart TVs and Apple devices](screenshots/real-network-1.png)

![Real network, middle: Chromecasts (Streaming device) and devices with only opaque mDNS services (Unknown)](screenshots/real-network-2.png)

![Real network, end: the printer, a firewalled device, a Mac and the total](screenshots/real-network-3.png)

| Result | Value |
| --- | --- |
| Devices that answered | 42 (SSDP 25, mDNS 24, WS-Discovery 1; some answered more than one) |
| Device types | Smart TV 22, Apple device 9, Computer 4, Streaming device 2, Smart home device 1, Printer 1, Unknown 3 |
| Most common open port | 8080/http-alt on 18 devices (17 Samsung TVs/displays and 1 printer) |
| Other open ports | 7000/airplay 7, 49152/upnp 7, 8008/chromecast and 8443/https-alt 2 each; the printer exposes 80, 443, 515, 631, 8080 and 9100 |
| Firewalled hosts | six devices (three computers, two Apple devices and one Unknown) sent no RST at all: every port without a service was filtered (26 to 28 of 28), the sign of a host firewall that drops SYNs instead of refusing them |

The three Unknown devices advertised only mDNS services that name no device type (`_asquic._udp`, `_rdlink._tcp` and a service named by a hardware address).

## 8. Use of agentic AI

An agentic AI coding assistant was the development partner. It took part in the plan (which discovery protocols to use, how far UDP replies can identify a product), the code, the podman lab, the screenshots and this report. Its changes were built and run on my own machine, against the lab and a real network. One example of the loop: the first real-network run showed that the same TV model was typed "Unknown" or "Media player" depending on which SSDP reply came first. That led to keeping every SSDP service type and ordering the type hints, and the next run was checked against the lab and the real network again.

## 9. Limitations and responsible use

- Only devices that announce themselves are found; the program does not sweep the subnet. A silent device stays invisible.
- UDP replies do not always name a product. When no announcement gives a type, the device is shown as Unknown.
- Only 28 well-known TCP ports are checked, and only IPv4 is supported.
- Scan only networks you own or are allowed to test. The program contacts only devices that answered its discovery, on a fixed list of ports.

## 10. Build and run

Prebuilt Linux binaries (built on Debian 13 against glibc, no extra libraries) are attached to **GitHub Releases** (and included under `bin/` in release archives):

```
chmod +x port-inspector-linux-x86_64
./port-inspector-linux-x86_64            # Linux x86_64
./port-inspector-linux-arm64             # Linux ARM64 (aarch64)
./port-inspector-linux-x86_64 --explain  # narrate every datagram and connection
```

To build from source or run the reproducible podman lab:

```
make
./port-inspector              # scan the network of the default route
./port-inspector --explain    # narrate every datagram and connection
./port-inspector -i wlan0 -d 3000 -t 1000

lab/run.sh                    # build the lab, start the devices, scan with --explain
lab/run.sh down               # remove the lab
```

Building from source requires Linux and a C11 compiler; the lab requires rootless podman with `pasta` (package `passt`).
