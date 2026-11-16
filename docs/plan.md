# Port Inspector: Plan

*UDP Device Discovery & TCP Port Scanner*

A small port scanner for the local network: find the devices that announce themselves over UDP, identify what product each one is, then check which TCP services it exposes. The result is easier to read than a plain port scan, and the reason for using both UDP and TCP is clear.

## Flow

1. **Local network detection**: `getifaddrs()` → IPv4 address, subnet, interface
2. **UDP discovery and identification**: SSDP, mDNS and WS-Discovery; collect IP, host name, model, manufacturer
3. **TCP connect scan**: check well-known ports on each device found
4. **Device and port report**: device type, model, open TCP ports

## Expected output

```
$ port-inspector

Network: 192.168.1.0/24

[1] 192.168.1.1
    Device   : Router
    Product  : Example Router
    Protocol : SSDP
    TCP      : 53, 80, 443

[2] 192.168.1.20
    Device   : Printer
    Product  : Example Laser Printer
    Protocol : WS-Discovery
    TCP      : 80, 443, 631, 9100

[3] 192.168.1.30
    Device   : Computer
    Hostname : desktop.local
    Protocol : mDNS
    TCP      : 22, 445

Discovered 3 devices
```

This is an example; device types, products and open ports depend on the actual replies and scan results.

## How far products can be identified

UDP replies do not always give the exact manufacturer and model.

| Protocol | Information available | Product identification |
| --- | --- | --- |
| SSDP | device type, server, description URL | fairly good |
| mDNS / DNS-SD | host name, service names, TXT attributes | limited |
| WS-Discovery | device type, endpoint, metadata address | depends on the device |

- Fetching the description URL in SSDP's `LOCATION` over HTTP often gives the manufacturer (`manufacturer`), model (`modelName`) and device name (`friendlyName`). This step adds HTTP over TCP.
- mDNS gives the advertised services through DNS-SD PTR/SRV/TXT records, but not necessarily the manufacturer or model.
- When no product information is available, show `Unknown`.

## Minimum scope

Two weeks, written concisely in C.

| Feature | Implementation |
| --- | --- |
| IP/subnet detection | `getifaddrs()` |
| UDP device discovery | SSDP M-SEARCH |
| Product information | SSDP replies and the UPnP description |
| TCP port check | non-blocking `connect()` |
| Ports checked | 20 to 30 well-known ports |
| Output | IP, product, protocol, open ports |

This gives a complete flow: **UDP discovery → identification → TCP port scan → report**. Keep the discovery part modular so that mDNS and WS-Discovery can be added later.

The goal is not a general-purpose scanner like Nmap but **a tool that finds the devices announcing themselves on the local network and shows what product each one is and which TCP services it exposes**. Scan only networks you manage or are allowed to test.
