#!/usr/bin/env bash
# Podman lab: a private bridge network with fake devices, then a scan from inside it.
#   lab/run.sh up        build the image, create the network and start the devices
#   lab/run.sh scan ...  run port-inspector on the lab network (extra args are passed on, e.g. --explain)
#   lab/run.sh down      remove the devices and the network
#   lab/run.sh           up + scan --explain
set -euo pipefail

cd "$(dirname "$0")/.."
IMAGE=localhost/port-inspector:lab
NET=pi-lab
PREFIX=pi-lab

device() { # name, extra podman args..., -- , responder args...
    local name=$1; shift
    local podman_args=()
    while [[ $# -gt 0 && $1 != -- ]]; do podman_args+=("$1"); shift; done
    shift
    podman run -d --replace --name "$PREFIX-$name" --network "$NET" "${podman_args[@]}" \
        --entrypoint responder "$IMAGE" --name "$name" "$@" >/dev/null
    echo "started $name"
}

up() {
    podman build -q -t "$IMAGE" -f Containerfile . >/dev/null
    podman network exists "$NET" || podman network create --subnet 10.89.40.0/24 "$NET" >/dev/null

    device router -- --ssdp InternetGatewayDevice --manufacturer "Lab Networks" --model "LR-1000" --tcp 53,80,443
    device printer -- --wsd "wsdp:Device wprt:PrintDeviceType" --mdns printer --service _ipp._tcp --tcp 80,443,631,9100
    device nas -- --ssdp MediaServer --manufacturer "Lab Storage" --model "NAS-2" \
        --mdns nas --service _smb._tcp --service _http._tcp --tcp 22,80,445,5000
    device desktop -- --mdns desktop --service _workstation._tcp --service _ssh._tcp --tcp 22,3389
    # The camera drops SYNs to telnet and RTSP-over-HTTP ports: those show up as "filtered".
    device camera --cap-add NET_ADMIN -- --wsd "dn:NetworkVideoTransmitter" --tcp 80,554
    podman exec -i "$PREFIX-camera" nft -f - <<'EOF'
table inet lab {
  chain input {
    type filter hook input priority 0;
    tcp dport { 23, 8080 } drop
  }
}
EOF
    sleep 1
}

scan() {
    podman run --rm --network "$NET" "$IMAGE" "$@"
}

down() {
    podman rm -f $(podman ps -aq --filter "name=^$PREFIX-") >/dev/null 2>&1 || true
    podman network rm "$NET" >/dev/null 2>&1 || true
    echo "lab removed"
}

case "${1:-all}" in
    up) up ;;
    scan) shift; scan "$@" ;;
    down) down ;;
    all) up; scan --explain ;;
    *) echo "usage: $0 [up|scan [args]|down]" >&2; exit 2 ;;
esac
