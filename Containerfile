# One image for the scanner and the lab's fake devices.
FROM docker.io/library/debian:13-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev make && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Makefile ./
COPY src ./src
COPY lab ./lab
RUN make && cc -std=c11 -D_DEFAULT_SOURCE -O2 -Wall -Wextra -o responder lab/responder.c

FROM docker.io/library/debian:13-slim
# nftables lets the lab drop SYNs on one device to show "filtered" ports.
RUN apt-get update && apt-get install -y --no-install-recommends nftables && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/port-inspector /src/responder /usr/local/bin/
ENTRYPOINT ["port-inspector"]
