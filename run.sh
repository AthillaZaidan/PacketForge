#!/usr/bin/env bash
set -e

CXX=${CXX:-g++}
CXXFLAGS=(-std=c++17 -Wall -Wextra -pedantic -Iinclude)

SOURCES=(
  src/cli.cpp
  src/main.cpp
  src/core/host_node.cpp
  src/core/interface.cpp
  src/core/link.cpp
  src/core/node.cpp
  src/core/packet.cpp
  src/core/router_node.cpp
  src/core/switch_node.cpp
  src/core/topology.cpp
  src/layer2/arp.cpp
  src/layer2/ethernet.cpp
  src/layer3/icmp.cpp
  src/layer3/ipv4.cpp
  src/layer4/tcp.cpp
  src/layer4/tcp_socket.cpp
  src/layer4/transport.cpp
  src/layer4/udp.cpp
  src/layer7/magi_socket.cpp
  src/layer7/dhcp_server.cpp
  src/layer7/dns_server.cpp
  src/layer7/http_server.cpp
  src/layer7/rip.cpp
  src/middleboxes/acl.cpp
  src/middleboxes/nat.cpp
  src/utils/network_utils.cpp
  src/utils/visualizer.cpp
)

TARGET="build/tcb_system"

mkdir -p build

"$CXX" "${CXXFLAGS[@]}" "${SOURCES[@]}" -o "$TARGET"

./"$TARGET"
