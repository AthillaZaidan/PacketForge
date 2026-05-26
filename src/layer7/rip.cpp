#include "layer7/rip.hpp"

#include "core/router_node.hpp"
#include "core/interface.hpp"
#include "layer2/ethernet.hpp"
#include "layer3/ipv4.hpp"
#include "layer4/udp.hpp"
#include "layer4/transport.hpp"
#include "utils/network_utils.hpp"

#include <iostream>
#include <algorithm>

namespace tcb {

// ─── RipMessage ────────────────────────────────────────────────

std::vector<uint8_t> RipMessage::toBytes() const {
    std::vector<uint8_t> bytes;
    bytes.push_back(command);
    bytes.push_back(VERSION);
    bytes.push_back(0); bytes.push_back(0); // routing domain

    for (const auto& r : routes_) {
        // Address Family Identifier (2 bytes, 2 = IP)
        bytes.push_back(0x00); bytes.push_back(0x02);
        // Route Tag (2 bytes, unused)
        bytes.push_back(0x00); bytes.push_back(0x00);

        // IP Address (4 bytes)
        std::string netIp;
        int prefixLen = 0;
        parseCidr(r.network, netIp, prefixLen);
        auto ipBytes = ipToBytes(netIp);
        if (ipBytes.size() < 4) ipBytes.resize(4, 0);
        bytes.insert(bytes.end(), ipBytes.begin(), ipBytes.end());

        // Subnet Mask (4 bytes)
        uint32_t mask = (prefixLen == 0) ? 0 : (0xFFFFFFFFu << (32 - prefixLen));
        for (int i = 3; i >= 0; --i) {
            bytes.push_back(static_cast<uint8_t>((mask >> (i * 8)) & 0xFF));
        }

        // Next Hop (4 bytes)
        auto nhBytes = ipToBytes(r.nextHop.empty() ? "0.0.0.0" : r.nextHop);
        if (nhBytes.size() < 4) nhBytes.resize(4, 0);
        bytes.insert(bytes.end(), nhBytes.begin(), nhBytes.end());

        // Metric (4 bytes, big-endian)
        uint32_t met = static_cast<uint32_t>(r.metric);
        for (int i = 3; i >= 0; --i) {
            bytes.push_back(static_cast<uint8_t>((met >> (i * 8)) & 0xFF));
        }
    }
    return bytes;
}

RipMessage RipMessage::fromBytes(const std::vector<uint8_t>& raw) {
    RipMessage msg;
    if (raw.size() < 4) return msg;

    msg.command = raw[0];
    size_t offset = 4;

    while (offset + 20 <= raw.size()) {
        uint16_t afi = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
        offset += 2;

        if (afi != 2) {
            offset += 18;
            continue;
        }

        offset += 2; // route tag

        std::string ip = bytesToIp(std::vector<uint8_t>(raw.begin() + offset, raw.begin() + offset + 4));
        offset += 4;

        // Subnet mask -> prefix length
        std::vector<uint8_t> maskBytes(raw.begin() + offset, raw.begin() + offset + 4);
        offset += 4;
        uint32_t mask = (static_cast<uint32_t>(maskBytes[0]) << 24) |
                        (static_cast<uint32_t>(maskBytes[1]) << 16) |
                        (static_cast<uint32_t>(maskBytes[2]) << 8) |
                        static_cast<uint32_t>(maskBytes[3]);
        int prefixLen = 0;
        for (int i = 31; i >= 0; --i) {
            if (mask & (1u << i)) prefixLen = 32 - i;
            else break;
        }

        std::string nh = bytesToIp(std::vector<uint8_t>(raw.begin() + offset, raw.begin() + offset + 4));
        offset += 4;

        uint32_t metric = (static_cast<uint32_t>(raw[offset]) << 24) |
                          (static_cast<uint32_t>(raw[offset + 1]) << 16) |
                          (static_cast<uint32_t>(raw[offset + 2]) << 8) |
                          static_cast<uint32_t>(raw[offset + 3]);
        offset += 4;

        RipRoute r;
        r.network = ip + "/" + std::to_string(prefixLen);
        r.nextHop = nh;
        r.metric = static_cast<int>(metric);
        msg.routes().push_back(r);
    }

    return msg;
}

// ─── RipEngine ─────────────────────────────────────────────────

RipEngine::RipEngine(RouterNode* router) : router_(router) {}

void RipEngine::addConnectedRoutes() {
    for (const auto& [port, iface] : router_->interfaces()) {
        if (iface->ipAddress().empty()) continue;
        std::string ip;
        int prefixLen = 0;
        if (!parseCidr(iface->ipAddress(), ip, prefixLen)) continue;

        std::string network = getNetworkAddress(ip, prefixLen);
        std::string cidr = network + "/" + std::to_string(prefixLen);

        bool exists = false;
        for (auto& r : ripRoutes_) {
            if (r.network == cidr && r.metric == 1) { exists = true; break; }
        }
        if (!exists) {
            RipRoute r;
            r.network = cidr;
            r.nextHop = "0.0.0.0";
            r.metric = 1;
            ripRoutes_.push_back(r);
        }
    }
}

void RipEngine::triggerUpdate() {
    if (!enabled) return;

    addConnectedRoutes();
    std::cout << "[" << router_->name() << ":RIP] Triggering RIP update. Routes: " << ripRoutes_.size() << "\n";

    // Build RIP message with all routes
    RipMessage msg;
    msg.command = RipMessage::COMMAND_RESPONSE;
    msg.routes() = ripRoutes_;

    // For each connected route, fix the next hop to the interface IP
    // and send out each interface that has an IP
    for (const auto& [port, iface] : router_->interfaces()) {
        if (iface->ipAddress().empty() || !iface->link()) continue;

        // Set next hop for connected routes on this interface
        for (auto& r : msg.routes()) {
            if (r.metric == 1 && r.nextHop == "0.0.0.0") {
                r.nextHop = stripCidr(iface->ipAddress());
            }
        }

        auto ripBytes = msg.toBytes();

        // Send via UDP broadcast (255.255.255.255) on RIP port
        std::string srcIp = stripCidr(iface->ipAddress());

        UdpDatagram dg;
        dg.setSourcePort(RipMessage::RIP_PORT);
        dg.setDestPort(RipMessage::RIP_PORT);
        dg.setPayload(ripBytes);

        auto udpBytes = dg.toBytesWithChecksum(srcIp, "255.255.255.255");

        Ipv4Packet ipPkt;
        ipPkt.setSourceIp(srcIp);
        ipPkt.setDestIp("255.255.255.255");
        ipPkt.setProtocol(Ipv4Packet::PROTO_UDP);
        ipPkt.setTtl(1);
        ipPkt.setPayload(udpBytes);
        ipPkt.setTotalLength(static_cast<uint16_t>(20 + udpBytes.size()));
        ipPkt.setChecksum(0);
        ipPkt.setChecksum(ipPkt.calculateChecksum());

        // Send out the interface directly via Ethernet broadcast
        EthernetFrame frame;
        frame.setDstMac(macToBytes("FF:FF:FF:FF:FF:FF"));
        frame.setSrcMac(macToBytes(iface->macAddress()));
        frame.setEtherType(ETHER_TYPE_IPV4);
        frame.setPayload(ipPkt.toBytes());

        std::cout << "[" << router_->name() << ":RIP] Sending update via port " << port << " (" << iface->ipAddress() << ")\n";
        iface->send(frame.toBytes());
    }
}

void RipEngine::handleRipMessage(const std::string& srcIp, const RipMessage& msg) {
    if (msg.command != RipMessage::COMMAND_RESPONSE) return;

    std::cout << "[" << router_->name() << ":RIP] Received RIP response from " << srcIp
              << " with " << msg.routes().size() << " routes.\n";

    addConnectedRoutes();

    bool changed = false;
    for (const auto& recvRoute : msg.routes()) {
        int newMetric = recvRoute.metric + 1;
        if (newMetric >= 16) continue; // infinity

        std::string nextHop = recvRoute.nextHop;
        if (nextHop == "0.0.0.0" || nextHop.empty()) nextHop = srcIp;

        // Split horizon with poison reverse: mark routes that go back through sender as 16
        // Find if we have this route already
        bool found = false;
        for (auto& existing : ripRoutes_) {
            if (existing.network == recvRoute.network) {
                found = true;
                if (newMetric < existing.metric || existing.nextHop == nextHop) {
                    existing.metric = (newMetric < existing.metric) ? newMetric : existing.metric;
                    existing.nextHop = (newMetric < existing.metric) ? nextHop : existing.nextHop;
                    changed = true;
                }
                break;
            }
        }

        if (!found) {
            RipRoute newRoute;
            newRoute.network = recvRoute.network;
            newRoute.nextHop = nextHop;
            newRoute.metric = newMetric;
            ripRoutes_.push_back(newRoute);
            changed = true;
            std::cout << "[" << router_->name() << ":RIP] New route: " << newRoute.network
                      << " via " << newRoute.nextHop << " metric=" << newRoute.metric << "\n";
        }
    }

    if (changed) {
        rebuildRoutingTableFromRip();
    }
}

void RipEngine::rebuildRoutingTableFromRip() {
    router_->clearDynamicRoutes();

    for (const auto& rr : ripRoutes_) {
        if (rr.metric >= 16) continue;

        // Find which interface reaches the next hop
        int outPort = -1;
        for (const auto& [port, iface] : router_->interfaces()) {
            if (!iface->ipAddress().empty()) {
                std::string ifaceIp = stripCidr(iface->ipAddress());
                // For connected routes (metric 1) or routes where next hop is this interface's network
                outPort = port;
                break; // just pick the first available
            }
        }

        // Better: find interface whose network matches nextHop
        outPort = -1;
        for (const auto& [port, iface] : router_->interfaces()) {
            if (iface->ipAddress().empty()) continue;
            std::string ifaceIp = stripCidr(iface->ipAddress());
            std::string ifaceNet;
            int ifacePrefix = 0;
            if (parseCidr(iface->ipAddress(), ifaceNet, ifacePrefix)) {
                if (rr.metric == 1) {
                    outPort = port;
                    break;
                }
                if (isSameSubnet(rr.nextHop, ifaceNet, ifacePrefix)) {
                    outPort = port;
                    break;
                }
            }
        }

        if (outPort < 0) {
            for (const auto& [port, iface] : router_->interfaces()) {
                if (!iface->ipAddress().empty()) { outPort = port; break; }
            }
        }

        if (outPort < 0) continue;

        RouteEntry re;
        re.destination = rr.network;
        re.nextHop = rr.nextHop;
        re.interfacePort = outPort;
        re.metric = rr.metric;
        router_->addRoute(rr.network, rr.nextHop, outPort, rr.metric);
    }
}

}
