#include "core/router_node.hpp"

#include "core/interface.hpp"
#include "layer2/ethernet.hpp"
#include "layer3/ipv4.hpp"
#include "layer3/icmp.hpp"
#include "layer4/udp.hpp"
#include "layer4/tcp.hpp"
#include "utils/network_utils.hpp"

#include <algorithm>
#include <iostream>

namespace tcb {

RouterNode::RouterNode(std::string name)
    : Node(std::move(name), NodeType::Router), ripEngine_(this) {}

const std::vector<RouteEntry>& RouterNode::routingTable() const { return routingTable_; }

void RouterNode::setRoutingTable(std::vector<RouteEntry> routes) {
    routingTable_ = std::move(routes);
}

void RouterNode::addRoute(const std::string& dest, const std::string& nextHop, int port, int metric) {
    for (auto& existing : routingTable_) {
        if (existing.destination == dest && existing.nextHop == nextHop && existing.interfacePort == port) {
            existing.metric = metric;
            return;
        }
    }
    RouteEntry re{dest, nextHop, port, metric};
    routingTable_.push_back(re);
    dynamicRoutes_.push_back(re);
}

void RouterNode::clearDynamicRoutes() {
    routingTable_.erase(
        std::remove_if(routingTable_.begin(), routingTable_.end(), [this](const RouteEntry& r) {
            for (const auto& dr : dynamicRoutes_) {
                if (dr.destination == r.destination && dr.nextHop == r.nextHop && dr.interfacePort == r.interfacePort)
                    return true;
            }
            return false;
        }),
        routingTable_.end());
    dynamicRoutes_.clear();
}

void RouterNode::handleReceive(const Interface* fromInterface, const std::vector<uint8_t>& rawBytes) {
    auto frameOpt = EthernetFrame::fromBytes(rawBytes);
    if (!frameOpt.has_value()) return;
    const auto& frame = frameOpt.value();

    if (frame.etherType() == ETHER_TYPE_ARP) {
        handleArp(fromInterface, frame.payload());
    } else if (frame.etherType() == ETHER_TYPE_IPV4) {
        handleIpv4(fromInterface, frame.payload());
    }
}

void RouterNode::handleArp(const Interface* fromInterface, const std::vector<uint8_t>& payload) {
    auto arpOpt = ARPMessage::fromBytes(payload);
    if (!arpOpt.has_value()) return;
    const auto& arp = arpOpt.value();

    if (arp.opcode() == ARP_OPCODE_REQUEST) {
        for (const auto& [port, iface] : interfaces()) {
            if (stripCidr(iface->ipAddress()) == arp.targetIp()) {
                std::cout << "[" << name() << "] Received ARP Request for " << arp.targetIp()
                          << " on port " << fromInterface->portNumber()
                          << ", sending ARP Reply.\n";

                ARPMessage reply;
                reply.setOpcode(ARP_OPCODE_REPLY);
                reply.setSenderMac(macToBytes(iface->macAddress()));
                reply.setSenderIp(arp.targetIp());
                reply.setTargetMac(arp.senderMac());
                reply.setTargetIp(arp.senderIp());

                EthernetFrame frm;
                frm.setDstMac(arp.senderMac());
                frm.setSrcMac(macToBytes(iface->macAddress()));
                frm.setEtherType(ETHER_TYPE_ARP);
                frm.setPayload(reply.toBytes());

                fromInterface->send(frm.toBytes());
                return;
            }
        }

        // NAT: respond to ARP for public IPs
        if (natTable_.isEnabled()) {
            for (const auto& entry : natTable_.entries()) {
                for (const auto& [port, iface] : interfaces()) {
                    if (stripCidr(iface->ipAddress()) == arp.targetIp() ||
                        entry.publicIp == arp.targetIp()) {
                        if (stripCidr(iface->ipAddress()) != entry.publicIp) continue;
                        ARPMessage reply;
                        reply.setOpcode(ARP_OPCODE_REPLY);
                        reply.setSenderMac(macToBytes(iface->macAddress()));
                        reply.setSenderIp(arp.targetIp());
                        reply.setTargetMac(arp.senderMac());
                        reply.setTargetIp(arp.senderIp());

                        EthernetFrame frm;
                        frm.setDstMac(arp.senderMac());
                        frm.setSrcMac(macToBytes(iface->macAddress()));
                        frm.setEtherType(ETHER_TYPE_ARP);
                        frm.setPayload(reply.toBytes());
                        fromInterface->send(frm.toBytes());
                        return;
                    }
                }
            }
        }
    } else if (arp.opcode() == ARP_OPCODE_REPLY) {
        std::string senderMac = bytesToMac(arp.senderMac());
        std::cout << "[" << name() << "] ARP Reply received from " << arp.senderIp()
                  << " (MAC: " << senderMac << ").\n";
        arpCache_.setEntry(arp.senderIp(), senderMac);

        auto queued = arpCache_.dequeuePackets(arp.senderIp());
        auto* outIface = fromInterface;
        for (const auto& pkt : queued) {
            EthernetFrame frm;
            frm.setDstMac(arp.senderMac());
            frm.setSrcMac(macToBytes(outIface->macAddress()));
            frm.setEtherType(ETHER_TYPE_IPV4);
            frm.setPayload(pkt);
            outIface->send(frm.toBytes());
        }
    }
}

bool RouterNode::applyAcl(const std::string& srcIp, const std::string& dstIp,
                           uint8_t protocol, uint16_t srcPort, uint16_t dstPort) const {
    if (aclTable_.shouldDrop(srcIp, dstIp, protocol, srcPort, dstPort)) {
        std::cout << "[" << name() << ":ACL] Dropped packet from " << srcIp << " to " << dstIp << "\n";
        return true;
    }
    return false;
}

void RouterNode::handleIpv4(const Interface* fromInterface, const std::vector<uint8_t>& payload) {
    auto pktOpt = Ipv4Packet::fromBytes(payload);
    if (!pktOpt.has_value()) {
        std::cout << "[" << name() << "] Failed to parse IPv4 packet. Dropping.\n";
        return;
    }
    auto pkt = pktOpt.value();

    // Check if destined for a public NAT IP - rewrite destination
    std::string actualDest = pkt.destIp();
    uint16_t tcpSrcPort = 0, tcpDstPort = 0;
    uint16_t udpSrcPort = 0, udpDstPort = 0;

    if (pkt.protocol() == Ipv4Packet::PROTO_TCP) {
        auto tcpOpt = TCPSegment::fromBytes(pkt.payload());
        if (tcpOpt.has_value()) {
            tcpSrcPort = tcpOpt->sourcePort();
            tcpDstPort = tcpOpt->destPort();
        }
    } else if (pkt.protocol() == Ipv4Packet::PROTO_UDP) {
        auto udpOpt = UdpDatagram::fromBytes(pkt.payload());
        if (udpOpt.has_value()) {
            udpSrcPort = udpOpt->sourcePort();
            udpDstPort = udpOpt->destPort();
        }
    }

    // NAT inbound translation
    if (natTable_.isEnabled()) {
        std::string origIp;
        uint16_t origPort = 0;
        std::string result = natTable_.translateInbound(pkt.destIp(),
            (pkt.protocol() == Ipv4Packet::PROTO_TCP) ? tcpDstPort :
            (pkt.protocol() == Ipv4Packet::PROTO_UDP) ? udpDstPort : 0,
            origIp, origPort);

        if (!result.empty()) {
            std::cout << "[" << name() << ":NAT] Inbound " << pkt.destIp() << " -> " << origIp << "\n";
            actualDest = origIp;
        }
    }

    // ACL check
    if (applyAcl(pkt.sourceIp(), actualDest, pkt.protocol(),
                  (pkt.protocol() == Ipv4Packet::PROTO_TCP) ? tcpSrcPort :
                  (pkt.protocol() == Ipv4Packet::PROTO_UDP) ? udpSrcPort : 0,
                  (pkt.protocol() == Ipv4Packet::PROTO_TCP) ? tcpDstPort :
                  (pkt.protocol() == Ipv4Packet::PROTO_UDP) ? udpDstPort : 0)) {
        return;
    }

    // RIP handling on UDP port 520
    if (pkt.protocol() == Ipv4Packet::PROTO_UDP) {
        auto udpOpt = UdpDatagram::fromBytes(pkt.payload());
        if (udpOpt.has_value() && udpOpt->destPort() == RipMessage::RIP_PORT) {
            auto ripMsg = RipMessage::fromBytes(udpOpt->payload());
            ripEngine_.handleRipMessage(pkt.sourceIp(), ripMsg);
            return;
        }
    }

    // Validate checksum
    if (!pkt.verifyChecksum()) {
        std::cout << "[" << name() << "] IPv4 checksum invalid. Dropping packet.\n";
        return;
    }

    // NAT outbound: translate source IP before processing further
    if (natTable_.isEnabled()) {
        // Check if source is from private side
        bool isPrivate = false;
        for (const auto& [port, iface] : interfaces()) {
            if (!iface->ipAddress().empty()) {
                std::string ifaceIp;
                int ifacePrefix = 0;
                if (parseCidr(iface->ipAddress(), ifaceIp, ifacePrefix)) {
                    if (isSameSubnet(pkt.sourceIp(), ifaceIp, ifacePrefix) && port != fromInterface->portNumber()) {
                        isPrivate = true;
                        break;
                    }
                }
            }
        }

        if (isPrivate) {
            std::string newIp;
            uint16_t newPort = 0;
            natTable_.translateOutbound(pkt.sourceIp(),
                (pkt.protocol() == Ipv4Packet::PROTO_TCP) ? tcpSrcPort :
                (pkt.protocol() == Ipv4Packet::PROTO_UDP) ? udpSrcPort : 0,
                newIp, newPort);

            if (!newIp.empty()) {
                std::cout << "[" << name() << ":NAT] Outbound " << pkt.sourceIp()
                          << " -> " << newIp << ":" << newPort << "\n";
                pkt.setSourceIp(newIp);

                // Update TCP/UDP source port in payload
                if (pkt.protocol() == Ipv4Packet::PROTO_TCP && newPort != 0) {
                    auto tcpSeg = TCPSegment::fromBytes(pkt.payload());
                    if (tcpSeg.has_value()) {
                        tcpSeg->setSourcePort(newPort);
                        pkt.setPayload(tcpSeg->toBytesWithChecksum(pkt.sourceIp(), pkt.destIp()));
                    }
                } else if (pkt.protocol() == Ipv4Packet::PROTO_UDP && newPort != 0) {
                    auto udpDg = UdpDatagram::fromBytes(pkt.payload());
                    if (udpDg.has_value()) {
                        udpDg->setSourcePort(newPort);
                        pkt.setPayload(udpDg->toBytesWithChecksum(pkt.sourceIp(), pkt.destIp()));
                    }
                }
            }
        }
    }

    // Decrement TTL
    uint8_t newTtl = pkt.ttl() - 1;
    if (newTtl == 0) {
        std::cout << "[" << name() << "] TTL expired. Sending ICMP Time Exceeded to " << pkt.sourceIp() << ".\n";
        sendIcmpError(pkt.sourceIp(), pkt.destIp(), IcmpMessage::TYPE_TIME_EXCEEDED, 0, payload);
        return;
    }

    pkt.setTtl(newTtl);
    pkt.setChecksum(0);
    pkt.setChecksum(pkt.calculateChecksum());

    // Check if packet is destined for one of our interfaces
    for (const auto& [port, iface] : interfaces()) {
        if (stripCidr(iface->ipAddress()) == actualDest || actualDest == "255.255.255.255") {
            if (pkt.protocol() == Ipv4Packet::PROTO_ICMP) {
                auto icmpOpt = IcmpMessage::fromBytes(pkt.payload());
                if (icmpOpt.has_value() && icmpOpt.value().type() == IcmpMessage::TYPE_ECHO_REQUEST) {
                    std::cout << "[" << name() << "] ICMP Echo Request received for router interface. Sending Echo Reply.\n";
                    IcmpMessage reply;
                    reply.setType(IcmpMessage::TYPE_ECHO_REPLY);
                    reply.setCode(0);
                    reply.setIdentifier(icmpOpt.value().identifier());
                    reply.setSequence(icmpOpt.value().sequence());
                    reply.setPayload(icmpOpt.value().payload());
                    reply.setChecksum(0);
                    reply.setChecksum(reply.calculateChecksum());

                    Ipv4Packet ipReply;
                    ipReply.setSourceIp(stripCidr(iface->ipAddress()));
                    ipReply.setDestIp(pkt.sourceIp());
                    ipReply.setProtocol(Ipv4Packet::PROTO_ICMP);
                    ipReply.setTtl(64);
                    ipReply.setPayload(reply.toBytes());
                    ipReply.setTotalLength(static_cast<uint16_t>(20 + ipReply.payload().size()));
                    ipReply.setChecksum(0);
                    ipReply.setChecksum(ipReply.calculateChecksum());

                    std::string nextHop = pkt.sourceIp();
                    if (arpCache_.hasEntry(nextHop)) {
                        std::string dstMac = arpCache_.getMac(nextHop);
                        EthernetFrame frm;
                        frm.setDstMac(macToBytes(dstMac));
                        frm.setSrcMac(macToBytes(fromInterface->macAddress()));
                        frm.setEtherType(ETHER_TYPE_IPV4);
                        frm.setPayload(ipReply.toBytes());
                        fromInterface->send(frm.toBytes());
                    } else {
                        arpCache_.enqueuePacket(nextHop, ipReply.toBytes());
                        ARPMessage arpReq;
                        arpReq.setOpcode(ARP_OPCODE_REQUEST);
                        arpReq.setSenderMac(macToBytes(fromInterface->macAddress()));
                        arpReq.setSenderIp(stripCidr(fromInterface->ipAddress()));
                        arpReq.setTargetMac(macToBytes("00:00:00:00:00:00"));
                        arpReq.setTargetIp(nextHop);

                        EthernetFrame arpFrame;
                        arpFrame.setDstMac(macToBytes("FF:FF:FF:FF:FF:FF"));
                        arpFrame.setSrcMac(macToBytes(fromInterface->macAddress()));
                        arpFrame.setEtherType(ETHER_TYPE_ARP);
                        arpFrame.setPayload(arpReq.toBytes());
                        fromInterface->send(arpFrame.toBytes());
                    }
                }
            }
            return;
        }
    }

    // Longest Prefix Match
    const RouteEntry* route = longestPrefixMatch(actualDest);
    if (!route) {
        std::cout << "[" << name() << "] No route to " << actualDest
                  << ". Sending ICMP Destination Unreachable.\n";
        sendIcmpError(pkt.sourceIp(), actualDest, IcmpMessage::TYPE_DEST_UNREACHABLE, 0, payload);
        return;
    }

    std::string nextHopIp = route->nextHop.empty() ? actualDest : route->nextHop;
    int outPort = route->interfacePort;

    if (nextHopIp == "0.0.0.0") {
        nextHopIp = actualDest;
    }

    auto outIface = getInterface(outPort);
    if (!outIface || !outIface->link()) {
        std::cout << "[" << name() << "] Output interface " << outPort << " not connected. Dropping.\n";
        return;
    }

    if (pkt.totalLength() == 0) {
        pkt.setTotalLength(static_cast<uint16_t>(20 + pkt.payload().size()));
    }

    // Recalculate checksum if NAT changed source IP
    if (pkt.sourceIp() != pktOpt->sourceIp()) {
        pkt.setChecksum(0);
        pkt.setChecksum(pkt.calculateChecksum());
    }

    std::vector<uint8_t> ipBytes = pkt.toBytes();
    if (arpCache_.hasEntry(nextHopIp)) {
        std::string dstMac = arpCache_.getMac(nextHopIp);
        EthernetFrame frm;
        frm.setDstMac(macToBytes(dstMac));
        frm.setSrcMac(macToBytes(outIface->macAddress()));
        frm.setEtherType(ETHER_TYPE_IPV4);
        frm.setPayload(ipBytes);
        outIface->send(frm.toBytes());
    } else {
        std::cout << "[" << name() << "] ARP Cache miss for next hop " << nextHopIp
                  << ". Queueing packet and sending ARP Request on port " << outPort << ".\n";
        arpCache_.enqueuePacket(nextHopIp, ipBytes);
        ARPMessage arpReq;
        arpReq.setOpcode(ARP_OPCODE_REQUEST);
        arpReq.setSenderMac(macToBytes(outIface->macAddress()));
        arpReq.setSenderIp(stripCidr(outIface->ipAddress()));
        arpReq.setTargetMac(macToBytes("00:00:00:00:00:00"));
        arpReq.setTargetIp(nextHopIp);

        EthernetFrame arpFrame;
        arpFrame.setDstMac(macToBytes("FF:FF:FF:FF:FF:FF"));
        arpFrame.setSrcMac(macToBytes(outIface->macAddress()));
        arpFrame.setEtherType(ETHER_TYPE_ARP);
        arpFrame.setPayload(arpReq.toBytes());
        outIface->send(arpFrame.toBytes());
    }
}

void RouterNode::sendIcmpError(const std::string& srcIp, const std::string& /*dstIp*/, uint8_t type, uint8_t code, const std::vector<uint8_t>& originalIpHeaderPayload) {
    IcmpMessage icmp;
    icmp.setType(type);
    icmp.setCode(code);
    std::vector<uint8_t> pl = originalIpHeaderPayload;
    if (pl.size() > 28) pl.resize(28);
    icmp.setPayload(std::move(pl));
    icmp.setChecksum(0);
    icmp.setChecksum(icmp.calculateChecksum());

    Ipv4Packet ipPkt;
    ipPkt.setSourceIp(stripCidr(getInterface(1)->ipAddress()));
    ipPkt.setDestIp(srcIp);
    ipPkt.setProtocol(Ipv4Packet::PROTO_ICMP);
    ipPkt.setTtl(64);
    ipPkt.setPayload(icmp.toBytes());
    ipPkt.setTotalLength(static_cast<uint16_t>(20 + ipPkt.payload().size()));
    ipPkt.setChecksum(0);
    ipPkt.setChecksum(ipPkt.calculateChecksum());

    const RouteEntry* route = longestPrefixMatch(srcIp);
    if (!route) {
        std::cout << "[" << name() << "] Cannot send ICMP error: no route back to " << srcIp << ".\n";
        return;
    }

    std::string nextHopIp = route->nextHop.empty() ? srcIp : route->nextHop;
    if (nextHopIp == "0.0.0.0") nextHopIp = srcIp;
    int outPort = route->interfacePort;

    auto outIface = getInterface(outPort);
    if (!outIface || !outIface->link()) return;

    ipPkt.setSourceIp(stripCidr(outIface->ipAddress()));
    ipPkt.setChecksum(0);
    ipPkt.setChecksum(ipPkt.calculateChecksum());

    std::vector<uint8_t> ipBytes = ipPkt.toBytes();
    if (arpCache_.hasEntry(nextHopIp)) {
        std::string dstMac = arpCache_.getMac(nextHopIp);
        EthernetFrame frm;
        frm.setDstMac(macToBytes(dstMac));
        frm.setSrcMac(macToBytes(outIface->macAddress()));
        frm.setEtherType(ETHER_TYPE_IPV4);
        frm.setPayload(ipBytes);
        outIface->send(frm.toBytes());
    } else {
        arpCache_.enqueuePacket(nextHopIp, ipBytes);
        ARPMessage arpReq;
        arpReq.setOpcode(ARP_OPCODE_REQUEST);
        arpReq.setSenderMac(macToBytes(outIface->macAddress()));
        arpReq.setSenderIp(stripCidr(outIface->ipAddress()));
        arpReq.setTargetMac(macToBytes("00:00:00:00:00:00"));
        arpReq.setTargetIp(nextHopIp);

        EthernetFrame arpFrame;
        arpFrame.setDstMac(macToBytes("FF:FF:FF:FF:FF:FF"));
        arpFrame.setSrcMac(macToBytes(outIface->macAddress()));
        arpFrame.setEtherType(ETHER_TYPE_ARP);
        arpFrame.setPayload(arpReq.toBytes());
        outIface->send(arpFrame.toBytes());
    }
}

const RouteEntry* RouterNode::longestPrefixMatch(const std::string& destIp) const {
    const RouteEntry* best = nullptr;
    int bestLen = -1;
    int bestMetric = 999;

    for (const auto& entry : routingTable_) {
        std::string networkIp;
        int prefixLen = 0;
        if (!parseCidr(entry.destination, networkIp, prefixLen)) continue;

        uint32_t destAddr = ipToUint32(destIp);
        uint32_t netAddr = ipToUint32(getNetworkAddress(networkIp, prefixLen));
        uint32_t mask = 0xFFFFFFFFu << (32 - prefixLen);

        if ((destAddr & mask) == (netAddr & mask)) {
            if (prefixLen > bestLen || (prefixLen == bestLen && entry.metric < bestMetric)) {
                bestLen = prefixLen;
                bestMetric = entry.metric;
                best = &entry;
            }
        }
    }

    return best;
}

} // namespace tcb
