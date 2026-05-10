#include "core/router_node.hpp"

#include "core/interface.hpp"
#include "layer2/ethernet.hpp"
#include "layer3/ipv4.hpp"
#include "layer3/icmp.hpp"
#include "utils/network_utils.hpp"

#include <iostream>

namespace tcb {

RouterNode::RouterNode(std::string name) : Node(std::move(name), NodeType::Router) {}

const std::vector<RouteEntry>& RouterNode::routingTable() const { return routingTable_; }
void RouterNode::setRoutingTable(std::vector<RouteEntry> routes) { routingTable_ = std::move(routes); }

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
        // Check if any of our interfaces has the target IP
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

                EthernetFrame frame;
                frame.setDstMac(arp.senderMac());
                frame.setSrcMac(macToBytes(iface->macAddress()));
                frame.setEtherType(ETHER_TYPE_ARP);
                frame.setPayload(reply.toBytes());

                fromInterface->send(frame.toBytes());
                return;
            }
        }
    } else if (arp.opcode() == ARP_OPCODE_REPLY) {
        std::string senderMac = bytesToMac(arp.senderMac());
        std::cout << "[" << name() << "] ARP Reply received from " << arp.senderIp()
                  << " (MAC: " << senderMac << ").\n";
        arpCache_.setEntry(arp.senderIp(), senderMac);

        auto queued = arpCache_.dequeuePackets(arp.senderIp());
        auto* outIface = fromInterface; // ARP reply came on the interface we asked from
        for (const auto& pkt : queued) {
            EthernetFrame frame;
            frame.setDstMac(arp.senderMac());
            frame.setSrcMac(macToBytes(outIface->macAddress()));
            frame.setEtherType(ETHER_TYPE_IPV4);
            frame.setPayload(pkt);
            outIface->send(frame.toBytes());
        }
    }
}

void RouterNode::handleIpv4(const Interface* fromInterface, const std::vector<uint8_t>& payload) {
    auto pktOpt = Ipv4Packet::fromBytes(payload);
    if (!pktOpt.has_value()) {
        std::cout << "[" << name() << "] Failed to parse IPv4 packet. Dropping.\n";
        return;
    }
    auto pkt = pktOpt.value();

    // Validate checksum
    if (!pkt.verifyChecksum()) {
        std::cout << "[" << name() << "] IPv4 checksum invalid. Dropping packet.\n";
        return;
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
        if (stripCidr(iface->ipAddress()) == pkt.destIp()) {
            // Router itself is the destination. For now just process ICMP if applicable.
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
                    ipReply.setSourceIp(pkt.destIp());
                    ipReply.setDestIp(pkt.sourceIp());
                    ipReply.setProtocol(Ipv4Packet::PROTO_ICMP);
                    ipReply.setTtl(64);
                    ipReply.setPayload(reply.toBytes());
                    ipReply.setTotalLength(static_cast<uint16_t>(20 + ipReply.payload().size()));
                    ipReply.setChecksum(0);
                    ipReply.setChecksum(ipReply.calculateChecksum());

                    // Send back out same interface
                    std::string nextHop = pkt.sourceIp();
                    if (arpCache_.hasEntry(nextHop)) {
                        std::string dstMac = arpCache_.getMac(nextHop);
                        EthernetFrame frame;
                        frame.setDstMac(macToBytes(dstMac));
                        frame.setSrcMac(macToBytes(fromInterface->macAddress()));
                        frame.setEtherType(ETHER_TYPE_IPV4);
                        frame.setPayload(ipReply.toBytes());
                        fromInterface->send(frame.toBytes());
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
    const RouteEntry* route = longestPrefixMatch(pkt.destIp());
    if (!route) {
        std::cout << "[" << name() << "] No route to " << pkt.destIp()
                  << ". Sending ICMP Destination Unreachable.\n";
        sendIcmpError(pkt.sourceIp(), pkt.destIp(), IcmpMessage::TYPE_DEST_UNREACHABLE, 0, payload);
        return;
    }

    std::string nextHopIp = route->nextHop.empty() ? pkt.destIp() : route->nextHop;
    int outPort = route->interfacePort;

    // If nextHop is 0.0.0.0 it means directly connected
    if (nextHopIp == "0.0.0.0") {
        nextHopIp = pkt.destIp();
    }

    auto outIface = getInterface(outPort);
    if (!outIface || !outIface->link()) {
        std::cout << "[" << name() << "] Output interface " << outPort << " not connected. Dropping.\n";
        return;
    }

    // Recalculate total length based on payload
    if (pkt.totalLength() == 0) {
        pkt.setTotalLength(static_cast<uint16_t>(20 + pkt.payload().size()));
    }

    std::vector<uint8_t> ipBytes = pkt.toBytes();
    if (arpCache_.hasEntry(nextHopIp)) {
        std::string dstMac = arpCache_.getMac(nextHopIp);
        EthernetFrame frame;
        frame.setDstMac(macToBytes(dstMac));
        frame.setSrcMac(macToBytes(outIface->macAddress()));
        frame.setEtherType(ETHER_TYPE_IPV4);
        frame.setPayload(ipBytes);
        outIface->send(frame.toBytes());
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
    // Include original IP header + first 8 bytes of payload
    std::vector<uint8_t> payload = originalIpHeaderPayload;
    if (payload.size() > 28) payload.resize(28);
    icmp.setPayload(std::move(payload));
    icmp.setChecksum(0);
    icmp.setChecksum(icmp.calculateChecksum());

    Ipv4Packet ipPkt;
    ipPkt.setSourceIp(stripCidr(getInterface(1)->ipAddress())); // fallback, will be fixed by routing anyway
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

    // Better source IP: use the outgoing interface's IP
    ipPkt.setSourceIp(stripCidr(outIface->ipAddress()));
    ipPkt.setChecksum(0);
    ipPkt.setChecksum(ipPkt.calculateChecksum());

    std::vector<uint8_t> ipBytes = ipPkt.toBytes();
    if (arpCache_.hasEntry(nextHopIp)) {
        std::string dstMac = arpCache_.getMac(nextHopIp);
        EthernetFrame frame;
        frame.setDstMac(macToBytes(dstMac));
        frame.setSrcMac(macToBytes(outIface->macAddress()));
        frame.setEtherType(ETHER_TYPE_IPV4);
        frame.setPayload(ipBytes);
        outIface->send(frame.toBytes());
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

    for (const auto& entry : routingTable_) {
        std::string networkIp;
        int prefixLen = 0;
        if (!parseCidr(entry.destination, networkIp, prefixLen)) continue;

        uint32_t destAddr = ipToUint32(destIp);
        uint32_t netAddr = ipToUint32(getNetworkAddress(networkIp, prefixLen));
        uint32_t mask = 0xFFFFFFFFu << (32 - prefixLen);

        if ((destAddr & mask) == (netAddr & mask)) {
            if (prefixLen > bestLen) {
                bestLen = prefixLen;
                best = &entry;
            }
        }
    }

    return best;
}

} // namespace tcb
