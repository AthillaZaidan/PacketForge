#include "core/host_node.hpp"

#include "core/interface.hpp"
#include "layer2/ethernet.hpp"
#include "layer3/ipv4.hpp"
#include "layer3/icmp.hpp"
#include "utils/network_utils.hpp"

#include <iostream>

namespace {

tcb::Interface* findFirstLinkedInterface(const tcb::Node* node) {
    for (const auto& [port, iface] : node->interfaces()) {
        if (iface && iface->link()) {
            return iface.get();
        }
    }
    return nullptr;
}

}

namespace tcb {

HostNode::HostNode(std::string name) : Node(std::move(name), NodeType::Host), transport_(this) {}

const std::string& HostNode::ipAddress() const { return ipAddress_; }

void HostNode::setIpAddress(const std::string& ip) {
    ipAddress_ = ip;
    std::string stripped;
    int prefix = 24;
    if (parseCidr(ip, stripped, prefix)) {
        prefixLength_ = prefix;
    }
}

const std::string& HostNode::defaultGateway() const { return defaultGateway_; }
void HostNode::setDefaultGateway(const std::string& gateway) { defaultGateway_ = gateway; }

std::string HostNode::resolveTargetIp(const std::string& destIp) const {
    std::string myIp = stripCidr(ipAddress_);
    std::string target = stripCidr(destIp);
    if (!defaultGateway_.empty() && !isSameSubnet(myIp, target, prefixLength_)) {
        return defaultGateway_;
    }
    return target;
}

void HostNode::recordPingStart(const std::string& targetIp) {
    pingStartTimes_[targetIp] = std::chrono::steady_clock::now();
}

void HostNode::recordPingEnd(const std::string& targetIp, uint8_t ttl) {
    auto it = pingStartTimes_.find(targetIp);
    if (it != pingStartTimes_.end()) {
        auto end = std::chrono::steady_clock::now();
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(end - it->second).count();
        std::cout << name() << ": Reply from " << targetIp << ": bytes=32 time=" << ms << "ms TTL=" << static_cast<int>(ttl) << "\n";
        pingStartTimes_.erase(it);
    } else {
        std::cout << name() << ": Reply from " << targetIp << ": bytes=32 TTL=" << static_cast<int>(ttl) << "\n";
    }
}

void HostNode::handleReceive(const Interface* fromInterface, const std::vector<uint8_t>& rawBytes) {
    auto frameOpt = EthernetFrame::fromBytes(rawBytes);
    if (!frameOpt.has_value()) return;

    const auto& frame = frameOpt.value();

    bool isBroadcast = true;
    for (auto b : frame.dstMac()) {
        if (b != 0xFF) { isBroadcast = false; break; }
    }

    std::string myMac = fromInterface->macAddress();
    std::string dstMac = bytesToMac(frame.dstMac());
    if (!isBroadcast && dstMac != myMac) return;

    if (frame.etherType() == ETHER_TYPE_ARP) {
        auto arpOpt = ARPMessage::fromBytes(frame.payload());
        if (!arpOpt.has_value()) return;
        const auto& arp = arpOpt.value();
        if (arp.opcode() == ARP_OPCODE_REQUEST) {
            handleArpRequest(fromInterface, arp);
        } else if (arp.opcode() == ARP_OPCODE_REPLY) {
            handleArpReply(arp);
        }
    } else if (frame.etherType() == ETHER_TYPE_IPV4) {
        handleIpv4(fromInterface, frame.payload());
    }
}

void HostNode::handleArpRequest(const Interface* fromInterface, const ARPMessage& request) {
    if (request.targetIp() != stripCidr(ipAddress_)) return;

    std::cout << "[" << name() << "] Received ARP Request for " << ipAddress_
              << ", sending ARP Reply (MAC: " << fromInterface->macAddress() << ").\n";

    ARPMessage reply;
    reply.setOpcode(ARP_OPCODE_REPLY);
    reply.setSenderMac(macToBytes(fromInterface->macAddress()));
    reply.setSenderIp(stripCidr(ipAddress_));
    reply.setTargetMac(request.senderMac());
    reply.setTargetIp(request.senderIp());

    EthernetFrame frame;
    frame.setDstMac(request.senderMac());
    frame.setSrcMac(macToBytes(fromInterface->macAddress()));
    frame.setEtherType(ETHER_TYPE_ARP);
    frame.setPayload(reply.toBytes());

    fromInterface->send(frame.toBytes());
}

void HostNode::handleArpReply(const ARPMessage& reply) {
    std::string senderMac = bytesToMac(reply.senderMac());
    std::cout << "[" << name() << "] ARP Reply received from " << reply.senderIp()
              << " (MAC: " << senderMac << ").\n";
    arpCache_.setEntry(reply.senderIp(), senderMac);
    flushArpQueue(reply.senderIp());
}

void HostNode::flushArpQueue(const std::string& ip) {
    auto packets = arpCache_.dequeuePackets(ip);
    if (packets.empty()) return;

    std::cout << "[" << name() << "] Flushing " << packets.size()
              << " queued packet(s) for " << ip << ".\n";

    auto* iface = findFirstLinkedInterface(this);
    if (!iface) return;

    std::string dstMac = arpCache_.getMac(ip);
    for (const auto& payload : packets) {
        EthernetFrame frame;
        frame.setDstMac(macToBytes(dstMac));
        frame.setSrcMac(macToBytes(iface->macAddress()));
        frame.setEtherType(ETHER_TYPE_IPV4);
        frame.setPayload(payload);
        iface->send(frame.toBytes());
    }
}

void HostNode::clearLastIcmpResponse() {
    lastIcmpResponseIp_.clear();
    lastIcmpResponseType_ = 0;
}

void HostNode::handleIpv4(const Interface* /*fromInterface*/, const std::vector<uint8_t>& payload) {
    auto pktOpt = Ipv4Packet::fromBytes(payload);
    if (!pktOpt.has_value()) return;
    auto pkt = pktOpt.value();

    if (!pkt.verifyChecksum()) {
        std::cout << "[" << name() << "] IPv4 checksum invalid. Dropping.\n";
        return;
    }

    // Accept unicast, broadcast (255.255.255.255), or any IPv4 when host has no IP yet
    const std::string myIp = stripCidr(ipAddress_);
    if (pkt.destIp() != myIp && pkt.destIp() != "255.255.255.255" && !myIp.empty()) {
        return;
    }

    if (pkt.protocol() == Ipv4Packet::PROTO_ICMP) {
        auto icmpOpt = IcmpMessage::fromBytes(pkt.payload());
        if (!icmpOpt.has_value()) return;
        const auto& icmp = icmpOpt.value();

        if (icmp.type() == IcmpMessage::TYPE_ECHO_REQUEST) {
            std::cout << "[" << name() << "] Received ICMP Echo Request from " << pkt.sourceIp()
                      << ". Sending Echo Reply.\n";

            IcmpMessage reply;
            reply.setType(IcmpMessage::TYPE_ECHO_REPLY);
            reply.setCode(0);
            reply.setIdentifier(icmp.identifier());
            reply.setSequence(icmp.sequence());
            reply.setPayload(icmp.payload());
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

            sendPacketTo(pkt.sourceIp(), ETHER_TYPE_IPV4, ipReply.toBytes());
        } else if (icmp.type() == IcmpMessage::TYPE_ECHO_REPLY) {
            std::cout << "[" << name() << "] ICMP Echo Reply received from " << pkt.sourceIp() << ".\n";
            lastIcmpResponseIp_ = pkt.sourceIp();
            lastIcmpResponseType_ = icmp.type();
            recordPingEnd(pkt.sourceIp(), pkt.ttl());
        } else if (icmp.type() == IcmpMessage::TYPE_TIME_EXCEEDED) {
            std::cout << "[" << name() << "] ICMP Time Exceeded from " << pkt.sourceIp() << ".\n";
            lastIcmpResponseIp_ = pkt.sourceIp();
            lastIcmpResponseType_ = icmp.type();
        } else if (icmp.type() == IcmpMessage::TYPE_DEST_UNREACHABLE) {
            std::cout << "[" << name() << "] ICMP Destination Unreachable from " << pkt.sourceIp() << ".\n";
            lastIcmpResponseIp_ = pkt.sourceIp();
            lastIcmpResponseType_ = icmp.type();
        }
    } else if (pkt.protocol() == Ipv4Packet::PROTO_TCP) {
        transport_.handleTcp(pkt);
    } else if (pkt.protocol() == Ipv4Packet::PROTO_UDP) {
        transport_.handleUdp(pkt);
    } else {
        std::cout << "[" << name() << "] Received IPv4 packet protocol=" << static_cast<int>(pkt.protocol())
                  << " from " << pkt.sourceIp() << " (not yet handled).\n";
    }
}

void HostNode::sendArpRequest(const std::string& targetIp) {
    auto* iface = findFirstLinkedInterface(this);
    if (!iface) {
        std::cout << "[" << name() << "] No link available to send ARP Request.\n";
        return;
    }

    std::cout << "[" << name() << "] Sending ARP Request for " << targetIp << "...\n";

    ARPMessage request;
    request.setOpcode(ARP_OPCODE_REQUEST);
    request.setSenderMac(macToBytes(iface->macAddress()));
    request.setSenderIp(stripCidr(ipAddress_));
    request.setTargetMac(macToBytes("00:00:00:00:00:00"));
    request.setTargetIp(targetIp);

    EthernetFrame frame;
    frame.setDstMac(macToBytes("FF:FF:FF:FF:FF:FF"));
    frame.setSrcMac(macToBytes(iface->macAddress()));
    frame.setEtherType(ETHER_TYPE_ARP);
    frame.setPayload(request.toBytes());

    iface->send(frame.toBytes());
}

void HostNode::sendPacketTo(const std::string& targetIp, uint16_t etherType, const std::vector<uint8_t>& payload) {
    std::string resolvedIp = resolveTargetIp(targetIp);

    if (targetIp == "255.255.255.255" || resolvedIp == "255.255.255.255") {
        auto* iface = findFirstLinkedInterface(this);
        if (!iface) return;
        EthernetFrame frame;
        frame.setDstMac(macToBytes("FF:FF:FF:FF:FF:FF"));
        frame.setSrcMac(macToBytes(iface->macAddress()));
        frame.setEtherType(etherType);
        frame.setPayload(payload);
        iface->send(frame.toBytes());
        return;
    }

    if (arpCache_.hasEntry(resolvedIp)) {
        auto* iface = findFirstLinkedInterface(this);
        if (!iface) return;
        std::string dstMac = arpCache_.getMac(resolvedIp);
        EthernetFrame frame;
        frame.setDstMac(macToBytes(dstMac));
        frame.setSrcMac(macToBytes(iface->macAddress()));
        frame.setEtherType(etherType);
        frame.setPayload(payload);
        iface->send(frame.toBytes());
    } else {
        std::cout << "[" << name() << "] ARP Cache miss for " << resolvedIp
                  << ". Queueing packet and sending ARP Request.\n";
        arpCache_.enqueuePacket(resolvedIp, payload);
        sendArpRequest(resolvedIp);
    }
}

} // namespace tcb
