#include "core/host_node.hpp"

#include "core/interface.hpp"
#include "layer2/ethernet.hpp"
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

std::string stripCidr(const std::string& ipWithCidr) {
    const std::size_t pos = ipWithCidr.find('/');
    if (pos == std::string::npos) return ipWithCidr;
    return ipWithCidr.substr(0, pos);
}

}

namespace tcb {

HostNode::HostNode(std::string name) : Node(std::move(name), NodeType::Host) {}

const std::string& HostNode::ipAddress() const { return ipAddress_; }
void HostNode::setIpAddress(const std::string& ip) { ipAddress_ = ip; }

const std::string& HostNode::defaultGateway() const { return defaultGateway_; }
void HostNode::setDefaultGateway(const std::string& gateway) { defaultGateway_ = gateway; }

void HostNode::handleReceive(const Interface* fromInterface, const std::vector<uint8_t>& rawBytes) {
    auto frameOpt = EthernetFrame::fromBytes(rawBytes);
    if (!frameOpt.has_value()) return;

    const auto& frame = frameOpt.value();

    // Check if frame is for us or broadcast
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
        // Layer 3 handling will be added in Milestone 2
        std::cout << "[" << name() << "] Received IPv4 packet (Layer 3 not yet implemented).\n";
    }
}

void HostNode::handleArpRequest(const Interface* fromInterface, const ARPMessage& request) {
    // Only reply if target IP matches our IP (strip CIDR for comparison)
    if (request.targetIp() != stripCidr(ipAddress_)) return;

    std::cout << "[" << name() << "] Received ARP Request for " << ipAddress_
              << ", sending ARP Reply (MAC: " << fromInterface->macAddress() << ").\n";

    ARPMessage reply;
    reply.setOpcode(ARP_OPCODE_REPLY);
    reply.setSenderMac(macToBytes(fromInterface->macAddress()));
    reply.setSenderIp(ipAddress_);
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
    if (arpCache_.hasEntry(targetIp)) {
        auto* iface = findFirstLinkedInterface(this);
        if (!iface) return;
        std::string dstMac = arpCache_.getMac(targetIp);
        EthernetFrame frame;
        frame.setDstMac(macToBytes(dstMac));
        frame.setSrcMac(macToBytes(iface->macAddress()));
        frame.setEtherType(etherType);
        frame.setPayload(payload);
        iface->send(frame.toBytes());
    } else {
        std::cout << "[" << name() << "] ARP Cache miss for " << targetIp
                  << ". Queueing packet and sending ARP Request.\n";
        arpCache_.enqueuePacket(targetIp, payload);
        sendArpRequest(targetIp);
    }
}

} // namespace tcb
