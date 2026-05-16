#include "layer4/transport.hpp"
#include "layer4/tcp_socket.hpp"
#include "core/host_node.hpp"
#include "layer2/ethernet.hpp"
#include "layer3/ipv4.hpp"
#include "utils/network_utils.hpp"

#include <iostream>
#include <sstream>

namespace tcb {

TransportManager::TransportManager(HostNode* host) : host_(host) {}

const std::string& TransportManager::hostName() const {
    return host_->name();
}

std::string TransportManager::hostIp() const {
    return stripCidr(host_->ipAddress());
}

uint16_t TransportManager::allocateEphemeralPort() {
    return nextEphemeralPort_++;
}

std::string TransportManager::makeConnectionKey(const std::string& localIp, uint16_t localPort, const std::string& remoteIp, uint16_t remotePort) {
    std::ostringstream oss;
    oss << localIp << ":" << localPort << ":" << remoteIp << ":" << remotePort;
    return oss.str();
}

std::shared_ptr<TcpSocket> TransportManager::findConnection(const std::string& localIp, uint16_t localPort, const std::string& remoteIp, uint16_t remotePort) {
    auto key = makeConnectionKey(localIp, localPort, remoteIp, remotePort);
    auto it = tcpConnections_.find(key);
    if (it != tcpConnections_.end()) return it->second;
    return nullptr;
}

std::shared_ptr<TcpSocket> TransportManager::findListener(uint16_t localPort) {
    auto it = tcpListeners_.find(localPort);
    if (it != tcpListeners_.end()) return it->second;
    return nullptr;
}

void TransportManager::registerConnection(const std::string& localIp, uint16_t localPort, const std::string& remoteIp, uint16_t remotePort, std::shared_ptr<TcpSocket> socket) {
    auto key = makeConnectionKey(localIp, localPort, remoteIp, remotePort);
    tcpConnections_[key] = socket;
}

void TransportManager::unregisterConnection(const std::string& localIp, uint16_t localPort, const std::string& remoteIp, uint16_t remotePort) {
    auto key = makeConnectionKey(localIp, localPort, remoteIp, remotePort);
    tcpConnections_.erase(key);
}

std::shared_ptr<TcpSocket> TransportManager::createListener(uint16_t port) {
    auto socket = std::make_shared<TcpSocket>(this);
    socket->setLocalIp(hostIp());
    socket->bind(hostIp(), port);
    socket->listen();
    tcpListeners_[port] = socket;
    return socket;
}

std::shared_ptr<TcpSocket> TransportManager::connectTcp(const std::string& remoteIp, uint16_t remotePort) {
    auto socket = std::make_shared<TcpSocket>(this);
    socket->setLocalIp(hostIp());
    socket->connect(remoteIp, remotePort);
    return socket;
}

void TransportManager::sendTcpSegment(const std::string& dstIp, const TCPSegment& segment) {
    auto tcpBytes = segment.toBytesWithChecksum(hostIp(), dstIp);

    Ipv4Packet ipPkt;
    ipPkt.setSourceIp(hostIp());
    ipPkt.setDestIp(dstIp);
    ipPkt.setProtocol(Ipv4Packet::PROTO_TCP);
    ipPkt.setTtl(64);
    ipPkt.setPayload(tcpBytes);
    ipPkt.setTotalLength(static_cast<uint16_t>(20 + tcpBytes.size()));
    ipPkt.setChecksum(0);
    ipPkt.setChecksum(ipPkt.calculateChecksum());

    host_->sendPacketTo(dstIp, ETHER_TYPE_IPV4, ipPkt.toBytes());
}

void TransportManager::sendUdpSegment(const std::string& dstIp, const UdpDatagram& dg) {
    auto udpBytes = dg.toBytesWithChecksum(hostIp(), dstIp);

    Ipv4Packet ipPkt;
    ipPkt.setSourceIp(hostIp());
    ipPkt.setDestIp(dstIp);
    ipPkt.setProtocol(Ipv4Packet::PROTO_UDP);
    ipPkt.setTtl(64);
    ipPkt.setPayload(udpBytes);
    ipPkt.setTotalLength(static_cast<uint16_t>(20 + udpBytes.size()));
    ipPkt.setChecksum(0);
    ipPkt.setChecksum(ipPkt.calculateChecksum());

    host_->sendPacketTo(dstIp, ETHER_TYPE_IPV4, ipPkt.toBytes());
}

void TransportManager::handleTcp(const Ipv4Packet& ipPacket) {
    auto segOpt = TCPSegment::fromBytes(ipPacket.payload());
    if (!segOpt.has_value()) {
        std::cout << "[" << hostName() << ":TCP] Failed to parse TCP segment. Dropping.\n";
        return;
    }
    const auto& seg = segOpt.value();

    // Validate checksum
    auto bytes = seg.toBytes();
    bytes[16] = 0;
    bytes[17] = 0;
    uint16_t calcChecksum = calculateTransportChecksum(ipPacket.sourceIp(), ipPacket.destIp(), 6, bytes);
    if (calcChecksum != seg.checksum()) {
        std::cout << "[" << hostName() << ":TCP] Checksum invalid (calc=" << std::hex << calcChecksum << " recv=" << seg.checksum() << std::dec << "). Dropping.\n";
        return;
    }

    std::cout << "[" << hostName() << ":TCP] Received " << tcpFlagsToString(seg.flags())
              << " seq=" << seg.seqNum() << " ack=" << seg.ackNum()
              << " from " << ipPacket.sourceIp() << ":" << seg.sourcePort()
              << " to port " << seg.destPort() << "\n";

    auto conn = findConnection(ipPacket.destIp(), seg.destPort(), ipPacket.sourceIp(), seg.sourcePort());
    if (conn) {
        conn->handleIncomingSegment(seg, ipPacket.sourceIp(), ipPacket.destIp());
        return;
    }

    auto listener = findListener(seg.destPort());
    if (listener) {
        listener->handleIncomingSegment(seg, ipPacket.sourceIp(), ipPacket.destIp());
        return;
    }

    std::cout << "[" << hostName() << ":TCP] No listener or connection for port " << seg.destPort() << ". Dropping.\n";
}

void TransportManager::handleUdp(const Ipv4Packet& ipPacket) {
    auto dgOpt = UdpDatagram::fromBytes(ipPacket.payload());
    if (!dgOpt.has_value()) {
        std::cout << "[" << hostName() << ":UDP] Failed to parse UDP datagram. Dropping.\n";
        return;
    }
    const auto& dg = dgOpt.value();

    // Validate checksum (0 means no checksum)
    if (dg.checksum() != 0) {
        auto bytes = dg.toBytes();
        bytes[6] = 0;
        bytes[7] = 0;
        uint16_t calcChecksum = calculateTransportChecksum(ipPacket.sourceIp(), ipPacket.destIp(), 17, bytes);
        if (calcChecksum != dg.checksum()) {
            std::cout << "[" << hostName() << ":UDP] Checksum invalid. Dropping datagram.\n";
            return;
        }
    }

    std::cout << "[" << hostName() << ":UDP] Datagram received on port " << dg.destPort()
              << " from " << ipPacket.sourceIp() << ":" << dg.sourcePort() << "\n";

    auto it = udpBindings_.find(dg.destPort());
    if (it != udpBindings_.end()) {
        std::cout << "[" << hostName() << ":UDP] Delivering payload to port " << dg.destPort() << ": ";
        if (!dg.payload().empty()) {
            std::cout << std::string(dg.payload().begin(), dg.payload().end());
        }
        std::cout << "\n";
        it->second(ipPacket.sourceIp(), dg.sourcePort(), dg.payload());
    } else {
        std::cout << "[" << hostName() << ":UDP] No handler bound to port " << dg.destPort() << ". Dropping.\n";
    }
}

void TransportManager::bindUdp(uint16_t port, std::function<void(const std::string& srcIp, uint16_t srcPort, const std::vector<uint8_t>& payload)> handler) {
    udpBindings_[port] = handler;
}

void TransportManager::unbindUdp(uint16_t port) {
    udpBindings_.erase(port);
}

void TransportManager::sendUdp(const std::string& dstIp, uint16_t dstPort, uint16_t srcPort, const std::vector<uint8_t>& payload) {
    UdpDatagram dg;
    dg.setSourcePort(srcPort);
    dg.setDestPort(dstPort);
    dg.setPayload(payload);

    std::cout << "[" << hostName() << ":UDP] Sending UDP " << srcPort << " -> " << dstPort << ", length=" << (8 + payload.size()) << "\n";
    sendUdpSegment(dstIp, dg);
}

std::vector<std::shared_ptr<TcpSocket>> TransportManager::allConnections() const {
    std::vector<std::shared_ptr<TcpSocket>> result;
    for (const auto& [key, sock] : tcpConnections_) {
        result.push_back(sock);
    }
    return result;
}

std::vector<std::shared_ptr<TcpSocket>> TransportManager::allListeners() const {
    std::vector<std::shared_ptr<TcpSocket>> result;
    for (const auto& [port, sock] : tcpListeners_) {
        result.push_back(sock);
    }
    return result;
}

} // namespace tcb
