#ifndef TCB_LAYER4_TRANSPORT_HPP
#define TCB_LAYER4_TRANSPORT_HPP

#include "layer4/tcp.hpp"
#include "layer4/udp.hpp"
#include "layer3/ipv4.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace tcb {

class HostNode;
class TcpSocket;

class TransportManager {
public:
    explicit TransportManager(HostNode* host);

    const std::string& hostName() const;
    std::string hostIp() const;

    // UDP
    void bindUdp(uint16_t port, std::function<void(const std::string& srcIp, uint16_t srcPort, const std::vector<uint8_t>& payload)> handler);
    void unbindUdp(uint16_t port);
    void sendUdp(const std::string& dstIp, uint16_t dstPort, uint16_t srcPort, const std::vector<uint8_t>& payload);
    void handleUdp(const Ipv4Packet& ipPacket);

    // TCP
    std::shared_ptr<TcpSocket> createListener(uint16_t port);
    std::shared_ptr<TcpSocket> connectTcp(const std::string& remoteIp, uint16_t remotePort);
    void handleTcp(const Ipv4Packet& ipPacket);

    void sendTcpSegment(const std::string& dstIp, const TCPSegment& segment);
    void sendUdpSegment(const std::string& dstIp, const UdpDatagram& dg);

    uint16_t allocateEphemeralPort();

    std::shared_ptr<TcpSocket> findConnection(const std::string& localIp, uint16_t localPort, const std::string& remoteIp, uint16_t remotePort);
    std::shared_ptr<TcpSocket> findListener(uint16_t localPort);
    void registerConnection(const std::string& localIp, uint16_t localPort, const std::string& remoteIp, uint16_t remotePort, std::shared_ptr<TcpSocket> socket);
    void unregisterConnection(const std::string& localIp, uint16_t localPort, const std::string& remoteIp, uint16_t remotePort);

    std::vector<std::shared_ptr<TcpSocket>> allConnections() const;
    std::vector<std::shared_ptr<TcpSocket>> allListeners() const;

private:
    HostNode* host_;
    uint16_t nextEphemeralPort_ = 49152;

    std::unordered_map<uint16_t, std::function<void(const std::string&, uint16_t, const std::vector<uint8_t>&)>> udpBindings_;
    std::unordered_map<uint16_t, std::shared_ptr<TcpSocket>> tcpListeners_;
    std::unordered_map<std::string, std::shared_ptr<TcpSocket>> tcpConnections_;

    static std::string makeConnectionKey(const std::string& localIp, uint16_t localPort, const std::string& remoteIp, uint16_t remotePort);
};

} // namespace tcb

#endif
