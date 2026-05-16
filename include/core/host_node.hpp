#ifndef TCB_CORE_HOST_NODE_HPP
#define TCB_CORE_HOST_NODE_HPP

#include "core/node.hpp"
#include "layer2/arp.hpp"
#include "layer4/transport.hpp"
#include <chrono>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace tcb {

class HostNode : public Node {
public:
    explicit HostNode(std::string name);

    const std::string& ipAddress() const;
    void setIpAddress(const std::string& ip);
    int prefixLength() const { return prefixLength_; }

    const std::string& defaultGateway() const;
    void setDefaultGateway(const std::string& gateway);

    void handleReceive(const Interface* fromInterface, const std::vector<uint8_t>& rawBytes) override;

    const ArpCache& arpCache() const { return arpCache_; }
    TransportManager& transport() { return transport_; }

    void sendArpRequest(const std::string& targetIp);
    void sendPacketTo(const std::string& targetIp, uint16_t etherType, const std::vector<uint8_t>& payload);

    std::string resolveTargetIp(const std::string& destIp) const;

    void recordPingStart(const std::string& targetIp);
    void recordPingEnd(const std::string& targetIp, uint8_t ttl);

    // For traceroute: store last ICMP response info
    void clearLastIcmpResponse();
    const std::string& lastIcmpResponseIp() const { return lastIcmpResponseIp_; }
    uint8_t lastIcmpResponseType() const { return lastIcmpResponseType_; }

private:
    std::string ipAddress_;
    int prefixLength_ = 24;
    std::string defaultGateway_;
    ArpCache arpCache_;
    TransportManager transport_;

    std::unordered_map<std::string, std::chrono::steady_clock::time_point> pingStartTimes_;
    std::string lastIcmpResponseIp_;
    uint8_t lastIcmpResponseType_ = 0;

    void handleArpRequest(const Interface* fromInterface, const ARPMessage& request);
    void handleArpReply(const ARPMessage& reply);
    void flushArpQueue(const std::string& ip);

    void handleIpv4(const Interface* fromInterface, const std::vector<uint8_t>& payload);
};

}

#endif
