#ifndef TCB_CORE_ROUTER_NODE_HPP
#define TCB_CORE_ROUTER_NODE_HPP

#include "core/node.hpp"
#include "layer2/arp.hpp"
#include <string>
#include <vector>

namespace tcb {

struct RouteEntry {
    std::string destination;
    std::string nextHop;   
    int interfacePort;
};

class RouterNode : public Node {
public:
    explicit RouterNode(std::string name);

    const std::vector<RouteEntry>& routingTable() const;
    void setRoutingTable(std::vector<RouteEntry> routes);

    const ArpCache& arpCache() const { return arpCache_; }
    ArpCache& arpCache() { return arpCache_; }

    void handleReceive(const Interface* fromInterface, const std::vector<uint8_t>& rawBytes) override;

private:
    std::vector<RouteEntry> routingTable_;
    ArpCache arpCache_;

    void handleArp(const Interface* fromInterface, const std::vector<uint8_t>& payload);
    void handleIpv4(const Interface* fromInterface, const std::vector<uint8_t>& payload);
    void sendIcmpError(const std::string& srcIp, const std::string& dstIp, uint8_t type, uint8_t code, const std::vector<uint8_t>& originalIpHeaderPayload);
    void forwardPacket(const std::string& nextHopIp, int outPort, std::vector<uint8_t> framePayload, uint16_t etherType);
    const RouteEntry* longestPrefixMatch(const std::string& destIp) const;
};

}

#endif
