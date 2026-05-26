#ifndef TCB_CORE_ROUTER_NODE_HPP
#define TCB_CORE_ROUTER_NODE_HPP

#include "core/node.hpp"
#include "layer2/arp.hpp"
#include "middleboxes/acl.hpp"
#include "middleboxes/nat.hpp"
#include "layer7/rip.hpp"
#include <memory>
#include <string>
#include <vector>

namespace tcb {

struct RouteEntry {
    std::string destination;
    std::string nextHop;
    int interfacePort;
    int metric = 1;
};

class RouterNode : public Node {
public:
    explicit RouterNode(std::string name);

    const std::vector<RouteEntry>& routingTable() const;
    void setRoutingTable(std::vector<RouteEntry> routes);
    void addRoute(const std::string& dest, const std::string& nextHop, int port, int metric = 1);
    void clearDynamicRoutes();

    const ArpCache& arpCache() const { return arpCache_; }
    ArpCache& arpCache() { return arpCache_; }

    AclTable& acl() { return aclTable_; }
    NatTable& nat() { return natTable_; }

    RipEngine& rip() { return ripEngine_; }

    void handleReceive(const Interface* fromInterface, const std::vector<uint8_t>& rawBytes) override;

private:
    std::vector<RouteEntry> routingTable_;
    std::vector<RouteEntry> dynamicRoutes_;
    ArpCache arpCache_;
    AclTable aclTable_;
    NatTable natTable_;
    RipEngine ripEngine_;

    void handleArp(const Interface* fromInterface, const std::vector<uint8_t>& payload);
    void handleIpv4(const Interface* fromInterface, const std::vector<uint8_t>& payload);
    void sendIcmpError(const std::string& srcIp, const std::string& dstIp, uint8_t type, uint8_t code, const std::vector<uint8_t>& originalIpHeaderPayload);
    void forwardPacket(const std::string& nextHopIp, int outPort, std::vector<uint8_t> framePayload, uint16_t etherType);
    const RouteEntry* longestPrefixMatch(const std::string& destIp) const;
    bool applyAcl(const std::string& srcIp, const std::string& dstIp, uint8_t protocol, uint16_t srcPort, uint16_t dstPort) const;
};

}

#endif
