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

private:
    std::vector<RouteEntry> routingTable_;
    ArpCache arpCache_;
};

}

#endif
