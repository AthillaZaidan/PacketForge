#include "core/router_node.hpp"

namespace tcb {

RouterNode::RouterNode(std::string name) : Node(std::move(name), NodeType::Router) {}

const std::vector<RouteEntry>& RouterNode::routingTable() const { return routingTable_; }
void RouterNode::setRoutingTable(std::vector<RouteEntry> routes) { routingTable_ = std::move(routes); }

}
