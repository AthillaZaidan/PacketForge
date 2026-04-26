#include "core/host_node.hpp"

namespace tcb {

HostNode::HostNode(std::string name) : Node(std::move(name), NodeType::Host) {}

const std::string& HostNode::ipAddress() const { return ipAddress_; }
void HostNode::setIpAddress(const std::string& ip) { ipAddress_ = ip; }

const std::string& HostNode::defaultGateway() const { return defaultGateway_; }
void HostNode::setDefaultGateway(const std::string& gateway) { defaultGateway_ = gateway; }

}
