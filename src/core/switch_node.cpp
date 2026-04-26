#include "core/switch_node.hpp"

namespace tcb {

SwitchNode::SwitchNode(std::string name) : Node(std::move(name), NodeType::Switch), numPorts_(24) {}

int SwitchNode::numPorts() const { return numPorts_; }
void SwitchNode::setNumPorts(int numPorts) { numPorts_ = numPorts; }

const std::vector<VlanConfig>& SwitchNode::vlans() const { return vlans_; }
void SwitchNode::setVlans(std::vector<VlanConfig> vlans) { vlans_ = std::move(vlans); }

}
