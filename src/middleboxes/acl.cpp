#include "middleboxes/acl.hpp"

#include "utils/network_utils.hpp"

#include <algorithm>
#include <iostream>

namespace tcb {

bool AclTable::matchesRule(const AclRule& rule, const std::string& srcIp, const std::string& dstIp,
                            uint8_t protocol, uint16_t srcPort, uint16_t dstPort) const {
    if (!rule.srcIp.empty() && rule.srcIp != "any") {
        std::string ruleNet;
        int rulePrefix = 0;
        if (parseCidr(rule.srcIp, ruleNet, rulePrefix)) {
            if (!isSameSubnet(srcIp, ruleNet, rulePrefix)) return false;
        } else if (rule.srcIp != srcIp) {
            return false;
        }
    }

    if (!rule.dstIp.empty() && rule.dstIp != "any") {
        std::string ruleNet;
        int rulePrefix = 0;
        if (parseCidr(rule.dstIp, ruleNet, rulePrefix)) {
            if (!isSameSubnet(dstIp, ruleNet, rulePrefix)) return false;
        } else if (rule.dstIp != dstIp) {
            return false;
        }
    }

    if (rule.protocol != 0 && rule.protocol != protocol) return false;
    if (rule.srcPort != 0 && rule.srcPort != srcPort) return false;
    if (rule.dstPort != 0 && rule.dstPort != dstPort) return false;

    return true;
}

int AclTable::addRule(const std::string& action, const std::string& srcIp, const std::string& dstIp,
                       uint8_t protocol, uint16_t srcPort, uint16_t dstPort) {
    AclRule rule;
    rule.id = nextId_++;
    rule.action = action;
    rule.srcIp = srcIp;
    rule.dstIp = dstIp;
    rule.protocol = protocol;
    rule.srcPort = srcPort;
    rule.dstPort = dstPort;
    rules_.push_back(rule);
    return rule.id;
}

bool AclTable::removeRule(int id) {
    auto it = std::find_if(rules_.begin(), rules_.end(), [id](const AclRule& r) { return r.id == id; });
    if (it == rules_.end()) return false;
    rules_.erase(it);
    return true;
}

void AclTable::clear() {
    rules_.clear();
}

bool AclTable::shouldDrop(const std::string& srcIp, const std::string& dstIp,
                           uint8_t protocol, uint16_t srcPort, uint16_t dstPort) const {
    for (const auto& rule : rules_) {
        if (matchesRule(rule, srcIp, dstIp, protocol, srcPort, dstPort)) {
            return rule.action == "deny";
        }
    }
    return false; // default: permit
}

}
