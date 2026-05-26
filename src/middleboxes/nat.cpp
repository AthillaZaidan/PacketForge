#include "middleboxes/nat.hpp"

#include "utils/network_utils.hpp"

#include <algorithm>
#include <iostream>

namespace tcb {

bool NatTable::addStaticMapping(const std::string& privateIp, const std::string& publicIp) {
    staticMap_[stripCidr(privateIp)] = stripCidr(publicIp);
    staticReverse_[stripCidr(publicIp)] = stripCidr(privateIp);
    type_ = NatType::Static;
    enabled_ = true;
    return true;
}

bool NatTable::removeStaticMapping(const std::string& privateIp) {
    std::string priv = stripCidr(privateIp);
    auto it = staticMap_.find(priv);
    if (it == staticMap_.end()) return false;
    staticReverse_.erase(it->second);
    staticMap_.erase(it);
    return true;
}

void NatTable::setPool(const std::string& poolStart, const std::string& poolEnd, NatType t) {
    type_ = t;
    publicIpPool_.clear();
    uint32_t start = ipToUint32(stripCidr(poolStart));
    uint32_t end = ipToUint32(stripCidr(poolEnd));
    for (uint32_t ip = start; ip <= end; ++ip) {
        publicIpPool_.push_back(uint32ToIp(ip));
    }
    poolIndex_ = 0;
    enabled_ = true;
}

void NatTable::setPublicInterfaceIp(const std::string& ip) {
    publicInterfaceIp_ = stripCidr(ip);
}

bool NatTable::hasStaticMappingFor(const std::string& privateIp) const {
    return staticMap_.find(stripCidr(privateIp)) != staticMap_.end();
}

bool NatTable::hasStaticReverseFor(const std::string& publicIp) const {
    return staticReverse_.find(stripCidr(publicIp)) != staticReverse_.end();
}

std::string NatTable::translateOutbound(const std::string& srcIp, uint16_t srcPort,
                                         std::string& outNewIp, uint16_t& outNewPort) {
    std::string priv = stripCidr(srcIp);

    // Check static mapping first
    auto staticIt = staticMap_.find(priv);
    if (staticIt != staticMap_.end()) {
        outNewIp = staticIt->second;
        outNewPort = srcPort;
        NatEntry entry{priv, srcPort, outNewIp, srcPort, NatType::Static};
        entries_.push_back(entry);
        return "mapped";
    }

    // Check existing dynamic entry
    for (auto& entry : entries_) {
        if (entry.privateIp == priv && entry.privatePort == srcPort) {
            outNewIp = entry.publicIp;
            outNewPort = entry.publicPort;
            return "existing";
        }
    }

    // PAT: use public interface IP with different port
    if (type_ == NatType::PAT) {
        outNewIp = publicInterfaceIp_.empty() ? priv : publicInterfaceIp_;
        outNewPort = nextPort_++;
        if (nextPort_ < 10000) nextPort_ = 10000;
    } else {
        // Dynamic: pick from pool
        if (publicIpPool_.empty()) {
            outNewIp = publicInterfaceIp_.empty() ? priv : publicInterfaceIp_;
        } else {
            outNewIp = publicIpPool_[poolIndex_ % publicIpPool_.size()];
            poolIndex_++;
        }
        outNewPort = srcPort;
    }

    NatEntry entry{priv, srcPort, outNewIp, outNewPort, type_};
    entries_.push_back(entry);
    return "new";
}

std::string NatTable::translateInbound(const std::string& dstIp, uint16_t dstPort,
                                        std::string& outOrigIp, uint16_t& outOrigPort) {
    std::string pub = stripCidr(dstIp);

    // Check static reverse mapping
    auto revIt = staticReverse_.find(pub);
    if (revIt != staticReverse_.end()) {
        outOrigIp = revIt->second;
        outOrigPort = dstPort;
        return "mapped";
    }

    // Check dynamic/PAT entries
    for (auto& entry : entries_) {
        if (entry.publicIp == pub && entry.publicPort == dstPort) {
            outOrigIp = entry.privateIp;
            outOrigPort = entry.privatePort;
            return "found";
        }
    }

    return "";
}

}
