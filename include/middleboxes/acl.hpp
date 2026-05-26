#ifndef TCB_MIDDLEBOXES_ACL_HPP
#define TCB_MIDDLEBOXES_ACL_HPP

#include <cstdint>
#include <string>
#include <vector>

namespace tcb {

struct AclRule {
    int id = 0;
    std::string action; // "permit" or "deny"
    std::string srcIp;
    std::string dstIp;
    uint8_t protocol = 0; // 0 = any
    uint16_t srcPort = 0; // 0 = any
    uint16_t dstPort = 0; // 0 = any
};

class AclTable {
public:
    int addRule(const std::string& action, const std::string& srcIp, const std::string& dstIp,
                uint8_t protocol = 0, uint16_t srcPort = 0, uint16_t dstPort = 0);
    bool removeRule(int id);
    void clear();
    const std::vector<AclRule>& rules() const { return rules_; }

    // Returns true if packet should be DROPPED (denied)
    bool shouldDrop(const std::string& srcIp, const std::string& dstIp,
                    uint8_t protocol, uint16_t srcPort, uint16_t dstPort) const;

private:
    std::vector<AclRule> rules_;
    int nextId_ = 1;
    bool matchesRule(const AclRule& rule, const std::string& srcIp, const std::string& dstIp,
                     uint8_t protocol, uint16_t srcPort, uint16_t dstPort) const;
};

}

#endif
