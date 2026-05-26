#ifndef TCB_LAYER7_RIP_HPP
#define TCB_LAYER7_RIP_HPP

#include <cstdint>
#include <string>
#include <vector>

namespace tcb {

class RouterNode;

struct RipRoute {
    std::string network;     // CIDR e.g. "10.0.0.0/8"
    std::string nextHop;
    int metric = 1;          // hop count, 16 = unreachable
};

class RipMessage {
public:
    std::vector<uint8_t> toBytes() const;
    static RipMessage fromBytes(const std::vector<uint8_t>& raw);

    const std::vector<RipRoute>& routes() const { return routes_; }
    std::vector<RipRoute>& routes() { return routes_; }

    static constexpr uint16_t RIP_PORT = 520;
    static constexpr uint8_t COMMAND_REQUEST = 1;
    static constexpr uint8_t COMMAND_RESPONSE = 2;
    static constexpr uint8_t VERSION = 2;

    uint8_t command = COMMAND_RESPONSE;

private:
    std::vector<RipRoute> routes_;
};

class RipEngine {
public:
    explicit RipEngine(RouterNode* router);

    void triggerUpdate();
    void handleRipMessage(const std::string& srcIp, const RipMessage& msg);
    void rebuildRoutingTableFromRip();

    const std::vector<RipRoute>& ripRoutes() const { return ripRoutes_; }
    void addConnectedRoutes();

    bool enabled = false;

private:
    RouterNode* router_;
    std::vector<RipRoute> ripRoutes_;
};

}

#endif
