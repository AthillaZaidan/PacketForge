#ifndef TCB_LAYER7_DHCP_SERVER_HPP
#define TCB_LAYER7_DHCP_SERVER_HPP

#include "layer7/magi_socket.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace tcb {

class HostNode;

constexpr uint16_t DHCP_SERVER_PORT = 67;
constexpr uint16_t DHCP_CLIENT_PORT = 68;

class DhcpServer {
public:
    DhcpServer(HostNode* host, const std::string& poolStart, const std::string& poolEnd,
               const std::string& subnetMask, const std::string& gateway);

    bool start();
    void stop();

    const std::string& subnetMask() const { return subnetMask_; }
    const std::string& gateway() const { return gateway_; }
    const std::vector<std::string>& pool() const { return pool_; }

private:
    HostNode* host_;
    std::string subnetMask_;
    std::string gateway_;
    std::vector<std::string> pool_;
    std::unordered_map<uint32_t, std::string> offered_;
    std::unordered_map<std::string, std::string> leases_;
    std::shared_ptr<MagiSocket> socket_;

    void handleMessage(const std::string& srcIp, uint16_t srcPort, const std::vector<uint8_t>& payload);
    std::string takeAvailableIp();
    void releaseIp(const std::string& ip);
};

class DhcpClient {
public:
    explicit DhcpClient(HostNode* host);

    bool discover();

private:
    HostNode* host_;
    std::shared_ptr<MagiSocket> socket_;
    uint32_t xid_ = 0;
    bool done_ = false;

    void handleMessage(const std::string& srcIp, uint16_t srcPort, const std::vector<uint8_t>& payload);
};

} // namespace tcb

#endif
