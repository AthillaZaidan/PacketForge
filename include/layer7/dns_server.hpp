#ifndef TCB_LAYER7_DNS_SERVER_HPP
#define TCB_LAYER7_DNS_SERVER_HPP

#include "layer7/magi_socket.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace tcb {

class HostNode;

constexpr uint16_t DNS_PORT = 53;

class DnsServer {
public:
    explicit DnsServer(HostNode* host);

    bool start();
    void stop();

    void addRecord(const std::string& name, const std::string& ip);
    const std::unordered_map<std::string, std::string>& records() const { return records_; }

private:
    HostNode* host_;
    std::unordered_map<std::string, std::string> records_;
    std::shared_ptr<MagiSocket> socket_;

    void handleMessage(const std::string& srcIp, uint16_t srcPort, const std::vector<uint8_t>& payload);
};

class DnsClient {
public:
    using Callback = std::function<void(const std::string& name, const std::string& ip, bool found)>;

    explicit DnsClient(HostNode* host);

    bool resolve(const std::string& serverIp, const std::string& name, Callback cb);

private:
    HostNode* host_;
    std::shared_ptr<MagiSocket> socket_;
    std::unordered_map<uint32_t, std::pair<std::string, Callback>> pending_;
    uint32_t nextQid_ = 1;

    void handleMessage(const std::string& srcIp, uint16_t srcPort, const std::vector<uint8_t>& payload);
};

} // namespace tcb

#endif
