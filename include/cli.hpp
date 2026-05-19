#ifndef TCB_CLI_HPP
#define TCB_CLI_HPP

#include <memory>
#include <string>
#include <unordered_map>

#include "core/topology.hpp"

namespace tcb {

class DhcpServer;
class DhcpClient;
class DnsServer;
class DnsClient;
class HttpServer;
class HttpClient;

class Cli {
public:
    int run();

private:
    bool executeLine(const std::string& line);
    void printHelp() const;

    Topology topology_;

    std::unordered_map<std::string, std::shared_ptr<DhcpServer>> dhcpServers_;
    std::unordered_map<std::string, std::shared_ptr<DhcpClient>> dhcpClients_;
    std::unordered_map<std::string, std::shared_ptr<DnsServer>> dnsServers_;
    std::unordered_map<std::string, std::shared_ptr<DnsClient>> dnsClients_;
    std::unordered_map<std::string, std::shared_ptr<HttpServer>> httpServers_;
    std::unordered_map<std::string, std::shared_ptr<HttpClient>> httpClients_;
};

}

#endif
