#ifndef TCB_CORE_HOST_NODE_HPP
#define TCB_CORE_HOST_NODE_HPP

#include "core/node.hpp"
#include <string>

namespace tcb {

class HostNode : public Node {
public:
    explicit HostNode(std::string name);

    const std::string& ipAddress() const;
    void setIpAddress(const std::string& ip);

    const std::string& defaultGateway() const;
    void setDefaultGateway(const std::string& gateway);

private:
    std::string ipAddress_;
    std::string defaultGateway_;
};

}

#endif
