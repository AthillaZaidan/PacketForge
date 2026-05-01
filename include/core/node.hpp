#ifndef TCB_CORE_NODE_HPP
#define TCB_CORE_NODE_HPP

#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace tcb {

class Interface;

enum class NodeType {
    Host,
    Switch,
    Router
};

const char* nodeTypeToString(NodeType type);
bool nodeTypeFromString(const std::string& value, NodeType& outType);

class Node {
public:
    Node(std::string name, NodeType type);
    virtual ~Node() = default;

    const std::string& name() const;
    NodeType type() const;

    std::shared_ptr<Interface> getOrCreateInterface(int portNumber, const std::string& macAddress = "");
    std::shared_ptr<Interface> getInterface(int portNumber) const;
    const std::unordered_map<int, std::shared_ptr<Interface>>& interfaces() const;

    virtual void handleReceive(const Interface* fromInterface, const std::vector<std::uint8_t>& rawBytes);
    std::size_t receivedCount() const;

private:
    std::string name_;
    NodeType type_;
    std::unordered_map<int, std::shared_ptr<Interface>> interfaces_;
    std::size_t receivedCount_;
};

}

#endif