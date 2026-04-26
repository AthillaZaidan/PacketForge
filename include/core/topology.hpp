#ifndef TCB_CORE_TOPOLOGY_HPP
#define TCB_CORE_TOPOLOGY_HPP

#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "core/link.hpp"
#include "core/node.hpp"

namespace tcb {

class Topology {
public:
    bool createNode(const std::string& nodeName, NodeType type, std::string& message);
    bool createNode(const std::string& nodeName, std::string& message);
    bool linkNodes(const std::string& nodeA, int portA, const std::string& nodeB, int portB, int delayMs, std::string& message);
    bool unlinkNodes(const std::string& nodeA, int portA, const std::string& nodeB, int portB, std::string& message);

    bool saveToFile(const std::string& path, std::string& message) const;
    bool loadFromFile(const std::string& path, std::string& message);

    void clear();

    const std::unordered_map<std::string, std::unique_ptr<Node>>& nodes() const { return nodes_; }
    const std::vector<std::unique_ptr<Link>>& links() const { return links_; }

private:
    Node* findNode(const std::string& nodeName) const;

    std::unordered_map<std::string, std::unique_ptr<Node>> nodes_;
    std::vector<std::unique_ptr<Link>> links_;
};

}

#endif