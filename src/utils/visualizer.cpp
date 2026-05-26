#include "utils/visualizer.hpp"

#include "core/topology.hpp"
#include "core/node.hpp"
#include "core/host_node.hpp"
#include "core/router_node.hpp"
#include "core/switch_node.hpp"
#include "core/interface.hpp"
#include "core/link.hpp"

#include <algorithm>
#include <cmath>
#include <fstream>
#include <map>
#include <sstream>
#include <vector>

namespace {

struct Pos { double x = 0, y = 0; };

std::string htmlEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '&') out += "&amp;";
        else if (c == '<') out += "&lt;";
        else if (c == '>') out += "&gt;";
        else if (c == '"') out += "&quot;";
        else out += c;
    }
    return out;
}

constexpr double NODE_RADIUS = 30.0;
constexpr double SVG_WIDTH = 800.0;
constexpr double SVG_HEIGHT = 600.0;
constexpr double PADDING = 60.0;

void layoutNodes(const std::vector<std::string>& nodeNames, std::map<std::string, Pos>& positions) {
    const size_t n = nodeNames.size();
    if (n == 0) return;
    if (n == 1) {
        positions[nodeNames[0]] = {SVG_WIDTH / 2.0, SVG_HEIGHT / 2.0};
        return;
    }

    const double availableW = SVG_WIDTH - 2 * PADDING;
    const double availableH = SVG_HEIGHT - 2 * PADDING;
    const double cx = SVG_WIDTH / 2.0;
    const double cy = SVG_HEIGHT / 2.0;
    const double rx = availableW / 2.0;
    const double ry = availableH / 2.0;

    for (size_t i = 0; i < n; ++i) {
        double angle = (2.0 * M_PI * i) / n - M_PI / 2.0;
        positions[nodeNames[i]] = {cx + rx * std::cos(angle), cy + ry * std::sin(angle)};
    }
}

std::string nodeShape(const std::string& type, const Pos& p, const std::string& label) {
    std::ostringstream svg;
    if (type == "router") {
        svg << "<rect x=\"" << (p.x - NODE_RADIUS) << "\" y=\"" << (p.y - NODE_RADIUS)
            << "\" width=\"" << (2 * NODE_RADIUS) << "\" height=\"" << (2 * NODE_RADIUS)
            << "\" rx=\"6\" fill=\"#e74c3c\" stroke=\"#c0392b\" stroke-width=\"2\"/>\n";
    } else if (type == "switch") {
        svg << "<rect x=\"" << (p.x - NODE_RADIUS) << "\" y=\"" << (p.y - NODE_RADIUS)
            << "\" width=\"" << (2 * NODE_RADIUS) << "\" height=\"" << (2 * NODE_RADIUS)
            << "\" rx=\"4\" fill=\"#2ecc71\" stroke=\"#27ae60\" stroke-width=\"2\"/>\n";
    } else {
        svg << "<circle cx=\"" << p.x << "\" cy=\"" << p.y << "\" r=\"" << NODE_RADIUS
            << "\" fill=\"#3498db\" stroke=\"#2980b9\" stroke-width=\"2\"/>\n";
    }
    svg << "<text x=\"" << p.x << "\" y=\"" << (p.y + 4) << "\" text-anchor=\"middle\" "
        << "fill=\"white\" font-family=\"monospace\" font-size=\"10\" font-weight=\"bold\">"
        << htmlEscape(label) << "</text>\n";
    return svg.str();
}

} // namespace

bool tcb::Visualizer::exportSvg(const Topology& topology, const std::string& filepath) {
    std::map<std::string, const Node*> sortedNodes;
    for (const auto& [name, node] : topology.nodes()) {
        sortedNodes[name] = node.get();
    }
    if (sortedNodes.empty()) return false;

    // Determine node types
    std::map<std::string, std::string> nodeTypes;
    std::vector<std::string> nodeNames;
    for (const auto& [name, node] : sortedNodes) {
        nodeNames.push_back(name);
        switch (node->type()) {
            case NodeType::Router: nodeTypes[name] = "router"; break;
            case NodeType::Switch: nodeTypes[name] = "switch"; break;
            default: nodeTypes[name] = "host"; break;
        }
    }

    std::map<std::string, Pos> positions;
    layoutNodes(nodeNames, positions);

    std::ostringstream svg;
    svg << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
    svg << "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 " << SVG_WIDTH << " " << SVG_HEIGHT << "\">\n";
    svg << "  <rect width=\"100%\" height=\"100%\" fill=\"#1a1a2e\"/>\n";
    svg << "  <text x=\"20\" y=\"30\" fill=\"#aaa\" font-family=\"monospace\" font-size=\"14\">TCB Topology</text>\n";

    // Draw links
    for (const auto& link : topology.links()) {
        auto a = link->interfaceA();
        auto b = link->interfaceB();
        if (!a || !b) continue;
        const auto& nameA = a->node()->name();
        const auto& nameB = b->node()->name();
        auto itA = positions.find(nameA);
        auto itB = positions.find(nameB);
        if (itA == positions.end() || itB == positions.end()) continue;
        const auto& pa = itA->second;
        const auto& pb = itB->second;

        svg << "  <line x1=\"" << pa.x << "\" y1=\"" << pa.y
            << "\" x2=\"" << pb.x << "\" y2=\"" << pb.y
            << "\" stroke=\"#555\" stroke-width=\"2\"/>\n";

        // Label with delay
        double mx = (pa.x + pb.x) / 2.0;
        double my = (pa.y + pb.y) / 2.0;
        svg << "  <text x=\"" << mx << "\" y=\"" << (my - 6) << "\" text-anchor=\"middle\" "
            << "fill=\"#888\" font-family=\"monospace\" font-size=\"8\">"
            << link->delayMs() << "ms</text>\n";
    }

    // Draw nodes
    for (const auto& [name, node] : sortedNodes) {
        auto it = positions.find(name);
        if (it == positions.end()) continue;
        svg << "  " << nodeShape(nodeTypes[name], it->second, name);

        // Show IP/sub-interfaces below
        std::ostringstream detail;
        if (auto* host = dynamic_cast<const HostNode*>(node)) {
            if (!host->ipAddress().empty()) detail << host->ipAddress();
        } else if (dynamic_cast<const RouterNode*>(node)) {
            for (const auto& [port, iface] : node->interfaces()) {
                if (!iface->ipAddress().empty()) {
                    detail << "p" << port << ":" << iface->ipAddress() << " ";
                }
            }
        }

        if (!detail.str().empty()) {
            svg << "  <text x=\"" << it->second.x << "\" y=\"" << (it->second.y + NODE_RADIUS + 14) << "\" "
                << "text-anchor=\"middle\" fill=\"#ccc\" font-family=\"monospace\" font-size=\"7\">"
                << htmlEscape(detail.str()) << "</text>\n";
        }
    }

    svg << "</svg>\n";

    std::ofstream out(filepath);
    if (!out) return false;
    out << svg.str();
    return static_cast<bool>(out);
}
