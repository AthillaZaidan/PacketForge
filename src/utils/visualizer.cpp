#include "utils/visualizer.hpp"

#include "core/topology.hpp"
#include "core/host_node.hpp"
#include "core/switch_node.hpp"
#include "core/router_node.hpp"
#include "core/interface.hpp"
#include "core/link.hpp"

#include <algorithm>
#include <cmath>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace tcb {

namespace {

struct Point { double x; double y; };

std::string xmlEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '&': out += "&amp;"; break;
            case '"': out += "&quot;"; break;
            default: out.push_back(c);
        }
    }
    return out;
}

std::map<std::string, Point> layoutNodes(const Topology& topology, double width, double height) {
    std::vector<const Node*> routers, switches, hosts;
    std::map<std::string, const Node*> sorted;
    for (const auto& [name, node] : topology.nodes()) {
        sorted.emplace(name, node.get());
    }
    for (const auto& [name, node] : sorted) {
        if (node->type() == NodeType::Router) routers.push_back(node);
        else if (node->type() == NodeType::Switch) switches.push_back(node);
        else hosts.push_back(node);
    }

    std::map<std::string, Point> positions;
    auto place = [&](const std::vector<const Node*>& row, double y) {
        if (row.empty()) return;
        const double margin = 80.0;
        const double usable = width - 2 * margin;
        const double step = row.size() == 1 ? 0.0 : usable / (row.size() - 1);
        for (std::size_t i = 0; i < row.size(); ++i) {
            double x = row.size() == 1 ? width / 2 : margin + step * i;
            positions[row[i]->name()] = {x, y};
        }
    };

    const double yTop = 120.0;
    const double yMid = 300.0;
    const double yBot = 480.0;
    (void)height;
    place(routers, yTop);
    place(switches, yMid);
    place(hosts, yBot);
    return positions;
}

std::string nodeFill(NodeType t) {
    switch (t) {
        case NodeType::Host: return "#4F8FE0";
        case NodeType::Switch: return "#5EBE7E";
        case NodeType::Router: return "#E0954F";
    }
    return "#888";
}

std::string nodeShape(const Node* node, double cx, double cy) {
    std::ostringstream s;
    const double r = 26;
    switch (node->type()) {
        case NodeType::Host:
            s << "<circle cx=\"" << cx << "\" cy=\"" << cy << "\" r=\"" << r
              << "\" fill=\"" << nodeFill(node->type()) << "\" stroke=\"#222\" stroke-width=\"1.5\"/>";
            break;
        case NodeType::Switch:
            s << "<rect x=\"" << (cx - r) << "\" y=\"" << (cy - r) << "\" width=\"" << (2 * r) << "\" height=\"" << (2 * r)
              << "\" rx=\"4\" ry=\"4\" fill=\"" << nodeFill(node->type()) << "\" stroke=\"#222\" stroke-width=\"1.5\"/>";
            break;
        case NodeType::Router:
            s << "<polygon points=\""
              << cx << "," << (cy - r) << " "
              << (cx + r) << "," << cy << " "
              << cx << "," << (cy + r) << " "
              << (cx - r) << "," << cy
              << "\" fill=\"" << nodeFill(node->type()) << "\" stroke=\"#222\" stroke-width=\"1.5\"/>";
            break;
    }
    return s.str();
}

std::string nodeMetaLine(const Node* node) {
    if (const auto* host = dynamic_cast<const HostNode*>(node)) {
        return host->ipAddress();
    }
    if (const auto* sw = dynamic_cast<const SwitchNode*>(node)) {
        return std::to_string(sw->numPorts()) + " ports";
    }
    if (const auto* router = dynamic_cast<const RouterNode*>(node)) {
        return std::to_string(router->interfaces().size()) + " ifaces";
    }
    return "";
}

}

bool Visualizer::exportSvg(const Topology& topology, const std::string& path, std::string& message) {
    const double width = 900;
    const double height = 640;
    auto positions = layoutNodes(topology, width, height);

    std::ofstream out(path);
    if (!out) {
        message = "failed to open " + path + " for writing";
        return false;
    }

    out << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
    out << "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 " << width << " " << height
        << "\" font-family=\"system-ui, sans-serif\" font-size=\"12\">\n";
    out << "  <rect width=\"100%\" height=\"100%\" fill=\"#FAFAFA\"/>\n";
    out << "  <text x=\"20\" y=\"30\" font-size=\"18\" font-weight=\"bold\" fill=\"#222\">MAGI Topology</text>\n";
    out << "  <text x=\"20\" y=\"50\" font-size=\"11\" fill=\"#666\">"
        << topology.nodes().size() << " nodes, " << topology.links().size() << " links</text>\n";

    out << "  <g stroke=\"#888\" stroke-width=\"1.5\">\n";
    for (const auto& link : topology.links()) {
        const auto a = link->interfaceA();
        const auto b = link->interfaceB();
        auto pa = positions.find(a->node()->name());
        auto pb = positions.find(b->node()->name());
        if (pa == positions.end() || pb == positions.end()) continue;
        out << "    <line x1=\"" << pa->second.x << "\" y1=\"" << pa->second.y
            << "\" x2=\"" << pb->second.x << "\" y2=\"" << pb->second.y << "\"/>\n";
        double mx = (pa->second.x + pb->second.x) / 2;
        double my = (pa->second.y + pb->second.y) / 2;
        out << "    <text x=\"" << mx << "\" y=\"" << (my - 4)
            << "\" fill=\"#444\" stroke=\"none\" text-anchor=\"middle\" font-size=\"10\">"
            << link->delayMs() << " ms</text>\n";
    }
    out << "  </g>\n";

    std::map<std::string, const Node*> sorted;
    for (const auto& [name, node] : topology.nodes()) sorted.emplace(name, node.get());

    for (const auto& [name, node] : sorted) {
        auto it = positions.find(name);
        if (it == positions.end()) continue;
        double cx = it->second.x;
        double cy = it->second.y;
        out << "  " << nodeShape(node, cx, cy) << "\n";
        out << "    <text x=\"" << cx << "\" y=\"" << (cy + 4) << "\" text-anchor=\"middle\" font-weight=\"bold\" fill=\"#fff\">"
            << xmlEscape(name) << "</text>\n";
        std::string meta = nodeMetaLine(node);
        if (!meta.empty()) {
            out << "    <text x=\"" << cx << "\" y=\"" << (cy + 46) << "\" text-anchor=\"middle\" fill=\"#333\" font-size=\"10\">"
                << xmlEscape(meta) << "</text>\n";
        }
    }

    const double legendY = 560.0;
    out << "  <g font-size=\"11\" fill=\"#333\">\n";
    out << "    <line x1=\"40\" y1=\"" << (legendY - 20) << "\" x2=\"" << (width - 40) << "\" y2=\"" << (legendY - 20)
        << "\" stroke=\"#ddd\" stroke-width=\"1\"/>\n";
    out << "    <circle cx=\"60\" cy=\"" << legendY << "\" r=\"8\" fill=\"" << nodeFill(NodeType::Host) << "\" stroke=\"#222\"/>\n";
    out << "    <text x=\"78\" y=\"" << (legendY + 4) << "\">Host</text>\n";
    out << "    <rect x=\"160\" y=\"" << (legendY - 8) << "\" width=\"16\" height=\"16\" fill=\"" << nodeFill(NodeType::Switch) << "\" stroke=\"#222\"/>\n";
    out << "    <text x=\"184\" y=\"" << (legendY + 4) << "\">Switch</text>\n";
    out << "    <polygon points=\""
        << 280 << "," << (legendY - 8) << " "
        << 288 << "," << legendY << " "
        << 280 << "," << (legendY + 8) << " "
        << 272 << "," << legendY
        << "\" fill=\"" << nodeFill(NodeType::Router) << "\" stroke=\"#222\"/>\n";
    out << "    <text x=\"296\" y=\"" << (legendY + 4) << "\">Router</text>\n";
    out << "    <line x1=\"380\" y1=\"" << legendY << "\" x2=\"420\" y2=\"" << legendY << "\" stroke=\"#888\" stroke-width=\"1.5\"/>\n";
    out << "    <text x=\"428\" y=\"" << (legendY + 4) << "\">Link (delay in ms)</text>\n";
    out << "  </g>\n";

    out << "</svg>\n";
    out.close();
    message = "topology exported to " + path;
    return true;
}

bool Visualizer::exportDot(const Topology& topology, const std::string& path, std::string& message) {
    std::ofstream out(path);
    if (!out) {
        message = "failed to open " + path + " for writing";
        return false;
    }
    out << "graph MagiTopology {\n";
    out << "  rankdir=TB;\n";
    out << "  node [style=filled, fontname=\"Helvetica\"];\n";

    std::map<std::string, const Node*> sorted;
    for (const auto& [name, node] : topology.nodes()) sorted.emplace(name, node.get());

    for (const auto& [name, node] : sorted) {
        std::string shape;
        std::string color;
        switch (node->type()) {
            case NodeType::Host: shape = "circle"; color = "#4F8FE0"; break;
            case NodeType::Switch: shape = "box"; color = "#5EBE7E"; break;
            case NodeType::Router: shape = "diamond"; color = "#E0954F"; break;
        }
        std::string label = name;
        if (const auto* host = dynamic_cast<const HostNode*>(node)) {
            if (!host->ipAddress().empty()) label += "\\n" + host->ipAddress();
        }
        out << "  \"" << name << "\" [shape=" << shape << ", fillcolor=\"" << color << "\", label=\"" << label << "\"];\n";
    }

    for (const auto& link : topology.links()) {
        const auto a = link->interfaceA();
        const auto b = link->interfaceB();
        out << "  \"" << a->node()->name() << "\" -- \"" << b->node()->name()
            << "\" [label=\"" << link->delayMs() << " ms\"];\n";
    }
    out << "}\n";
    out.close();
    message = "topology exported to " + path;
    return true;
}

} // namespace tcb
