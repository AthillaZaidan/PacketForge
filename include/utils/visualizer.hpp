#ifndef TCB_UTILS_VISUALIZER_HPP
#define TCB_UTILS_VISUALIZER_HPP

#include <string>

namespace tcb {

class Topology;

class Visualizer {
public:
    static bool exportSvg(const Topology& topology, const std::string& path, std::string& message);
    static bool exportDot(const Topology& topology, const std::string& path, std::string& message);
};

}

#endif
