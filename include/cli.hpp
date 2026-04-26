#ifndef TCB_CLI_HPP
#define TCB_CLI_HPP

#include <string>

#include "core/topology.hpp"

namespace tcb {

class Cli {
public:
    int run();

private:
    bool executeLine(const std::string& line);
    void printHelp() const;

    Topology topology_;
};

}

#endif