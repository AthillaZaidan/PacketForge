#include "cli.hpp"

#include <iostream>
#include <string>

int magi::Cli::run() {
    std::string line;

    std::cout << "Magi> ";
    while (std::getline(std::cin, line)) {
        if (line == "exit" || line == "quit") {
            break;
        }

        std::cout << "Magi> ";
    }

    return 0;
}