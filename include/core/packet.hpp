#ifndef TCB_CORE_PACKET_HPP
#define TCB_CORE_PACKET_HPP

#include <cstdint>
#include <vector>

namespace tcb {

class Packet {
public:
    Packet() = default;
    explicit Packet(std::vector<std::uint8_t> payload);
    virtual ~Packet() = default;

    virtual std::vector<std::uint8_t> toBytes() const;
    static Packet fromBytes(const std::vector<std::uint8_t>& rawBytes);

    const std::vector<std::uint8_t>& payload() const;

private:
    std::vector<std::uint8_t> payload_;
};

}

#endif