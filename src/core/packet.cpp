#include "core/packet.hpp"

#include <stdexcept>

tcb::Packet::Packet(std::vector<std::uint8_t> payload) : payload_(std::move(payload)) {}

std::vector<std::uint8_t> tcb::Packet::toBytes() const {
	const std::uint32_t size = static_cast<std::uint32_t>(payload_.size());
	std::vector<std::uint8_t> raw;
	raw.reserve(4 + payload_.size());

	raw.push_back(static_cast<std::uint8_t>((size >> 24) & 0xFF));
	raw.push_back(static_cast<std::uint8_t>((size >> 16) & 0xFF));
	raw.push_back(static_cast<std::uint8_t>((size >> 8) & 0xFF));
	raw.push_back(static_cast<std::uint8_t>(size & 0xFF));
	raw.insert(raw.end(), payload_.begin(), payload_.end());

	return raw;
}

tcb::Packet tcb::Packet::fromBytes(const std::vector<std::uint8_t>& rawBytes) {
	if (rawBytes.size() < 4) {
		throw std::runtime_error("packet bytes too short");
	}

	const std::uint32_t payloadSize = (static_cast<std::uint32_t>(rawBytes[0]) << 24) |
									  (static_cast<std::uint32_t>(rawBytes[1]) << 16) |
									  (static_cast<std::uint32_t>(rawBytes[2]) << 8) |
									  static_cast<std::uint32_t>(rawBytes[3]);

	if (rawBytes.size() != 4 + payloadSize) {
		throw std::runtime_error("packet size mismatch");
	}

	return Packet(std::vector<std::uint8_t>(rawBytes.begin() + 4, rawBytes.end()));
}

const std::vector<std::uint8_t>& tcb::Packet::payload() const { return payload_; }