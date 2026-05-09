#ifndef TCB_CORE_LINK_HPP
#define TCB_CORE_LINK_HPP

#include <cstdint>
#include <memory>
#include <vector>

namespace tcb {

class Interface;

class Link {
public:
	Link(std::shared_ptr<Interface> interfaceA, std::shared_ptr<Interface> interfaceB, int delayMs = 0);
	~Link();

	std::shared_ptr<Interface> interfaceA() const;
	std::shared_ptr<Interface> interfaceB() const;
	int delayMs() const;

	void transmit(const Interface* senderInterface, const std::vector<std::uint8_t>& rawBytes) const;
	bool connects(const Interface* first, const Interface* second) const;

private:
	std::shared_ptr<Interface> interfaceA_;
	std::shared_ptr<Interface> interfaceB_;
	int delayMs_;
};

}

#endif