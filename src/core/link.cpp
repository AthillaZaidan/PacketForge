#include "core/link.hpp"

#include "core/interface.hpp"

#include <thread>

tcb::Link::Link(std::shared_ptr<Interface> interfaceA, std::shared_ptr<Interface> interfaceB, int delayMs)
	: interfaceA_(std::move(interfaceA)), interfaceB_(std::move(interfaceB)), delayMs_(delayMs) {
	interfaceA_->setLink(this);
	interfaceB_->setLink(this);
}

tcb::Link::~Link() {
	if (interfaceA_) interfaceA_->setLink(nullptr);
	if (interfaceB_) interfaceB_->setLink(nullptr);
}

std::shared_ptr<tcb::Interface> tcb::Link::interfaceA() const { return interfaceA_; }

std::shared_ptr<tcb::Interface> tcb::Link::interfaceB() const { return interfaceB_; }

int tcb::Link::delayMs() const { return delayMs_; }

void tcb::Link::transmit(const Interface* senderInterface, const std::vector<std::uint8_t>& rawBytes) const {
	std::shared_ptr<Interface> receiver;

	if (senderInterface == interfaceA_.get()) {
		receiver = interfaceB_;
	} else {
		receiver = interfaceA_;
	}

	if (delayMs_ > 0) {
		std::this_thread::sleep_for(std::chrono::milliseconds(delayMs_));
	}

	receiver->receive(rawBytes);
}

bool tcb::Link::connects(const Interface* first, const Interface* second) const {
	return (interfaceA_.get() == first && interfaceB_.get() == second) ||
		   (interfaceA_.get() == second && interfaceB_.get() == first);
}