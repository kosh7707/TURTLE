#pragma once
#include <unistd.h>
#include <utility>

namespace turtle::submission {

class Fd {
  int fd_;

public:
  explicit Fd(int fd = -1) noexcept : fd_(fd) {}
  Fd(const Fd &) = delete;
  Fd &operator=(const Fd &) = delete;
  Fd(Fd &&other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
  Fd &operator=(Fd &&other) noexcept {
    if (this != &other)
      reset(std::exchange(other.fd_, -1));
    return *this;
  }
  ~Fd() { reset(); }

  int get() const noexcept { return fd_; }
  void reset(int fd = -1) noexcept {
    if (fd_ == fd)
      return;
    const int old = std::exchange(fd_, fd);
    if (old >= 0)
      close(old);
  }
};

} // namespace turtle::submission
