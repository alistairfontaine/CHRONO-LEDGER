#ifndef CLED_SHA256_HPP
#define CLED_SHA256_HPP

#include <array>
#include <cstdint>
#include <cstddef>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cled {

using Digest256 = std::array<uint8_t, 32>;

class Sha256 {
public:
    Sha256() noexcept;

    void reset() noexcept;
    void update(std::span<const uint8_t> data) noexcept;
    void update(std::string_view text) noexcept;
    Digest256 finalize() noexcept;

    static Digest256 hash(std::span<const uint8_t> data) noexcept;
    static Digest256 hash(std::string_view text) noexcept;

    static std::string to_hex(const Digest256& digest);
    static bool from_hex(std::string_view hex, Digest256& out) noexcept;
    static bool constant_time_eq(const Digest256& a, const Digest256& b) noexcept;

private:
    uint32_t state_[8]{};
    uint8_t buffer_[64]{};
    uint64_t bit_len_{0};
    std::size_t buffer_len_{0};

    void transform(const uint8_t block[64]) noexcept;
};

} // namespace cled

#endif // CLED_SHA256_HPP

