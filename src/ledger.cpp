#include "ledger.hpp"
#include <fstream>
#include <sstream>
#include <iomanip>
#include <cmath>
#include <algorithm>
#include <cctype>

namespace cled {

namespace {

constexpr uint32_t CLED_MAGIC = 0x434C4544u; // "CLED"
constexpr uint16_t CLED_VERSION = 1;

void write_u16(std::ofstream& out, uint16_t v) {
    uint8_t b[2] = {static_cast<uint8_t>(v & 0xFFu), static_cast<uint8_t>((v >> 8) & 0xFFu)};
    out.write(reinterpret_cast<const char*>(b), 2);
}

void write_u32(std::ofstream& out, uint32_t v) {
    uint8_t b[4] = {
        static_cast<uint8_t>(v & 0xFFu),
        static_cast<uint8_t>((v >> 8) & 0xFFu),
        static_cast<uint8_t>((v >> 16) & 0xFFu),
        static_cast<uint8_t>((v >> 24) & 0xFFu)
    };
    out.write(reinterpret_cast<const char*>(b), 4);
}

void write_u64(std::ofstream& out, uint64_t v) {
    uint8_t b[8];
    for (int i = 0; i < 8; ++i) b[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
    out.write(reinterpret_cast<const char*>(b), 8);
}

void write_str(std::ofstream& out, const std::string& s) {
    uint32_t len = static_cast<uint32_t>(s.size());
    write_u32(out, len);
    if (len > 0) out.write(s.data(), static_cast<std::streamsize>(len));
}

bool read_u16(std::ifstream& in, uint16_t& v) {
    uint8_t b[2];
    if (!in.read(reinterpret_cast<char*>(b), 2)) return false;
    v = static_cast<uint16_t>(b[0]) | (static_cast<uint16_t>(b[1]) << 8);
    return true;
}

bool read_u32(std::ifstream& in, uint32_t& v) {
    uint8_t b[4];
    if (!in.read(reinterpret_cast<char*>(b), 4)) return false;
    v = static_cast<uint32_t>(b[0]) |
        (static_cast<uint32_t>(b[1]) << 8) |
        (static_cast<uint32_t>(b[2]) << 16) |
        (static_cast<uint32_t>(b[3]) << 24);
    return true;
}

bool read_u64(std::ifstream& in, uint64_t& v) {
    uint8_t b[8];
    if (!in.read(reinterpret_cast<char*>(b), 8)) return false;
    v = 0;
    for (int i = 0; i < 8; ++i) v |= (static_cast<uint64_t>(b[i]) << (i * 8));
    return true;
}

bool read_str(std::ifstream& in, std::string& s) {
    uint32_t len = 0;
    if (!read_u32(in, len) || len > 1024 * 1024) return false;
    s.resize(len);
    if (len > 0 && !in.read(s.data(), static_cast<std::streamsize>(len))) return false;
    return true;
}

} // namespace

Digest256 ChronoLedger::compute_entry_hash(const LedgerEntry& entry) noexcept {
    Sha256 ctx;
    const uint8_t leaf_prefix = 0x00;
    ctx.update(std::span<const uint8_t>(&leaf_prefix, 1));
    ctx.update(entry.prev_hash);

    uint8_t meta[25]{};
    for (int i = 0; i < 8; ++i) meta[i] = static_cast<uint8_t>((entry.id >> (i * 8)) & 0xFFu);
    for (int i = 0; i < 8; ++i) meta[8 + i] = static_cast<uint8_t>((entry.timestamp >> (i * 8)) & 0xFFu);
    uint64_t amt_bits = static_cast<uint64_t>(entry.amount_micros);
    for (int i = 0; i < 8; ++i) meta[16 + i] = static_cast<uint8_t>((amt_bits >> (i * 8)) & 0xFFu);
    meta[24] = static_cast<uint8_t>(entry.type);

    ctx.update(std::span<const uint8_t>(meta, sizeof(meta)));
    ctx.update(entry.asset);
    ctx.update("|");
    ctx.update(entry.counterparty);
    ctx.update("|");
    ctx.update(entry.memo);
    ctx.update("|");
    ctx.update(entry.tx_ref);

    return ctx.finalize();
}

const LedgerEntry& ChronoLedger::append(uint64_t timestamp,
                                        EntryType type,
                                        std::string_view asset,
                                        std::string_view counterparty,
                                        std::string_view memo,
                                        std::string_view tx_ref,
                                        int64_t amount_micros) {
    LedgerEntry e{};
    e.id = entries_.size() + 1;
    e.timestamp = timestamp;
    e.type = type;
    e.asset = std::string(asset);
    for (char& c : e.asset) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    e.counterparty = std::string(counterparty);
    e.memo = std::string(memo);
    e.tx_ref = std::string(tx_ref);
    e.amount_micros = std::abs(amount_micros);
    e.prev_hash = entries_.empty() ? Digest256{} : entries_.back().entry_hash;
    e.entry_hash = compute_entry_hash(e);

    entries_.push_back(std::move(e));
    return entries_.back();
}

bool ChronoLedger::verify_chain() const noexcept {
    Digest256 expected_prev{};
    for (std::size_t i = 0; i < entries_.size(); ++i) {
        const auto& e = entries_[i];
        if (e.id != i + 1) return false;
        if (!Sha256::constant_time_eq(e.prev_hash, expected_prev)) return false;
        Digest256 recomputed = compute_entry_hash(e);
        if (!Sha256::constant_time_eq(e.entry_hash, recomputed)) return false;
        expected_prev = e.entry_hash;
    }
    return true;
}

Digest256 ChronoLedger::merkle_root() const {
    std::vector<Digest256> leaves;
    leaves.reserve(entries_.size());
    for (const auto& e : entries_) {
        leaves.push_back(e.entry_hash);
    }
    MerkleTree tree;
    tree.build(leaves);
    return tree.root();
}

MerkleProof ChronoLedger::generate_audit_proof(std::size_t index) const {
    std::vector<Digest256> leaves;
    leaves.reserve(entries_.size());
    for (const auto& e : entries_) {
        leaves.push_back(e.entry_hash);
    }
    MerkleTree tree;
    tree.build(leaves);
    return tree.generate_proof(index);
}

std::unordered_map<std::string, AssetSummary> ChronoLedger::summarize_balances() const {
    std::unordered_map<std::string, AssetSummary> summary;
    for (const auto& e : entries_) {
        auto& s = summary[e.asset];
        switch (e.type) {
            case EntryType::REVENUE:
                s.gross_revenue_micros += e.amount_micros;
                s.net_balance_micros += e.amount_micros;
                break;
            case EntryType::EXPENSE:
                s.total_expenses_micros += e.amount_micros;
                s.net_balance_micros -= e.amount_micros;
                break;
            case EntryType::PAYOUT:
                s.total_payouts_micros += e.amount_micros;
                s.net_balance_micros -= e.amount_micros;
                break;
        }
    }
    return summary;
}

bool ChronoLedger::save_binary(const std::string& filepath) const {
    std::ofstream out(filepath, std::ios::binary);
    if (!out) return false;

    write_u32(out, CLED_MAGIC);
    write_u16(out, CLED_VERSION);
    write_u64(out, entries_.size());

    for (const auto& e : entries_) {
        write_u64(out, e.id);
        write_u64(out, e.timestamp);
        uint8_t t = static_cast<uint8_t>(e.type);
        out.write(reinterpret_cast<const char*>(&t), 1);
        write_u64(out, static_cast<uint64_t>(e.amount_micros));
        write_str(out, e.asset);
        write_str(out, e.counterparty);
        write_str(out, e.memo);
        write_str(out, e.tx_ref);
        out.write(reinterpret_cast<const char*>(e.prev_hash.data()), 32);
        out.write(reinterpret_cast<const char*>(e.entry_hash.data()), 32);
    }
    return out.good();
}

bool ChronoLedger::load_binary(const std::string& filepath) {
    std::ifstream in(filepath, std::ios::binary);
    if (!in) return false;

    uint32_t magic = 0;
    uint16_t version = 0;
    uint64_t count = 0;
    if (!read_u32(in, magic) || magic != CLED_MAGIC) return false;
    if (!read_u16(in, version) || version != CLED_VERSION) return false;
    if (!read_u64(in, count) || count > 1000000) return false;

    std::vector<LedgerEntry> loaded;
    loaded.reserve(static_cast<std::size_t>(count));

    for (uint64_t i = 0; i < count; ++i) {
        LedgerEntry e{};
        uint8_t t = 0;
        uint64_t amt = 0;
        if (!read_u64(in, e.id)) return false;
        if (!read_u64(in, e.timestamp)) return false;
        if (!in.read(reinterpret_cast<char*>(&t), 1)) return false;
        e.type = static_cast<EntryType>(t);
        if (!read_u64(in, amt)) return false;
        e.amount_micros = static_cast<int64_t>(amt);
        if (!read_str(in, e.asset)) return false;
        if (!read_str(in, e.counterparty)) return false;
        if (!read_str(in, e.memo)) return false;
        if (!read_str(in, e.tx_ref)) return false;
        if (!in.read(reinterpret_cast<char*>(e.prev_hash.data()), 32)) return false;
        if (!in.read(reinterpret_cast<char*>(e.entry_hash.data()), 32)) return false;
        loaded.push_back(std::move(e));
    }

    entries_ = std::move(loaded);
    if (!verify_chain()) {
        entries_.clear();
        return false;
    }
    return true;
}

bool ChronoLedger::export_csv(const std::string& filepath) const {
    std::ofstream out(filepath);
    if (!out) return false;

    out << "id,timestamp,type,asset,counterparty,amount,tx_ref,memo,entry_hash\n";
    for (const auto& e : entries_) {
        out << e.id << ","
            << e.timestamp << ","
            << type_name(e.type) << ","
            << e.asset << ","
            << "\"" << e.counterparty << "\","
            << format_micros(e.amount_micros) << ","
            << e.tx_ref << ","
            << "\"" << e.memo << "\","
            << Sha256::to_hex(e.entry_hash) << "\n";
    }
    return out.good();
}

std::string ChronoLedger::format_micros(int64_t micros) {
    bool neg = micros < 0;
    uint64_t abs_val = static_cast<uint64_t>(neg ? -micros : micros);
    uint64_t whole = abs_val / 1000000ULL;
    uint64_t frac = abs_val % 1000000ULL;

    std::ostringstream oss;
    if (neg) oss << "-";
    oss << whole << "." << std::setw(6) << std::setfill('0') << frac;
    return oss.str();
}

std::optional<int64_t> ChronoLedger::parse_decimal_to_micros(std::string_view amount_str) {
    if (amount_str.empty()) return std::nullopt;
    bool neg = false;
    if (amount_str.front() == '-') {
        neg = true;
        amount_str.remove_prefix(1);
    } else if (amount_str.front() == '+') {
        amount_str.remove_prefix(1);
    }
    if (amount_str.empty()) return std::nullopt;

    std::size_t dot = amount_str.find('.');
std::string_view whole_part = (dot == std::string_view::npos) ? amount_str : amount_str.substr(0, dot);
std::string_view frac_part = (dot == std::string_view::npos) ? "" : amount_str.substr(dot + 1);
int64_t whole = 0;
for (char c : whole_part) {
if (c < '0' || c > '9') return std::nullopt;
whole = whole * 10 + (c - '0');
}
int64_t frac = 0;
int digits = 0;
for (char c : frac_part) {
if (c < '0' || c > '9') return std::nullopt;
if (digits < 6) {
frac = frac * 10 + (c - '0');
++digits;
}
}
while (digits < 6) {
frac *= 10;
++digits;
}
int64_t total = whole * 1000000LL + frac;
return neg ? -total : total;
}
const char* ChronoLedger::type_name(EntryType t) noexcept {
switch (t) {
case EntryType::REVENUE: return "REVENUE";
case EntryType::EXPENSE: return "EXPENSE";
case EntryType::PAYOUT:  return "PAYOUT";
default:                 return "UNKNOWN";
}
}
} // namespace cled
