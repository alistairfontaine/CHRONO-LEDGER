#ifndef CLED_LEDGER_HPP
#define CLED_LEDGER_HPP

#include "sha256.hpp"
#include "merkle.hpp"
#include <cstdint>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>
#include <unordered_map>
#include <optional>

namespace cled {

enum class EntryType : uint8_t {
    REVENUE = 1,
    EXPENSE = 2,
    PAYOUT  = 3
};

struct LedgerEntry {
    uint64_t id{0};
    uint64_t timestamp{0};
    EntryType type{EntryType::REVENUE};
    std::string asset{};        // e.g., "USDC", "USDT"
    std::string counterparty{}; // e.g., client name or vendor
    std::string memo{};
    std::string tx_ref{};       // on-chain transaction hash reference
    int64_t amount_micros{0};   // exact fixed-point micro-units (1.000000 = 1,000,000)
    Digest256 prev_hash{};
    Digest256 entry_hash{};
};

struct AssetSummary {
    int64_t gross_revenue_micros{0};
    int64_t total_expenses_micros{0};
    int64_t total_payouts_micros{0};
    int64_t net_balance_micros{0};
};

class ChronoLedger {
public:
    ChronoLedger() = default;

    // Appends a cryptographically chained entry and updates internal state
    const LedgerEntry& append(uint64_t timestamp,
                              EntryType type,
                              std::string_view asset,
                              std::string_view counterparty,
                              std::string_view memo,
                              std::string_view tx_ref,
                              int64_t amount_micros);

    // Verifies the entire hash chain from genesis to latest entry
    bool verify_chain() const noexcept;

    // Computes current Merkle root across all ledger entries
    Digest256 merkle_root() const;

    // Generates an O(log N) Merkle inclusion proof for entry index (0-based)
    MerkleProof generate_audit_proof(std::size_t index) const;

    // Aggregates exact micro-unit balances grouped by stablecoin asset
    std::unordered_map<std::string, AssetSummary> summarize_balances() const;

    // Saves full ledger to custom .cled binary file
    bool save_binary(const std::string& filepath) const;

    // Loads ledger from .cled binary file and verifies full hash-chain integrity
    bool load_binary(const std::string& filepath);

    // Exports human-readable CSV accounting statement
    bool export_csv(const std::string& filepath) const;

    const std::vector<LedgerEntry>& entries() const noexcept { return entries_; }
    std::size_t size() const noexcept { return entries_.size(); }

    // Formatting utilities for fixed-point micro-units
    static std::string format_micros(int64_t micros);
    static std::optional<int64_t> parse_decimal_to_micros(std::string_view amount_str);
    static const char* type_name(EntryType t) noexcept;

private:
    std::vector<LedgerEntry> entries_;

    static Digest256 compute_entry_hash(const LedgerEntry& entry) noexcept;
};

} // namespace cled

#endif // CLED_LEDGER_HPP

