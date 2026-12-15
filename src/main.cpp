#include "sha256.hpp"
#include "merkle.hpp"
#include "ledger.hpp"
#include <iostream>
#include <string>
#include <vector>
#include <iomanip>
#include <ctime>

using namespace cled;

namespace {

uint64_t now_unix() noexcept {
    return static_cast<uint64_t>(std::time(nullptr));
}

void print_balances(const ChronoLedger& ledger) {
    auto summary = ledger.summarize_balances();
    std::cout << "\n  Asset Balance Summary:\n";
    std::cout << "  ----------------------------------------------------------------------\n";
    for (const auto& [asset, s] : summary) {
        std::cout << "  " << std::left << std::setw(6) << asset
                  << " | Revenue: +" << std::setw(12) << ChronoLedger::format_micros(s.gross_revenue_micros)
                  << " | Expenses: -" << std::setw(11) << ChronoLedger::format_micros(s.total_expenses_micros)
                  << " | Payouts: -" << std::setw(11) << ChronoLedger::format_micros(s.total_payouts_micros)
                  << " | Net: " << ChronoLedger::format_micros(s.net_balance_micros) << "\n";
    }
    std::cout << "  ----------------------------------------------------------------------\n";
}

void run_demo() {
    std::cout << "================================================================================\n";
    std::cout << "  CHRONO-LEDGER // CRYPTOGRAPHIC STABLECOIN & MERKLE AUDIT ENGINE (C++20)\n";
    std::cout << "================================================================================\n";

    ChronoLedger ledger;
    ledger.append(1735689600, EntryType::REVENUE, "USDC", "Aether Labs",   "Custom UI Starter Pack", "0x9f1a...c01", 199000000);
    ledger.append(1735862400, EntryType::REVENUE, "USDT", "Kestrel DeFi",  "Tactile Audio Retainer", "0x44b2...e89", 1499000000);
    ledger.append(1736035200, EntryType::EXPENSE, "USDC", "Vercel Cloud",  "Production Edge Hosting",  "0x11c8...a42", 20000000);
    ledger.append(1736208000, EntryType::PAYOUT,  "USDT", "Founder Draw",  "Monthly Studio Treasury",  "0x77d0...f19", 500000000);

    std::cout << "  Chain Integrity : " << (ledger.verify_chain() ? "VERIFIED (INTACT)" : "CORRUPTED") << "\n";
    std::cout << "  Entries Count   : " << ledger.size() << "\n";
    std::cout << "  Merkle Root     : " << Sha256::to_hex(ledger.merkle_root()) << "\n";

    print_balances(ledger);

    // Generate & verify O(log N) Merkle audit proof for Entry #2 (Kestrel DeFi)
    MerkleProof proof = ledger.generate_audit_proof(1);
    std::cout << "\n  [Merkle Audit Proof — Entry #2 (Kestrel DeFi)]\n";
    std::cout << "    Leaf Hash     : " << Sha256::to_hex(proof.leaf_hash) << "\n";
    std::cout << "    Proof Steps   : " << proof.path.size() << " sibling hashes\n";
    std::cout << "    Audit Status  : " << (MerkleTree::verify_proof(proof) ? "VALID INCLUSION PROOF" : "INVALID") << "\n";

    ledger.save_binary("data/studio_ledger.cled");
    ledger.export_csv("data/studio_statement.csv");
    std::cout << "\n[CHRONO-LEDGER COMPLETE] Saved data/studio_ledger.cled & data/studio_statement.csv\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        run_demo();
        return 0;
    }

    std::string cmd = argv[1];
    std::string db_path = "data/studio_ledger.cled";

    if (cmd == "--help" || cmd == "-h") {
        std::cout << "CHRONO-LEDGER — Zero-Dependency C++20 Stablecoin & Merkle Audit Engine\n"
                  << "Usage:\n"
                  << "  ./bin/cled                                                     Run built-in demo\n"
                  << "  ./bin/cled record <rev|exp|pay> <asset> <party> <amt> <tx>     Append signed entry\n"
                  << "  ./bin/cled balance                                             Show net balances & Merkle root\n"
                  << "  ./bin/cled prove <entry_id>                                    Generate & verify Merkle proof\n"
                  << "  ./bin/cled verify                                              Audit full hash chain\n"
                  << "  ./bin/cled export-csv <out.csv>                                Export CSV accounting statement\n";
        return 0;
    }

    if (cmd == "record" && argc >= 7) {
        ChronoLedger ledger;
        ledger.load_binary(db_path);

        std::string t_str = argv[2];
        EntryType type = EntryType::REVENUE;
        if (t_str == "exp" || t_str == "expense") type = EntryType::EXPENSE;
        else if (t_str == "pay" || t_str == "payout") type = EntryType::PAYOUT;

        auto micros = ChronoLedger::parse_decimal_to_micros(argv[5]);
        if (!micros.has_value()) {
            std::cerr << "[ERROR] Invalid decimal amount: " << argv[5] << "\n";
            return 1;
        }

        const auto& entry = ledger.append(now_unix(), type, argv[3], argv[4], "CLI Record", argv[6], *micros);
        if (!ledger.save_binary(db_path)) {
            std::cerr << "[ERROR] Failed to write ledger file.\n";
            return 1;
        }
        std::cout << "[RECORDED #" << entry.id << "] " << ChronoLedger::type_name(entry.type)
                  << " " << ChronoLedger::format_micros(entry.amount_micros) << " " << entry.asset
                  << " | Hash: " << Sha256::to_hex(entry.entry_hash) << "\n";
        return 0;
    }

    if (cmd == "balance") {
        ChronoLedger ledger;
        if (!ledger.load_binary(db_path)) {
            std::cerr << "[ERROR] Ledger not found or corrupted: " << db_path << "\n";
            return 1;
        }
        std::cout << "Merkle Root: " << Sha256::to_hex(ledger.merkle_root()) << "\n";
        print_balances(ledger);
        return 0;
    }

    if (cmd == "prove" && argc >= 3) {
        ChronoLedger ledger;
        if (!ledger.load_binary(db_path)) {
            std::cerr << "[ERROR] Ledger not found or corrupted.\n";
            return 1;
        }
        std::size_t id = std::stoull(argv[2]);
        if (id == 0 || id > ledger.size()) {
            std::cerr << "[ERROR] Entry ID out of range.\n";
            return 1;
        }
        MerkleProof proof = ledger.generate_audit_proof(id - 1);
        std::cout << "Entry #" << id << " Leaf Hash : " << Sha256::to_hex(proof.leaf_hash) << "\n"
                  << "Expected Merkle Root : " << Sha256::to_hex(proof.expected_root) << "\n"
                  << "Proof Verification   : " << (MerkleTree::verify_proof(proof) ? "VALID" : "INVALID") << "\n";
        return 0;
    }

    if (cmd == "verify") {
        ChronoLedger ledger;
        if (!ledger.load_binary(db_path) || !ledger.verify_chain()) {
            std::cerr << "[ALERT] Ledger verification FAILED — tampering or corruption detected!\n";
            return 1;
        }
        std::cout << "[VERIFIED] All " << ledger.size() << " entries intact. Merkle Root: "
                  << Sha256::to_hex(ledger.merkle_root()) << "\n";
        return 0;
    }

    if (cmd == "export-csv" && argc >= 3) {
        ChronoLedger ledger;
        if (!ledger.load_binary(db_path) || !ledger.export_csv(argv[2])) {
            std::cerr << "[ERROR] Failed to export CSV.\n";
            return 1;
        }
        std::cout << "[EXPORTED] Wrote CSV statement to " << argv[2] << "\n";
        return 0;
    }

    std::cerr << "[ERROR] Invalid arguments. Run ./bin/cled --help\n";
    return 1;
}

