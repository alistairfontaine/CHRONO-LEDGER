#include "sha256.hpp"
#include "merkle.hpp"
#include "ledger.hpp"
#include <iostream>
#include <fstream>
#include <cassert>
#include <vector>

using namespace cled;

int main() {
    std::cout << "Running CHRONO-LEDGER Cryptographic, Merkle & Audit Verification Suite...\n";

    // Test 1: NIST FIPS 180-4 SHA-256 Standard Test Vectors
    {
        assert(Sha256::to_hex(Sha256::hash("")) ==
               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert(Sha256::to_hex(Sha256::hash("abc")) ==
               "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        std::cout << "  [PASS] NIST FIPS 180-4 SHA-256 test vectors\n";
    }

    // Test 2: Binary Merkle Tree Root & O(log N) Inclusion Proof Verification (Odd Leaf Count)
    {
        std::vector<Digest256> leaves = {
            Sha256::hash("tx_0"),
            Sha256::hash("tx_1"),
            Sha256::hash("tx_2"),
            Sha256::hash("tx_3"),
            Sha256::hash("tx_4")
        };

        MerkleTree tree;
        tree.build(leaves);
        assert(tree.leaf_count() == 5);

        for (std::size_t i = 0; i < leaves.size(); ++i) {
            MerkleProof proof = tree.generate_proof(i);
            assert(MerkleTree::verify_proof(proof));
        }

        // Tampering with a single bit in leaf_hash must invalidate the proof
        MerkleProof bad_proof = tree.generate_proof(2);
        bad_proof.leaf_hash[0] ^= 0x01;
        assert(!MerkleTree::verify_proof(bad_proof));
        std::cout << "  [PASS] Binary Merkle tree root & inclusion proof tamper rejection\n";
    }

    // Test 3: Fixed-Point Micro-Unit Accounting & .cled Binary Tamper Detection
    {
        auto parsed = ChronoLedger::parse_decimal_to_micros("1499.500000");
        assert(parsed.has_value() && *parsed == 1499500000LL);
        assert(ChronoLedger::format_micros(1499500000LL) == "1499.500000");

        ChronoLedger ledger;
        ledger.append(1000, EntryType::REVENUE, "USDC", "Client A", "Starter Pack", "0xaaa", 200000000);
        ledger.append(2000, EntryType::EXPENSE, "USDC", "Server",   "Cloud Node",   "0xbbb",  25500000);
        ledger.append(3000, EntryType::PAYOUT,  "USDC", "Founder",  "Withdrawal",   "0xccc",  50000000);

        auto balances = ledger.summarize_balances();
        assert(balances["USDC"].net_balance_micros == 124500000LL); // 124.500000 USDC
        assert(ledger.verify_chain());

        const std::string bin_path = "data/test_audit.cled";
        assert(ledger.save_binary(bin_path));

        ChronoLedger loaded;
        assert(loaded.load_binary(bin_path));
        assert(loaded.size() == 3);

        // Corrupt 1 byte inside the saved binary file and confirm load_binary() rejects it
        {
            std::fstream tamper(bin_path, std::ios::in | std::ios::out | std::ios::binary);
            tamper.seekp(45);
            char bad = 0x7F;
            tamper.write(&bad, 1);
        }
        ChronoLedger tampered_loaded;
        assert(!tampered_loaded.load_binary(bin_path));
        std::cout << "  [PASS] Fixed-point USDC accounting, .cled serialization & tamper detection\n";
    }

    std::cout << "[ALL CHRONO-LEDGER TESTS PASSED]\n";
    return 0;
}

