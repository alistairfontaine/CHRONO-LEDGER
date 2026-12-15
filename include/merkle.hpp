#ifndef CLED_MERKLE_HPP
#define CLED_MERKLE_HPP

#include "sha256.hpp"
#include <vector>
#include <cstddef>
#include <cstdint>

namespace cled {

struct ProofStep {
    Digest256 sibling_hash{};
    bool sibling_on_left{false};
};

struct MerkleProof {
    std::size_t leaf_index{0};
    Digest256 leaf_hash{};
    Digest256 expected_root{};
    std::vector<ProofStep> path{};
};

class MerkleTree {
public:
    MerkleTree() = default;

    // Builds a bottom-up binary Merkle tree from transaction leaf hashes
    void build(const std::vector<Digest256>& leaves);

    Digest256 root() const noexcept;
    std::size_t leaf_count() const noexcept { return leaves_.size(); }
    bool empty() const noexcept { return leaves_.empty(); }

    // Generates an O(log N) inclusion proof for leaf at 'index'
    MerkleProof generate_proof(std::size_t index) const;

    // Stateless verification of a Merkle inclusion proof against a claimed root
    static bool verify_proof(const MerkleProof& proof) noexcept;

private:
    std::vector<Digest256> leaves_;
    std::vector<std::vector<Digest256>> levels_;

    static Digest256 hash_pair(const Digest256& left, const Digest256& right) noexcept;
};

} // namespace cled

#endif // CLED_MERKLE_HPP

