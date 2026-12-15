#include "merkle.hpp"
#include <stdexcept>

namespace cled {

Digest256 MerkleTree::hash_pair(const Digest256& left, const Digest256& right) noexcept {
    Sha256 ctx;
    // Domain-separated internal node prefix (0x01) to prevent second-preimage attacks
    const uint8_t node_prefix = 0x01;
    ctx.update(std::span<const uint8_t>(&node_prefix, 1));
    ctx.update(left);
    ctx.update(right);
    return ctx.finalize();
}

void MerkleTree::build(const std::vector<Digest256>& leaves) {
    leaves_ = leaves;
    levels_.clear();

    if (leaves_.empty()) {
        return;
    }

    levels_.push_back(leaves_);

    while (levels_.back().size() > 1) {
        const auto& current = levels_.back();
        std::vector<Digest256> next_level;
        next_level.reserve((current.size() + 1) / 2);

        for (std::size_t i = 0; i < current.size(); i += 2) {
            const Digest256& left = current[i];
            const Digest256& right = (i + 1 < current.size()) ? current[i + 1] : current[i];
            next_level.push_back(hash_pair(left, right));
        }
        levels_.push_back(std::move(next_level));
    }
}

Digest256 MerkleTree::root() const noexcept {
    if (levels_.empty() || levels_.back().empty()) {
        return Digest256{};
    }
    return levels_.back().front();
}

MerkleProof MerkleTree::generate_proof(std::size_t index) const {
    if (index >= leaves_.size() || levels_.empty()) {
        throw std::out_of_range("Merkle leaf index out of range");
    }

    MerkleProof proof{};
    proof.leaf_index = index;
    proof.leaf_hash = leaves_[index];
    proof.expected_root = root();

    std::size_t idx = index;
    for (std::size_t lvl = 0; lvl + 1 < levels_.size(); ++lvl) {
        const auto& layer = levels_[lvl];
        bool is_right_child = (idx % 2 == 1);
        std::size_t sibling_idx = is_right_child ? (idx - 1) : (idx + 1);
        if (sibling_idx >= layer.size()) {
            sibling_idx = idx; // Duplicated trailing leaf
        }

        proof.path.push_back({layer[sibling_idx], is_right_child});
        idx /= 2;
    }

    return proof;
}

bool MerkleTree::verify_proof(const MerkleProof& proof) noexcept {
    Digest256 computed = proof.leaf_hash;
    for (const auto& step : proof.path) {
        if (step.sibling_on_left) {
            computed = hash_pair(step.sibling_hash, computed);
        } else {
            computed = hash_pair(computed, step.sibling_hash);
        }
    }
    return Sha256::constant_time_eq(computed, proof.expected_root);
}

} // namespace cled

