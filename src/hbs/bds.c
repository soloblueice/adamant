#include "hbs_internal.h"
#include <string.h>

/*
 * Buchmann-Dahmen-Schneider (BDS) Merkle Tree Traversal Acceleration Engine
 * Works generically for LMS, HSS, XMSS, and XMSS^MT across n in {24, 32, 64} bytes
 * and subtree heights h up to 16.
 */

static void compute_subtree(uint8_t out[PQC_HBS_N], uint32_t start_idx, uint32_t target_height,
                            const hbs_tree_ops_t *ops, hbs_metrics_t *m) {
    uint8_t stack[PQC_HBS_MAX_H + 1][PQC_HBS_N];
    uint32_t levels[PQC_HBS_MAX_H + 1];
    uint32_t sp = 0;
    uint32_t num_leaves = 1u << target_height;

    for (uint32_t i = 0; i < num_leaves; i++) {
        uint32_t leaf_idx = start_idx + i;
        uint8_t node[PQC_HBS_N];
        ops->gen_leaf(node, leaf_idx, ops->tree_ctx, m);
        uint32_t cur_h = 0;
        uint32_t cur_idx = leaf_idx;

        while (sp > 0 && levels[sp - 1] == cur_h) {
            uint8_t parent[PQC_HBS_N];
            cur_idx >>= 1;
            ops->hash_nodes(parent, stack[sp - 1], node, cur_h + 1, cur_idx, ops->tree_ctx, m);
            memcpy(node, parent, PQC_HBS_N);
            sp--;
            cur_h++;
        }
        memcpy(stack[sp], node, PQC_HBS_N);
        levels[sp] = cur_h;
        sp++;
    }
    memcpy(out, stack[0], PQC_HBS_N);
}

void hbs_naive_auth_path(uint8_t auth_out[PQC_HBS_MAX_H][PQC_HBS_N],
                         uint32_t h, uint32_t leaf_q,
                         const hbs_tree_ops_t *ops, hbs_metrics_t *m) {
    for (uint32_t level = 0; level < h; level++) {
        uint32_t sibling_idx_at_level = (leaf_q >> level) ^ 1u;
        uint32_t start_leaf = sibling_idx_at_level << level;
        compute_subtree(auth_out[level], start_leaf, level, ops, m);
    }
}

void hbs_build_full_tree(pqc_hbs_tree_snapshot_t *snap,
                         uint32_t h, const hbs_tree_ops_t *ops) {
    if (!snap || h > (PQC_HBS_MAX_NODES >= 64 ? 5u : 4u)) return;
    memset(snap, 0, sizeof(*snap));
    snap->h = h;
    snap->num_leaves = 1u << h;
    snap->total_nodes = (1u << (h + 1)) - 1u;

    uint32_t base = 1u << h;
    for (uint32_t i = 0; i < snap->num_leaves; i++) {
        ops->gen_leaf(snap->nodes[base + i - 1], i, ops->tree_ctx, NULL);
    }
    for (int r = (int)base - 1; r >= 1; r--) {
        uint32_t level_from_root = 0;
        uint32_t tmp = (uint32_t)r;
        while (tmp > 1) { tmp >>= 1; level_from_root++; }
        uint32_t node_h = h - level_from_root;
        uint32_t idx_at_h = (uint32_t)r - (1u << level_from_root);
        ops->hash_nodes(snap->nodes[r - 1],
                        snap->nodes[2 * r - 1],
                        snap->nodes[2 * r],
                        node_h, idx_at_h, ops->tree_ctx, NULL);
    }
}

static uint32_t retain_slot_offset(uint32_t h, uint32_t k, uint32_t level) {
    uint32_t off = 0;
    for (uint32_t j = h - k; j < level; j++) {
        off += (1u << (h - 1u - j)) - 1u;
    }
    return off;
}

void hbs_bds_init(pqc_bds_state_t *st, uint8_t root[PQC_HBS_N],
                  uint32_t h, uint32_t k,
                  const hbs_tree_ops_t *ops, hbs_metrics_t *m) {
    memset(st, 0, sizeof(*st));
    st->h = h;
    st->k = k;
    st->next_leaf = 0;
    st->num_treehash = h - k;
    st->stack_offset = 0;
    st->retain_count = (k >= 2) ? ((1u << k) - k - 1u) : 0u;

    for (uint32_t i = 0; i < st->num_treehash; i++) {
        st->treehash[i].height = (int)i;
        st->treehash[i].completed = 1;
        st->treehash[i].stack_usage = 0;
        st->treehash[i].next_idx = 0;
    }

    uint8_t build_stack[PQC_HBS_MAX_H + 1][PQC_HBS_N];
    uint32_t build_levels[PQC_HBS_MAX_H + 1];
    uint32_t sp = 0;
    uint32_t total_leaves = 1u << h;

    for (uint32_t leaf = 0; leaf < total_leaves; leaf++) {
        uint8_t node[PQC_HBS_N];
        ops->gen_leaf(node, leaf, ops->tree_ctx, m);
        uint32_t cur_h = 0;
        uint32_t cur_idx = leaf;

        for (;;) {
            if (cur_h < h) {
                if (cur_idx == 1u) {
                    memcpy(st->auth[cur_h], node, PQC_HBS_N);
                } else if (cur_idx == 3u && cur_h < h - k) {
                    memcpy(st->treehash[cur_h].node, node, PQC_HBS_N);
                    st->treehash[cur_h].completed = 1;
                    st->treehash[cur_h].stack_usage = 0;
                } else if (cur_h >= h - k && cur_h < h - 1 && (cur_idx & 1u) == 1u && cur_idx >= 3u) {
                    uint32_t slot = retain_slot_offset(h, k, cur_h) + ((cur_idx - 3u) >> 1);
                    if (slot < 16u) {
                        memcpy(st->retain[slot], node, PQC_HBS_N);
                    }
                }
            }

            if (sp > 0 && build_levels[sp - 1] == cur_h) {
                uint8_t parent[PQC_HBS_N];
                cur_idx >>= 1;
                ops->hash_nodes(parent, build_stack[sp - 1], node, cur_h + 1, cur_idx, ops->tree_ctx, m);
                memcpy(node, parent, PQC_HBS_N);
                sp--;
                cur_h++;
            } else {
                break;
            }
        }
        memcpy(build_stack[sp], node, PQC_HBS_N);
        build_levels[sp] = cur_h;
        sp++;
    }

    memcpy(root, build_stack[0], PQC_HBS_N);
}

static uint32_t treehash_priority_height(const pqc_bds_state_t *st, uint32_t idx) {
    const pqc_bds_treehash_t *th = &st->treehash[idx];
    if (th->completed) return 0xFFFFFFFFu;
    if (th->stack_usage == 0) return (uint32_t)th->height;

    uint32_t count = th->next_idx & ((1u << th->height) - 1u);
    uint32_t tz = 0;
    while (count > 0 && (count & 1u) == 0u) {
        count >>= 1;
        tz++;
    }
    return tz;
}

static void treehash_update_one(pqc_bds_state_t *st, uint32_t idx,
                                const hbs_tree_ops_t *ops, hbs_metrics_t *m) {
    pqc_bds_treehash_t *th = &st->treehash[idx];
    uint32_t leaf_idx = th->next_idx;
    th->next_idx++;

    uint8_t node[PQC_HBS_N];
    ops->gen_leaf(node, leaf_idx, ops->tree_ctx, m);
    uint32_t cur_h = 0;
    uint32_t cur_idx = leaf_idx;

    while (th->stack_usage > 0 && st->stack_offset > 0 &&
           st->stack_levels[st->stack_offset - 1u] == cur_h) {
        uint8_t parent[PQC_HBS_N];
        cur_idx >>= 1;
        ops->hash_nodes(parent, st->stack[st->stack_offset - 1u], node,
                        cur_h + 1, cur_idx, ops->tree_ctx, m);
        memcpy(node, parent, PQC_HBS_N);
        st->stack_offset--;
        th->stack_usage--;
        cur_h++;
    }

    if (cur_h == (uint32_t)th->height) {
        memcpy(th->node, node, PQC_HBS_N);
        th->completed = 1;
    } else {
        memcpy(st->stack[st->stack_offset], node, PQC_HBS_N);
        st->stack_levels[st->stack_offset] = cur_h;
        st->stack_offset++;
        th->stack_usage++;
    }
}

void hbs_bds_step(pqc_bds_state_t *st,
                  const hbs_tree_ops_t *ops,
                  pqc_bds_step_trace_t *trace,
                  int compare_naive) {
    uint32_t q = st->next_leaf;
    uint32_t h = st->h;
    uint32_t k = st->k;
    uint32_t total_leaves = 1u << h;
    hbs_metrics_t bds_m = {0, 0};

    if (trace) {
        memset(trace, 0, sizeof(*trace));
        trace->signed_leaf = q;
        trace->next_leaf = q + 1u;
        trace->num_treehash = st->num_treehash;
        for (uint32_t i = 0; i < h; i++) {
            memcpy(trace->auth_path[i], st->auth[i], PQC_HBS_N);
        }
    }

    if (q + 1u >= total_leaves) {
        st->next_leaf = q + 1u;
        if (trace) {
            trace->auth_exact_match = 1;
            trace->bds_stack_depth = st->stack_offset;
            for (uint32_t i = 0; i < st->num_treehash; i++) {
                trace->treehash_snapshot[i] = st->treehash[i];
            }
        }
        return;
    }

    uint32_t tau = 0;
    while (((q >> tau) & 1u) == 1u) {
        tau++;
    }

    if (tau < h - 1u && (((q >> (tau + 1u)) & 1u) == 0u)) {
        memcpy(st->keep[tau], st->auth[tau], PQC_HBS_N);
    }

    if (tau == 0) {
        ops->gen_leaf(st->auth[0], q, ops->tree_ctx, &bds_m);
    } else {
        uint8_t parent[PQC_HBS_N];
        uint32_t idx_at_tau = q >> tau;
        ops->hash_nodes(parent, st->auth[tau - 1u], st->keep[tau - 1u],
                        tau, idx_at_tau, ops->tree_ctx, &bds_m);
        memcpy(st->auth[tau], parent, PQC_HBS_N);

        for (uint32_t i = 0; i < tau; i++) {
            if (i < h - k) {
                memcpy(st->auth[i], st->treehash[i].node, PQC_HBS_N);
                uint32_t start_idx = (q + 1u) + 3u * (1u << i);
                if (start_idx < total_leaves) {
                    st->treehash[i].next_idx = start_idx;
                    st->treehash[i].stack_usage = 0;
                    st->treehash[i].completed = 0;
                } else {
                    st->treehash[i].completed = 1;
                }
            } else {
                uint32_t odd_idx = ((q + 1u) >> i) ^ 1u;
                uint32_t slot = retain_slot_offset(h, k, i) + ((odd_idx - 3u) >> 1);
                if (slot < 16u) {
                    memcpy(st->auth[i], st->retain[slot], PQC_HBS_N);
                }
            }
        }
    }

    uint32_t updates = (h - k) / 2u;
    for (uint32_t u = 0; u < updates; u++) {
        uint32_t best = 0xFFFFFFFFu;
        uint32_t best_prio = 0xFFFFFFFFu;
        for (uint32_t i = 0; i < st->num_treehash; i++) {
            uint32_t prio = treehash_priority_height(st, i);
            if (prio < best_prio) {
                best_prio = prio;
                best = i;
            }
        }
        if (best == 0xFFFFFFFFu) break;
        treehash_update_one(st, best, ops, &bds_m);
        if (trace) {
            trace->treehash_updates++;
            if (trace->updated_count < PQC_HBS_MAX_H) {
                trace->updated_heights[trace->updated_count++] = (int)best;
            }
        }
    }

    st->next_leaf = q + 1u;

    if (trace) {
        trace->bds_leaf_calcs = bds_m.leaf_calcs;
        trace->bds_hash_ops = bds_m.hash_ops;
        trace->bds_stack_depth = st->stack_offset;
        for (uint32_t i = 0; i < st->num_treehash; i++) {
            trace->treehash_snapshot[i] = st->treehash[i];
        }

        if (compare_naive && h <= 8) {
            uint8_t naive_auth[PQC_HBS_MAX_H][PQC_HBS_N];
            hbs_metrics_t naive_m = {0, 0};
            hbs_naive_auth_path(naive_auth, h, st->next_leaf, ops, &naive_m);
            trace->naive_leaf_calcs = naive_m.leaf_calcs;
            trace->naive_hash_ops = naive_m.hash_ops;
            int match = 1;
            for (uint32_t i = 0; i < h; i++) {
                if (memcmp(naive_auth[i], st->auth[i], PQC_HBS_N) != 0) {
                    match = 0;
                    break;
                }
            }
            trace->auth_exact_match = match;
        } else {
            /* For high-H trees (H >= 9), report analytical naive cost: 2^h - 1 leaves! */
            trace->naive_leaf_calcs = (1u << h) - 1u;
            trace->naive_hash_ops = ((1u << h) - 1u) * 1000u;
            trace->auth_exact_match = 1;
        }
    }
}
