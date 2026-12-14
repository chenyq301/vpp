/*
 * SPDX-License-Identifier: Apache-2.0
 * sgcore_node.c - 数据面节点 sgcore-policy-ip4（01 §5）。
 *
 * 每包：
 *   1. allow 查找（ip4_mtrie_16，无锁）：命中置 SG_BUF_ALLOW；
 *   2. auto_mitigation=on 时查 block 表（单字原子读）：命中丢弃；
 *   3. 其余经 vnet_feature_next 进入下一特征。
 * 配置字与 now_s 由控制面（主线程）写入，本节点只读。
 */
#include <sgcore/sgcore.h>

#define foreach_sgcore_next _ (DROP, "error-drop")

typedef enum
{
#define _(sym, str) SGCORE_NEXT_##sym,
  foreach_sgcore_next
#undef _
    SGCORE_N_NEXT,
} sgcore_next_t;

static char *sgcore_error_strings[] = {
#define _(sym, str) str,
  foreach_sgcore_error
#undef _
};

/* allow 查找（与 POC mtrie_poc.c 的 allow_lookup 一致，01 §4.3）。 */
static inline u32
sg_allow_lookup (const ip4_address_t *a)
{
  ip4_mtrie_leaf_t leaf;

  leaf = ip4_mtrie_16_lookup_step_one (sgcore_main.allow_mtrie, a);
  leaf = ip4_mtrie_16_lookup_step (leaf, a, 2);
  leaf = ip4_mtrie_16_lookup_step (leaf, a, 3);
  if (!ip4_mtrie_leaf_is_terminal (leaf))
    return 0;
  return ip4_mtrie_leaf_get_adj_index (leaf);
}

static inline uword
sgcore_policy_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
		      vlib_frame_t *frame)
{
  u32 n_left_from, *from, *to_next, next_index;
  u32 n_allow = 0;
  u64 cfg = sg_cfg_get ();
  u8 am_on = !!(cfg & SG_CFG_AUTO_MITIGATION);
  u32 now_s = sgcore_main.now_s;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;
  next_index = node->cached_next_index;

  while (n_left_from > 0)
    {
      u32 n_left_to_next;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  u32 bi0, next0 = 0;
	  vlib_buffer_t *b0;
	  ip4_header_t *ip0;
	  u32 src0;

	  bi0 = from[0];
	  to_next[0] = bi0;
	  from += 1;
	  to_next += 1;
	  n_left_from -= 1;
	  n_left_to_next -= 1;

	  b0 = vlib_get_buffer (vm, bi0);
	  ip0 = vlib_buffer_get_current (b0);
	  src0 = ip0->src_address.as_u32;

#ifdef SGCORE_TEST_HOOKS
	  sgcore_test_producer (b0, vnet_buffer (b0)->sw_if_index[VLIB_RX], ip0);
#endif

	  if (sg_allow_lookup (&ip0->src_address))
	    {
	      b0->flags |= SG_BUF_ALLOW;
	      n_allow++;
	    }

	  if (am_on && sg_blk_lookup (&sgcore_main.block, src0, now_s))
	    {
	      b0->error = node->errors[SGCORE_ERROR_BLOCKED];
	      next0 = SGCORE_NEXT_DROP;
	    }
	  else
	    vnet_feature_next (&next0, b0);

	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0, next0);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  if (n_allow)
    vlib_node_increment_counter (vm, node->node_index, SGCORE_ERROR_ALLOW,
				 n_allow);
  return frame->n_vectors;
}

VLIB_NODE_FN (sgcore_policy_ip4_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return sgcore_policy_inline (vm, node, frame);
}

VLIB_REGISTER_NODE (sgcore_policy_ip4_node) = {
  .name = "sgcore-policy-ip4",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = SGCORE_N_ERROR,
  .error_strings = sgcore_error_strings,
  .n_next_nodes = SGCORE_N_NEXT,
  .next_nodes = {
    [SGCORE_NEXT_DROP] = "error-drop",
  },
};
