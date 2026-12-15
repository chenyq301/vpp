/*
 * Copyright (c) 2026
 * SPDX-License-Identifier: Apache-2.0
 *
 * l2_punt_node.c - L2 控制报文上送的数据面节点
 *
 * 挂载点：l2-input-nonip 弧（L2 模式下的非 IP 帧）。
 *
 * 设计约束（关键，VPP feature 机制决定）：
 *   本节点是 feature 节点，next 索引必须由 vnet_feature_next() 给出，
 *   因此它**不能有本地 next**（否则与弧注入的索引冲突，节点初始化时崩）。
 *   参考 plugins/acl/dataplane_node_nonip.c：它的 next_nodes 只有
 *   error-drop 一项，数据面只调 vnet_feature_next()。
 *
 * 所以处理逻辑拆成两段：
 *   1) 本节点：判定分类与动作；
 *        - COPY     -> 复制一份，送 l2-punt-tx（副本），原帧回弧
 *        - REDIRECT -> 原帧送 l2-punt-tx
 *        - DROP     -> 置错误，交 error-drop 由弧尾处理
 *        - FWD      -> 回弧
 *      送 TX 的报文用 vlib_set_next_frame_buffer 直接入 TX 节点的下一帧，
 *      不走本节点的 next 表。
 */

#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/format_fns.h>

#include <l2-punt/l2_punt.h>

typedef enum
{
  L2_PUNT_NEXT_DROP,
  L2_PUNT_N_NEXT,
} l2_punt_next_t;

typedef enum
{
#define _(sym, str) L2_PUNT_ERROR_##sym,
  foreach_l2_punt_error
#undef _
    L2_PUNT_N_ERROR,
} l2_punt_error_t;

static char *l2_punt_error_strings[] = {
#define _(sym, str) str,
  foreach_l2_punt_error
#undef _
};

typedef struct
{
  u32 sw_if_index;
  u8 cls;
  u8 action;
  u16 ethertype;
  u32 next_index;
} l2_punt_trace_t;

static u8 *
format_l2_punt_trace (u8 * s, va_list * args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  l2_punt_trace_t *t = va_arg (*args, l2_punt_trace_t *);

  s = format (s, "l2-punt: sw_if_index %d cls %d action %d ethertype 0x%04x next %d",
	      t->sw_if_index, t->cls, t->action, t->ethertype, t->next_index);
  return s;
}

/*
 * 从报文里取出 ethertype / LLC DSAP。
 *
 * 802.3 帧（长度字段 < 0x600）返回 LLC DSAP。
 */
static inline u16
l2_punt_parse_ethertype (ethernet_header_t * h0)
{
  u16 type_or_len = clib_net_to_host_u16 (h0->type);

  if (type_or_len < 0x600)
    {
      u8 *llc = (u8 *) h0 + sizeof (ethernet_header_t);

      return llc[0];
    }
  return type_or_len;
}

/*
 * 判断一个动作是否为"需要上送 CPU"（进入 punt-policy 判决/送 tx 分支）：
 *   COPY（COPY_TO_CPU）、REDIRECT（旧）、EXCEPTION（协议异常）、
 *   FORWARD_TO_CPU（普通上送）。
 */
static inline int
l2_punt_action_is_punt (u8 action)
{
  return action == L2_PUNT_API_ACTION_COPY ||
	 action == L2_PUNT_API_ACTION_REDIRECT ||
	 action == L2_PUNT_API_ACTION_EXCEPTION ||
	 action == L2_PUNT_API_ACTION_FORWARD_TO_CPU;
}

/*
 * 主节点。
 *
 * 挂载在两条 feature 弧上（共用本节点函数）：
 *   1) l2-input-nonip：二层成员口的非 IP 帧（BPDU/LACP/EAPOL/LLDP/PTP/ARP
 *      等），报文 current 指向以太网头；
 *   2) arp：三层物理口 / SVI(BVI) 的 ARP 报文（arp-input 之后、arp-reply
 *      之前）。arp-input 收到的报文 current 指向 ARP 头（L3），以太网头在
 *      current 之前 14 字节，因此解析/上送前需把 current 前移回以太网头。
 */
VLIB_NODE_FN (l2_punt_input_node)
(vlib_main_t * vm, vlib_node_runtime_t * node, vlib_frame_t * frame)
{
  u32 n_left_from, *from;
  u32 n_processed = 0;
  /* TX 节点的 next index（init 时已注册并缓存）。 */
  u32 tx_next_index = l2_punt_main.tx_next_index;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;

  while (n_left_from > 0)
    {
      u32 bi0 = from[0];
      vlib_buffer_t *b0 = vlib_get_buffer (vm, bi0);
      u32 sw_if_index0 = vnet_buffer (b0)->sw_if_index[VLIB_RX];
      ethernet_header_t *h0;
      u16 ethertype;
      u32 next0 = 0;
      int cls;
      u16 ctx_reason = 0;
      u8 cls_itf = 0xff;	/* 动作/统计用的 cls（0..6） */
      u8 action = L2_PUNT_API_ACTION_FWD;

      /*
       * 判断当前报文来自哪条弧：
       *   - l2-input-nonip：l2.l2_len 已由 l2-input 设定（>= 14），current
       *     指向以太网头；
       *   - arp 弧：缓冲区有 l3_hdr_offset 且 current 比它晚 0，或 l2_hdr_offset
       *     在 current 之前 14 字节（arp_input 从以太网头后移 14 字节）。
       * 这里用最稳妥的方式：若 current != 以太网头（即 l2_hdr_offset 指向
       * current-14），前移 14 字节；FWD 回弧前回退。
       */
      h0 = vlib_buffer_get_current (b0);
      if (b0->current_data >= vnet_buffer (b0)->l2_hdr_offset &&
	  b0->current_data - vnet_buffer (b0)->l2_hdr_offset ==
	    sizeof (ethernet_header_t))
	{
	  /*
	   * 三层口 arp 弧：current 在 ARP 头（ethernet_header + 14 之前）。
	   * 恢复到以太网头：l2_punt 的解析与上送都要求完整以太帧。
	   * 注意：l2_hdr_offset 可能为 0（缓冲区首部），不能用 !=0 判断。
	   */
	  vlib_buffer_advance (b0, -(int) sizeof (ethernet_header_t));
	  h0 = vlib_buffer_get_current (b0);
	}

      ethertype = l2_punt_parse_ethertype (h0);

      /* classify_ex 输出：cls（0..6，动作/统计用）与 reason（u16，策略用）。 */
      cls = l2_punt_classify_ex (h0->dst_address, ethertype, 0, &cls_itf,
				 &ctx_reason);
      if (cls >= 0)
	action = l2_punt_reason_action_get (sw_if_index0, ctx_reason,
					    cls_itf);

      /*
       * punt-policy 判决：仅对需要上送 CPU 的动作（COPY/REDIRECT/
       * EXCEPTION/FORWARD_TO_CPU）。EXCEPTION 同样受限速（防 DoS）。
       *   - PASS : 原动作不变；
       *   - DROP : 超限丢弃（COPY 丢副本、原帧照常回弧；redirect/exception/
       *            forward-to-cpu 丢原帧不回弧）；
       *   - FWD  : COPY 原帧照常回弧（等价 FWD），redirect 类回弧。
       */
      if (cls >= 0 && l2_punt_action_is_punt (action) &&
	  l2_punt_main.policy_ops)
	{
	  l2_punt_policy_ops_t *ops =
	    (l2_punt_policy_ops_t *) l2_punt_main.policy_ops;
	  u8 verdict = L2_PUNT_VERDICT_PASS;
	  /*
	   * punt-policy 按"上送类别"判决：COPY=copy 类；REDIRECT/EXCEPTION/
	   * FORWARD_TO_CPU 都是 redirect 类（原帧不回弧）。
	   */
	  u8 policy_action = (action == L2_PUNT_API_ACTION_COPY) ?
	    L2_PUNT_API_ACTION_COPY : L2_PUNT_API_ACTION_REDIRECT;

	  if (ops->admit &&
	      ops->admit (sw_if_index0, ctx_reason, policy_action,
			  &verdict) == 0)
	    {
	      if (verdict == L2_PUNT_VERDICT_DROP)
		{
		  if (action == L2_PUNT_API_ACTION_COPY)
		    action = L2_PUNT_API_ACTION_FWD;	/* 丢副本，原帧转发 */
		  else
		    {
		      /*
		       * REDIRECT 类超限：丢弃原帧，不回弧。
		       * 不能在这里直接 vlib_buffer_free_one：本节点是 feature
		       * 节点，必须通过 next 帧把 buffer 交给 error-drop 释放
		       * （与下面 DROP 分支相同，走 next0 = feature_next）。
		       * 直接把 buffer 标成 DROP 交给 error-drop 处理，不回弧。
		       */
		      l2_punt_stats_t *st =
			l2_punt_stats_get (sw_if_index0, cls_itf);
		      if (st)
			st->rate_limit_packets++;
		      b0->error = node->errors[L2_PUNT_ERROR_RATE_LIMIT];
		      action = L2_PUNT_API_ACTION_DROP;
		    }
		}
	      else if (verdict == L2_PUNT_VERDICT_FWD)
		action = L2_PUNT_API_ACTION_FWD;
	    }
	}

      switch (action)
	{
	case L2_PUNT_API_ACTION_COPY:
	  {
	    /*
	     * 复制一份送 TX；原帧继续回弧。
	     *
	     * 副本要保留 vnet_buffer 上下文（sw_if_index[VLIB_RX]），
	     * vlib_buffer_copy 会复制 opaque 区，正好满足。
	     */
	    vlib_buffer_t *cb = vlib_buffer_copy (vm, b0);

	    if (cb)
	      {
		u32 cbi = vlib_get_buffer_index (vm, cb);

		vlib_set_next_frame_buffer (vm, node, tx_next_index, cbi);
	      }
	    break;
	  }
	case L2_PUNT_API_ACTION_REDIRECT:
	case L2_PUNT_API_ACTION_EXCEPTION:
	case L2_PUNT_API_ACTION_FORWARD_TO_CPU:
	  /* 原帧直接送 TX（不复制），本节点不再转发它。
	   * 统一打上实际动作值（EXCEPTION=4/FORWARD_TO_CPU=5），上层可区分。 */
	  vlib_set_next_frame_buffer (vm, node, tx_next_index, bi0);
	  /* 已交给 TX 节点，不再回弧，跳过下面的入下一帧。 */
	  from += 1;
	  n_left_from -= 1;
	  n_processed++;
	  continue;
	case L2_PUNT_API_ACTION_DROP:
	  /*
	   * 丢弃（超限/显式 DROP）：直接释放 buffer，不回弧、不送
	   * error-drop（本节点为 feature 节点，槽 0 已被 feature 配置
	   * 占用，直接送 0 槽会进入错误的节点导致崩溃）。
	   * 在 error-drop 上计数由 vlib_node_increment_counter 完成。
	   */
	  vlib_node_increment_counter (vm, node->node_index,
				       L2_PUNT_ERROR_DROP, 1);
	  vlib_buffer_free_one (vm, bi0);
	  from += 1;
	  n_left_from -= 1;
	  n_processed++;
	  continue;
	case L2_PUNT_API_ACTION_FWD:
	default:
	  break;
	}

      /* 回弧：由弧尾继续（l2-input-feat-arc-end 或 arp-reply/arp-disabled）。 */
      vnet_feature_next (&next0, b0);

      if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE)
			 && (b0->flags & VLIB_BUFFER_IS_TRACED)))
	{
	  l2_punt_trace_t *t = vlib_add_trace (vm, node, b0, sizeof (*t));

	  t->sw_if_index = sw_if_index0;
	  t->cls = cls_itf;
	  t->action = action;
	  t->ethertype = ethertype;
	  t->next_index = next0;
	}

      /* 把原帧送回弧的下一个节点。 */
      vlib_set_next_frame_buffer (vm, node, next0, bi0);

      from += 1;
      n_left_from -= 1;
      n_processed++;
    }

  return n_processed;
}

VLIB_REGISTER_NODE (l2_punt_input_node) = {
  .name = "l2-punt-input",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = L2_PUNT_N_ERROR,
  .error_strings = l2_punt_error_strings,
  .format_trace = format_l2_punt_trace,
  /*
   * feature 节点：只有 DROP 一个本地 next（与 ACL 的写法一致）。
   * 回弧索引由 vnet_feature_next 给出，不需要在这里声明。
   */
  .n_next_nodes = L2_PUNT_N_NEXT,
  .next_nodes =
  {
    [L2_PUNT_NEXT_DROP] = "error-drop",
  },
};

/*
 * 挂到 l2-input-nonip 弧。
 */
/*
 * 初始化：把 "l2-punt-tx" 加入本节点的 next 向量，并缓存索引。
 *
 * 为什么在 init 里做：feature 节点不能预先把 TX 写进 next_nodes
 * （那会与弧注入的回弧索引冲突），只能用 vlib_node_add_named_next
 * 在运行期追加。
 */
static clib_error_t *
l2_punt_node_init (vlib_main_t * vm)
{
  l2_punt_main_t *pm = &l2_punt_main;
  vlib_node_t *n = vlib_get_node_by_name (vm, (u8 *) "l2-punt-input");

  if (!n)
    return clib_error_return (0, "l2-punt-input node not found");

  pm->tx_node_index = vlib_node_add_named_next (vm, n->index, "l2-punt-tx");
  pm->tx_next_index = pm->tx_node_index;

  return 0;
}

VLIB_INIT_FUNCTION (l2_punt_node_init);

VNET_FEATURE_INIT (l2_punt_nonip, static) = {
  .arc_name = "l2-input-nonip",
  .node_name = "l2-punt-input",
  .runs_before = VNET_FEATURES ("l2-input-feat-arc-end"),
};

/*
 * 三层口 / SVI(BVI) 的 ARP：挂到 VPP "arp" feature 弧，在 arp-input 之后、
 * arp-reply/arp-disabled 之前执行。
 *
 * 与 l2-input-nonip 弧复用同一个节点函数；节点内按 current 与 l2_hdr_offset
 * 的关系判断是否来自 arp 弧（current 在 ARP 头，需回退 14 字节到以太网头）。
 * 是否启用该 feature 由 l2_punt_update_itf_features() 按 per-port ARP 规则
 * 决定（arp 弧底噪低，只有显式配置 ARP 规则的接口才启用）。
 */
VNET_FEATURE_INIT (l2_punt_arp, static) = {
  .arc_name = "arp",
  .node_name = "l2-punt-input",
  .runs_before = VNET_FEATURES ("arp-reply", "arp-disabled"),
};

/*
 * fd.io coding-style-patch-verification: ON
 *
 * Local Variables:
 * eval: (c-set-style "gnu")
 * End:
 */
