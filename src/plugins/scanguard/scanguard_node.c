/*
 * SPDX-License-Identifier: Apache-2.0
 * scanguard_node.c - 数据面节点 scanguard-ip4（scanguard/01 §4.1、§3.1、§3.3）。
 *
 * 每包：
 *   1. allow 标记（SG_BUF_ALLOW）：跳过统计与动作；detected 标记（SG_BUF_DETECTED）：跳过计数；
 *   2. 配置了 DROP 且 sgcore 可用：持久裁决命中则丢弃（计 matched、dropped）；
 *   3. 每个启用的类：报文过滤 → 分组计数 → 阈值判断；
 *   4. 首次触发（transition）：ALERT 入告警环；DROP/BLOCK 向 sgcore 提交请求；
 *      已触发分组的后续报文：DROP/BLOCK 丢弃，COPY_COUNT 计数放行。
 */
#include <scanguard/scanguard.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/udp/udp_packet.h>
#include <vnet/ip/ip4_packet.h>

#define foreach_scanguard_next _ (DROP, "error-drop")

typedef enum
{
#define _(sym, str) SCANGUARD_NEXT_##sym,
  foreach_scanguard_next
#undef _
    SCANGUARD_N_NEXT,
} scanguard_next_t;

static char *scanguard_error_strings[] = {
#define _(sym, str) str,
  foreach_scanguard_error
#undef _
};

/* 报文过滤（01 §3.1）。成功返回 1，并给出 gdst（分组目的）与 elem（元素值）。 */
static inline u8
sg_classify (const ip4_header_t *ip, u8 cls, u32 *gdst, u32 *elem)
{
  u32 dst = ip->dst_address.as_u32;	/* 网络序原始值 */
  u32 dst_h = clib_net_to_host_u32 (dst);
  u32 ihl = (ip->ip_version_and_header_length & 0xf) * 4;
  const u8 *l4 = (const u8 *) ip + ihl;
  u16 dport;

  /* 非首分片没有 L4 信息 */
  if (clib_net_to_host_u16 (ip->flags_and_fragment_offset) & 0x1fff)
    return 0;
  /* 组播 224.0.0.0/4 与广播 255.255.255.255 不统计 */
  if ((dst_h & 0xf0000000) == 0xe0000000 || dst_h == 0xffffffff)
    return 0;

  switch (ip->protocol)
    {
    case IP_PROTOCOL_TCP:
      {
	const tcp_header_t *tcp = (const tcp_header_t *) l4;

	if ((tcp->flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) != TCP_FLAG_SYN)
	  return 0;
	dport = clib_net_to_host_u16 (tcp->dst_port);
	break;
      }
    case IP_PROTOCOL_UDP:
      {
	const udp_header_t *udp = (const udp_header_t *) l4;

	dport = clib_net_to_host_u16 (udp->dst_port);
	break;
      }
    case IP_PROTOCOL_ICMP:
      if (cls != SG_CLS_IP_SWEEP || l4[0] != 8 /* echo request */)
	return 0;
      dport = 0;
      break;
    default:
      return 0;
    }

  if (cls == SG_CLS_IP_SWEEP)
    {
      *gdst = 0;
      *elem = dst;
    }
  else
    {
      *gdst = dst;
      *elem = dport;
    }
  return 1;
}

static inline uword
scanguard_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
		  vlib_frame_t *frame)
{
  scanguard_main_t *sm = &scanguard_main;
  sg_thread_t *t = &sm->th[vm->thread_index];
  u32 n_left_from, *from, *to_next, next_index;
  f64 now = vlib_time_now (vm);
  u8 sgc_ok = __atomic_load_n (&sm->sgcore_ok, __ATOMIC_ACQUIRE);
  u64 now_us = (u64) (now * 1e6);

  if (now - t->last_sweep >= 1.0)
    {
      sg_det_sweep (t, now);
      t->last_sweep = now;
    }

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;
  next_index = node->cached_next_index;

  while (n_left_from > 0)
    {
      u32 n_left_to_next;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  u32 bi0, next0 = 0, ifx;
	  vlib_buffer_t *b0;
	  ip4_header_t *ip0;
	  u32 src0, dst0;
	  u8 drop = 0, cls;

	  bi0 = from[0];
	  to_next[0] = bi0;
	  from += 1;
	  to_next += 1;
	  n_left_from -= 1;
	  n_left_to_next -= 1;

	  b0 = vlib_get_buffer (vm, bi0);
	  ip0 = vlib_buffer_get_current (b0);
	  ifx = vnet_buffer (b0)->sw_if_index[VLIB_RX];
	  src0 = ip0->src_address.as_u32;
	  dst0 = ip0->dst_address.as_u32;

	  if (ifx < SG_IF_MAX && sm->n_enabled[ifx])
	    {
	      if (b0->flags & SG_BUF_ALLOW)
		{
		  for (cls = 0; cls < SG_CLS_MAX; cls++)
		    if (sm->cfg[ifx][cls].enabled)
		      t->cnt[ifx][cls].skipped_allow++;
		}
	      else if (b0->flags & SG_BUF_DETECTED)
		{
		  for (cls = 0; cls < SG_CLS_MAX; cls++)
		    if (sm->cfg[ifx][cls].enabled)
		      t->cnt[ifx][cls].skipped_detected++;
		}
	      else
		{
		  for (cls = 0; cls < SG_CLS_MAX; cls++)
		    {
		      const sg_attack_cfg_t *c = &sm->cfg[ifx][cls];
		      sg_cnt_t *cnt = &t->cnt[ifx][cls];
		      u32 gdst = 0, elem = 0;
		      u8 tr = 0, eff, bs = 0, m;
		      u64 k0, k1;

		      if (!__atomic_load_n (&c->enabled, __ATOMIC_ACQUIRE))
			continue;

		      /* 持久 DROP 裁决（scanguard/01 §4.1 b） */
		      if (sgc_ok && (c->actions & SG_ACT_DROP) &&
			  sm->sgc_verdict_hit (ifx, cls, src0,
					       cls == SG_CLS_PORT_SCAN ? dst0 : 0))
			{
			  cnt->matched++;
			  cnt->dropped++;
			  drop = 1;
			  continue;
			}

		      if (!sg_classify (ip0, cls, &gdst, &elem))
			continue;
		      m = sg_detect (t, ifx, cls, c, src0, gdst, elem, now, &tr);
		      if (tr)
			__atomic_store_n (&scanguard_main.last_trig_ms[ifx][cls],
					  (u64) (now * 1000.0), __ATOMIC_RELAXED);
		      if (!m)
			{
			  /* 本 worker 未触发：查全局触发表（跨 worker 聚合结果，scanguard/01 §4.3） */
			  sg_gkeys (&k0, &k1, ifx, src0, gdst, cls);
			  if (sg_gtrig_hit (k0, k1, now_us))
			    {
			      m = 1;
			      cnt->matched++;
			    }
			}
		      if (!m)
			continue;

		      eff = sg_effective_actions (c->actions, &bs);
		      if (eff & (SG_ACT_DROP | SG_ACT_BLOCK))
			{
			  cnt->dropped++;
			  drop = 1;
			}
		      else if (eff & SG_ACT_COPY)
			cnt->copied++;
		    }
		}
	    }

	  if (drop)
	    {
	      b0->error = node->errors[SCANGUARD_ERROR_DROP];
	      next0 = SCANGUARD_NEXT_DROP;
	    }
	  else
	    vnet_feature_next (&next0, b0);

	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0, next0);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  return frame->n_vectors;
}

VLIB_NODE_FN (scanguard_ip4_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return scanguard_inline (vm, node, frame);
}

VLIB_REGISTER_NODE (scanguard_ip4_node) = {
  .name = "scanguard-ip4",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = SCANGUARD_N_ERROR,
  .error_strings = scanguard_error_strings,
  .n_next_nodes = SCANGUARD_N_NEXT,
  .next_nodes = {
    [SCANGUARD_NEXT_DROP] = "error-drop",
  },
};
