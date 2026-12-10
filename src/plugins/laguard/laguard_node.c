/*
 * SPDX-License-Identifier: Apache-2.0
 * laguard_node.c - 数据面节点（L1 单包 + L2 分片）
 *
 * 6 个 feature 节点共用 laguard_inline()：
 *   laguard-ip4 / laguard-ip4-mcast / laguard-ip4-local
 *   laguard-ip6 / laguard-ip6-mcast / laguard-ip6-local
 *
 * 关键点（01-方案设计-v4.3.md）：
 *   - 接口 enabled_bitmap == 0 时立即放行（零开销）；
 *   - 计数在 laguard_attack_hit() 内（含 actions=NONE，N5）；
 *   - COPY_TO_CPU 后用 hit() 改写后的 bi 与重取的 b（R2）；
 *   - 入队统一 to_next[] = bi（R2）。
 */
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/ip/icmp46_packet.h>
#include <vnet/udp/udp_packet.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/feature/feature.h>
#include <laguard/laguard.h>

/* 节点 next 布局：0 = 正常放行，1 = error-drop */
#define LAGUARD_INPUT_NEXT_NORMAL 0
#define LAGUARD_INPUT_NEXT_DROP	  1

typedef struct
{
  u8 attack;
  u8 action;
  u8 af;
  u8 is_frag;
  u32 range_first;
  u32 range_last;
  u16 n_ranges;
  u16 blocked;
} laguard_trace_t;

static u8 *
format_laguard_trace (u8 *s, va_list *va)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*va, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*va, vlib_node_t *);
  laguard_trace_t *t = va_arg (*va, laguard_trace_t *);

  if (t->attack >= LAGUARD_ATTACK_NONE)
    return format (s, "pass (af=%u)", t->af);
  return format (s, "attack=%s af=%u action=0x%x frag=%u "
		 "range=[%u,%u] n=%u blocked=%u",
		 laguard_attack_names[t->attack], t->af, t->action, t->is_frag,
		 t->range_first, t->range_last, t->n_ranges, t->blocked);
}

char **laguard_attack_names;

void
laguard_attack_names_init (void)
{
  if (laguard_attack_names)
    return;
  vec_validate (laguard_attack_names, LAGUARD_ATTACK_NONE);
#define _(sym, str) laguard_attack_names[LAGUARD_ATTACK_##sym] = (char *) (str);
  foreach_laguard_attack
#undef _
}

/* ---------------- 判定辅助 ---------------- */

/* dst 是否是入接口某个已配置子网的广播地址（A09 / A11）。 */
always_inline int
laguard_is_subnet_broadcast4 (u32 sw_if_index, ip4_address_t *dst)
{
  laguard_main_t *lm = &laguard_main;
  int i;

  if (sw_if_index >= vec_len (lm->ip4_subnets))
    return 0;
  for (i = 0; i < vec_len (lm->ip4_subnets[sw_if_index]); i++)
    {
      ip4_address_t *a = &lm->ip4_subnets[sw_if_index][i].addr;
      u32 len = lm->ip4_subnets[sw_if_index][i].len;
      u32 host = clib_net_to_host_u32 (a->as_u32);
      u32 mask = len ? ~0u << (32 - len) : 0;
      u32 bc = clib_host_to_net_u32 (host | ~mask);

      if (len < 31 && dst->as_u32 == bc)
	return 1;
    }
  return 0;
}

always_inline int
laguard_is_ff02_all_hosts (ip6_address_t *dst)
{
  return (dst->as_u32[0] == clib_host_to_net_u32 (0xff020000)
	  && dst->as_u32[1] == 0 && dst->as_u32[2] == 0
	  && dst->as_u32[3] == clib_host_to_net_u32 (1));
}

always_inline int
laguard_is_fraggle_port (laguard_snapshot_t *s, u16 port)
{
  u32 i;
  for (i = 0; i < s->g.n_fraggle_ports; i++)
    if (s->g.fraggle_ports[i] == port)
      return 1;
  return 0;
}

/* 解析 v6 分片头；成功返回 0，并填充 off/more/len/id。 */
always_inline int
laguard_ip6_frag_parse (vlib_main_t *vm, vlib_buffer_t *b, ip6_header_t *ip6,
			u32 *off, int *more, u32 *flen, u32 *frag_id,
			u8 *rsv)
{
  ip6_ext_hdr_chain_t chain;
  int res = ip6_ext_header_walk (b, ip6, IP_PROTOCOL_IPV6_FRAGMENTATION,
				 &chain);
  ip6_frag_hdr_t *fh;
  u32 hdr_off, hlen;

  if (res < 0 || chain.eh[res].protocol != IP_PROTOCOL_IPV6_FRAGMENTATION)
    return -1;

  hdr_off = chain.eh[res].offset;
  hlen = hdr_off + sizeof (*fh);
  if (hlen > b->current_length)
    return -1;

  fh = ip6_ext_next_header_offset (ip6, hdr_off);
  *off = ip6_frag_hdr_offset_bytes (fh);
  *more = ip6_frag_hdr_more (fh);
  *frag_id = clib_net_to_host_u32 (fh->identification);
  *rsv = fh->rsv;
  *flen = vlib_buffer_length_in_chain (vm, b) - hlen;
  return 0;
}

/* ---------------- 主流程 ---------------- */

always_inline u32
laguard_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame,
		int is_v4, int from_l2, u32 next_normal)
{
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;
  laguard_snapshot_t *s = __atomic_load_n (&laguard_main.cur, __ATOMIC_ACQUIRE);
  laguard_per_thread_t *pt = &laguard_main.per_thread[vm->thread_index];
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 bis[VLIB_FRAME_SIZE], *bi;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  int traced = (node->flags & VLIB_NODE_FLAG_TRACE) != 0;

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left > 0)
    {
      laguard_pkt_ctx_t ctx;
      laguard_if_cfg_t *ic;
      laguard_attack_t hit = LAGUARD_ATTACK_NONE;
      u32 sw_if_index, ihl = 0, pay_len = 0, frame_len;
      ip4_header_t *ip4 = NULL;
      ip6_header_t *ip6 = NULL;
      u8 prot = 0;
      int is_frag = 0, more = 0;
      u32 off = 0, flen = 0, frag_id = 0;
      u8 rsv = 0;
      u16 act = 0;
      u16 l2_adv = 0;		/* L2 入口前移的字节数，处理完必须还原 */

      bi = &bis[frame->n_vectors - n_left];
      *bi = from[frame->n_vectors - n_left];
      b[0] = vlib_get_buffer (vm, *bi);
      sw_if_index = vnet_buffer (b[0])->sw_if_index[VLIB_RX];

      if (sw_if_index >= vec_len (s->ifcfg)
	  || s->ifcfg[sw_if_index].enabled_bitmap == 0)
	goto pass;

      /*
       * L2 入口（l2-input-ip4 / l2-input-ip6 弧）：
       *
       * 这两条弧里报文**仍带以太网头**（VPP 尚未剥除），
       * L2 头长度（含 802.1Q / 802.1ad tag）由 ethernet-input 记录在
       * vnet_buffer(b)->l2.l2_len。
       *
       * 处理方式：前移定位 IP 头 -> 正常检测 -> 在 done 标签处还原，
       * 否则后续 l2-learn / l2-fwd 拿到的指针会错位。
       */
      if (from_l2)
	{
	  u16 l2len = vnet_buffer (b[0])->l2.l2_len;

	  if (l2len == 0 || l2len > b[0]->current_length)
	    goto pass;

	  vlib_buffer_advance (b[0], l2len);
	  l2_adv = l2len;
	}

      ic = &s->ifcfg[sw_if_index];
      frame_len = vlib_buffer_length_in_chain (vm, b[0]);

      clib_memset (&ctx, 0, sizeof (ctx));
      ctx.sw_if_index = sw_if_index;
      ctx.af = is_v4 ? AF_IP4 : AF_IP6;

      if (is_v4)
	{
	  ip4 = vlib_buffer_get_current (b[0]);
	  if (b[0]->current_length < sizeof (ip4_header_t))
	    goto pass;

	  ihl = ip4_header_bytes (ip4);
	  if (ihl < sizeof (ip4_header_t) || ihl > b[0]->current_length)
	    goto pass;
	  pay_len = clib_net_to_host_u16 (ip4->length);
	  if (pay_len < ihl)
	    goto pass;
	  pay_len -= ihl;

	  prot = ip4->protocol;
	  ctx.proto = prot;

	  /* 填写告警用源/目的地址（IPv4 只占前 4 字节，其余保持 0）。
	   * 必须在任何 goto actions 之前完成，否则命中点越靠前告警地址越可能为空。 */
	  clib_memcpy (ctx.src, &ip4->src_address, sizeof (ip4_address_t));
	  clib_memcpy (ctx.dst, &ip4->dst_address, sizeof (ip4_address_t));
	  ctx.has_addr = 1;

	  /* A01 Land：src == dst，且 dst 不在 0.0.0.0/8 */
	  if ((ic->enabled_bitmap & (1u << LAGUARD_ATTACK_LAND))
	      && ip4->src_address.as_u32 == ip4->dst_address.as_u32
	      && (clib_net_to_host_u32 (ip4->dst_address.as_u32) >> 24) != 0)
	    {
	      hit = LAGUARD_ATTACK_LAND;
	      goto actions;
	    }

	  /* A14 UDP 端口 0（先做，避免后续把 L4 头当有效） */
	  if ((prot == IP_PROTOCOL_UDP) && pay_len >= sizeof (udp_header_t))
	    {
	      udp_header_t *udp = (udp_header_t *) (((u8 *) ip4) + ihl);
	      ctx.has_l4 = 1;
	      ctx.l4_src = clib_net_to_host_u16 (udp->src_port);
	      ctx.l4_dst = clib_net_to_host_u16 (udp->dst_port);

	      if ((ic->enabled_bitmap & (1u << LAGUARD_ATTACK_UDP_PORT_ZERO))
		  && (ctx.l4_src == 0 || ctx.l4_dst == 0))
		{
		  hit = LAGUARD_ATTACK_UDP_PORT_ZERO;
		  goto actions;
		}

	      if ((ic->enabled_bitmap & (1u << LAGUARD_ATTACK_FRAGGLE_BROADCAST))
		  && laguard_is_fraggle_port (s, ctx.l4_dst)
		  && (laguard_is_subnet_broadcast4 (sw_if_index,
						    &ip4->dst_address)
		      || ip4->dst_address.as_u32 == 0xffffffff))
		{
		  hit = LAGUARD_ATTACK_FRAGGLE_BROADCAST;
		  goto actions;
		}
	    }
	  else if ((prot == IP_PROTOCOL_TCP)
		   && pay_len >= sizeof (tcp_header_t))
	    {
	      tcp_header_t *tcp = (tcp_header_t *) (((u8 *) ip4) + ihl);
	      ctx.has_l4 = 1;
	      ctx.l4_src = clib_net_to_host_u16 (tcp->src_port);
	      ctx.l4_dst = clib_net_to_host_u16 (tcp->dst_port);
	    }

	  /* A10 SMURF_255：发往 255.255.255.255（放行 DHCP 67/68） */
	  if ((ic->enabled_bitmap & (1u << LAGUARD_ATTACK_SMURF_255))
	      && ip4->dst_address.as_u32 == 0xffffffff)
	    {
	      int dhcp = (prot == IP_PROTOCOL_UDP) && ctx.has_l4
		&& (ctx.l4_src == 67 || ctx.l4_src == 68
		    || ctx.l4_dst == 67 || ctx.l4_dst == 68);
	      if (!dhcp)
		{
		  hit = LAGUARD_ATTACK_SMURF_255;
		  goto actions;
		}
	    }

	  /* A09 SMURF_BROADCAST：ICMP echo 送子网广播 */
	  if ((ic->enabled_bitmap & (1u << LAGUARD_ATTACK_SMURF_BROADCAST))
	      && (prot == IP_PROTOCOL_ICMP) && pay_len >= sizeof (icmp46_header_t))
	    {
	      icmp46_header_t *icmp = (icmp46_header_t *) (((u8 *) ip4) + ihl);
	      if (icmp->type == ICMP4_echo_request
		  && laguard_is_subnet_broadcast4 (sw_if_index,
						   &ip4->dst_address))
		{
		  hit = LAGUARD_ATTACK_SMURF_BROADCAST;
		  goto actions;
		}
	    }

	  /* A07 OVERSIZE（v4：IP 头声明的总长超过 mtu_limit） */
	  if ((ic->enabled_bitmap & (1u << LAGUARD_ATTACK_OVERSIZE))
	      && clib_net_to_host_u16 (ip4->length) > s->g.mtu_limit)
	    {
	      hit = LAGUARD_ATTACK_OVERSIZE;
	      goto actions;
	    }

	  /* A08 TRAILING_BYTES：链长大于 IP 声明长度（非分片） */
	  off = ip4_get_fragment_offset_bytes (ip4);
	  more = !!ip4_get_fragment_more (ip4);
	  if (off || more)
	    {
	      is_frag = 1;
	      flen = pay_len;
	      frag_id = clib_net_to_host_u16 (ip4->fragment_id);
	    }
	  else if ((ic->enabled_bitmap & (1u << LAGUARD_ATTACK_TRAILING_BYTES))
		   && frame_len > clib_net_to_host_u16 (ip4->length))
	    {
	      hit = LAGUARD_ATTACK_TRAILING_BYTES;
	      goto actions;
	    }
	}
      else
	{
	  ip6 = vlib_buffer_get_current (b[0]);
	  if (b[0]->current_length < sizeof (ip6_header_t))
	    goto pass;

	  pay_len = clib_net_to_host_u16 (ip6->payload_length);
	  prot = ip6->protocol;
	  ctx.proto = prot;

	  /* 填写告警用源/目的地址（IPv6 16 字节）。 */
	  clib_memcpy (ctx.src, &ip6->src_address, sizeof (ip6_address_t));
	  clib_memcpy (ctx.dst, &ip6->dst_address, sizeof (ip6_address_t));
	  ctx.has_addr = 1;

	  /* A02 Land v6 */
	  if ((ic->enabled_bitmap & (1u << LAGUARD_ATTACK_LAND_V6))
	      && ip6_address_is_equal (&ip6->src_address, &ip6->dst_address))
	    {
	      hit = LAGUARD_ATTACK_LAND_V6;
	      goto actions;
	    }

	  /* A06 Jumbo：payload_length == 0 */
	  if ((ic->enabled_bitmap & (1u << LAGUARD_ATTACK_JUMBO_OPTION))
	      && pay_len == 0)
	    {
	      hit = LAGUARD_ATTACK_JUMBO_OPTION;
	      goto actions;
	    }

	  /* A13 SMURF_ECHO6：ICMPv6 echo 送 ff02::1 */
	  if ((ic->enabled_bitmap & (1u << LAGUARD_ATTACK_SMURF_ECHO6))
	      && prot == IP_PROTOCOL_ICMP6
	      && laguard_is_ff02_all_hosts (&ip6->dst_address))
	    {
	      hit = LAGUARD_ATTACK_SMURF_ECHO6;
	      goto actions;
	    }

	  /* A07 OVERSIZE（v6） */
	  if ((ic->enabled_bitmap & (1u << LAGUARD_ATTACK_OVERSIZE))
	      && pay_len + (u32) sizeof (ip6_header_t) > s->g.mtu_limit)
	    {
	      hit = LAGUARD_ATTACK_OVERSIZE;
	      goto actions;
	    }

	  /* 分片解析 + A23 保留位 */
	  if (laguard_ip6_frag_parse (vm, b[0], ip6, &off, &more, &flen,
				      &frag_id, &rsv) == 0)
	    {
	      is_frag = 1;
	      if ((ic->enabled_bitmap & (1u << LAGUARD_ATTACK_FRAG_HDR_RSV))
		  && rsv != 0)
		{
		  hit = LAGUARD_ATTACK_FRAG_HDR_RSV;
		  goto actions;
		}
	    }

	  /* A12 Fraggle mcast（UDP 放大端口送到组播） */
	  if (!is_frag && prot == IP_PROTOCOL_UDP
	      && pay_len >= sizeof (udp_header_t))
	    {
	      udp_header_t *udp =
		(udp_header_t *) (((u8 *) ip6) + sizeof (ip6_header_t));
	      ctx.has_l4 = 1;
	      ctx.l4_src = clib_net_to_host_u16 (udp->src_port);
	      ctx.l4_dst = clib_net_to_host_u16 (udp->dst_port);

	      if ((ic->enabled_bitmap & (1u << LAGUARD_ATTACK_UDP_PORT_ZERO))
		  && (ctx.l4_src == 0 || ctx.l4_dst == 0))
		{
		  hit = LAGUARD_ATTACK_UDP_PORT_ZERO;
		  goto actions;
		}
	      if ((ic->enabled_bitmap & (1u << LAGUARD_ATTACK_FRAGGLE_MCAST))
		  && laguard_is_fraggle_port (s, ctx.l4_dst)
		  && ip6_address_is_multicast (&ip6->dst_address))
		{
		  hit = LAGUARD_ATTACK_FRAGGLE_MCAST;
		  goto actions;
		}
	    }
	  else if (!is_frag && prot == IP_PROTOCOL_TCP
		   && pay_len >= sizeof (tcp_header_t))
	    {
	      tcp_header_t *tcp =
		(tcp_header_t *) (((u8 *) ip6) + sizeof (ip6_header_t));
	      ctx.has_l4 = 1;
	      ctx.l4_src = clib_net_to_host_u16 (tcp->src_port);
	      ctx.l4_dst = clib_net_to_host_u16 (tcp->dst_port);
	    }
	}

      /* A03 LAND_PORT：L4 端口相等且地址不等 */
      if (!is_frag && ctx.has_l4 && ctx.l4_src == ctx.l4_dst)
	{
	  int same_addr = is_v4 ?
	    (ip4->src_address.as_u32 == ip4->dst_address.as_u32) :
	    ip6_address_is_equal (&ip6->src_address, &ip6->dst_address);
	  if (!same_addr
	      && (ic->enabled_bitmap & (1u << LAGUARD_ATTACK_LAND_PORT)))
	    {
	      hit = LAGUARD_ATTACK_LAND_PORT;
	      goto actions;
	    }
	}

      /* L2 分片跟踪 */
      if (is_frag)
	{
	  laguard_group_key_t key;
	  int fr;

	  clib_memset (&key, 0, sizeof (key));
	  if (is_v4)
	    {
	      clib_memcpy (&key.src, &ip4->src_address, 4);
	      clib_memcpy (&key.dst, &ip4->dst_address, 4);
	    }
	  else
	    {
	      key.src = ip6->src_address;
	      key.dst = ip6->dst_address;
	    }
	  key.frag_id = frag_id;
	  key.proto = prot;
	  key.af = is_v4 ? AF_IP4 : AF_IP6;
	  /* 注意：在 ip4-input 之后特征弧起点，ip.fib_index 尚未由 lookup 设置，
	   * 可能是上次残留值，导致同一报文的两个分片算出不同的 fib_index，
	   * 从而分到两个组里（Teardrop 漏检）。
	   * 一期只支持默认表（全局 VRF），因此不把 fib_index 放进 key。 */
	  key.fib_index = 0;

	  fr = laguard_frag_track (vm, pt, &key, off, flen, more, &hit);
	  if (fr)			/* -1：组资源不足，直接放行 */
	    goto pass;
	  if (hit != LAGUARD_ATTACK_NONE)
	    goto actions;
	}

    pass:
      next[0] = (u16) next_normal;
      goto done;

    actions:
      act = ic->cfg[hit].actions;
      (void) laguard_attack_hit (vm, node, bi, &ctx, hit, act);
      /* laguard_attack_hit 返回 NORMAL/DROP/PUNT；DROP 用 error-drop，PUNT 由
       * punt-dispatch 接管（forward_to_cpu 已在 hit() 内把包入队 punt）。 */
      if (act & LAGUARD_ACTION_DROP)
	next[0] = (u16) LAGUARD_INPUT_NEXT_DROP;
      else
	next[0] = (u16) next_normal;

      b[0] = vlib_get_buffer (vm, *bi);

      if (traced)
	{
	  laguard_trace_t *t = vlib_add_trace (vm, node, b[0], sizeof (*t));
	  t->attack = hit;
	  t->action = act;
	  t->af = ctx.af;
	  t->is_frag = is_frag;
	  t->range_first = off;
	  t->range_last = off ? off + flen - 1 : 0;
	}

    done:
      /* 还原 L2 入口的前移，保证后续节点拿到原始以太网帧。 */
      if (l2_adv)
	{
	  b[0]->current_data -= l2_adv;
	  b[0]->current_length += l2_adv;
	}
      from++;
      next++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from - frame->n_vectors, nexts,
			       frame->n_vectors);
  return frame->n_vectors;
}

/* ---------------- 6 个节点 ---------------- */

VLIB_NODE_FN (laguard_ip4_node) (vlib_main_t *vm, vlib_node_runtime_t *node,
				 vlib_frame_t *frame)
{
  return laguard_inline (vm, node, frame, 1, 0, LAGUARD_INPUT_NEXT_NORMAL);
}

VLIB_NODE_FN (laguard_ip4_mcast_node) (vlib_main_t *vm,
				       vlib_node_runtime_t *node,
				       vlib_frame_t *frame)
{
  return laguard_inline (vm, node, frame, 1, 0, LAGUARD_INPUT_NEXT_NORMAL);
}

VLIB_NODE_FN (laguard_ip4_local_node) (vlib_main_t *vm,
				       vlib_node_runtime_t *node,
				       vlib_frame_t *frame)
{
  return laguard_inline (vm, node, frame, 1, 0, LAGUARD_INPUT_NEXT_NORMAL);
}

VLIB_NODE_FN (laguard_ip6_node) (vlib_main_t *vm, vlib_node_runtime_t *node,
				 vlib_frame_t *frame)
{
  return laguard_inline (vm, node, frame, 0, 0, LAGUARD_INPUT_NEXT_NORMAL);
}

VLIB_NODE_FN (laguard_ip6_mcast_node) (vlib_main_t *vm,
				       vlib_node_runtime_t *node,
				       vlib_frame_t *frame)
{
  return laguard_inline (vm, node, frame, 0, 0, LAGUARD_INPUT_NEXT_NORMAL);
}

VLIB_NODE_FN (laguard_ip6_local_node) (vlib_main_t *vm,
				       vlib_node_runtime_t *node,
				       vlib_frame_t *frame)
{
  return laguard_inline (vm, node, frame, 0, 0, LAGUARD_INPUT_NEXT_NORMAL);
}

/*
 * L2 桥接入口节点。
 *
 * 挂在 l2-input-ip4 / l2-input-ip6 弧上，报文带以太网头，
 * 需要按 vnet_buffer->l2.l2_len 定位 IP 头（由 laguard_inline 处理）。
 *
 * 为什么这样不会与 L3 重复检测：
 *   ethernet-input 在 L2 与 L3 之间互斥选择——目的 MAC 是本机走 L3，
 *   否则进 BD 走 L2。一个报文只会经过其中一条路径。
 */
VLIB_NODE_FN (laguard_l2_ip4_node) (vlib_main_t *vm,
				    vlib_node_runtime_t *node,
				    vlib_frame_t *frame)
{
  return laguard_inline (vm, node, frame, 1, 1, LAGUARD_INPUT_NEXT_NORMAL);
}

VLIB_NODE_FN (laguard_l2_ip6_node) (vlib_main_t *vm,
				    vlib_node_runtime_t *node,
				    vlib_frame_t *frame)
{
  return laguard_inline (vm, node, frame, 0, 1, LAGUARD_INPUT_NEXT_NORMAL);
}

static char *laguard_error_strings[] = {
#define _(sym, str) str,
  foreach_laguard_error
#undef _
};

#define LAGUARD_REGISTER(sym, drop_node, next_name)                            \
  VLIB_REGISTER_NODE (laguard_##sym##_node) = {                                \
    .name = "laguard-" #sym,                                                  \
    .vector_size = sizeof (u32),                                              \
    .format_trace = format_laguard_trace,                                      \
    .n_errors = LAGUARD_ERROR_MAX,                                             \
    .error_strings = laguard_error_strings,                                    \
    .n_next_nodes = 2,                                                         \
    .next_nodes = {                                                            \
      [LAGUARD_INPUT_NEXT_NORMAL] = next_name,                                 \
      [LAGUARD_INPUT_NEXT_DROP] = drop_node,                                   \
    },                                                                         \
  };

LAGUARD_REGISTER (ip4, "ip4-drop", "ip4-lookup")
LAGUARD_REGISTER (ip4_mcast, "ip4-drop", "ip4-mfib-forward-lookup")
LAGUARD_REGISTER (ip4_local, "ip4-drop", "ip4-local-end-of-arc")
LAGUARD_REGISTER (ip6, "ip6-drop", "ip6-lookup")
LAGUARD_REGISTER (ip6_mcast, "ip6-drop", "ip6-mfib-forward-lookup")
LAGUARD_REGISTER (ip6_local, "ip6-drop", "ip6-local-end-of-arc")

/*
 * L2 节点放行后回到 L2 输入弧的结束节点，保持原有 L2 处理顺序
 * （l2-learn / l2-fwd 在结束节点之后执行）。
 */
LAGUARD_REGISTER (l2_ip4, "error-drop", "l2-input-feat-arc-end")
LAGUARD_REGISTER (l2_ip6, "error-drop", "l2-input-feat-arc-end")
