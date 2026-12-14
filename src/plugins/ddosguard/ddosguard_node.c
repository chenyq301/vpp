/* SPDX-License-Identifier: Apache-2.0
 * ddosguard_node.c - 快路径：sketch 更新、规则/封禁查表、动作执行
 *
 * 整改版：
 *   - 单缓冲 10 桶 sketch（u32），worker 写当前桶、process 读上一桶；
 *   - sketch key 混入检测点 ID，避免协议互相覆盖；
 *   - 所有计数 per-worker；
 *   - enforce 在动作执行处二次门控；
 *   - UDP 端口读取前做长度校验；
 *   - 继续转发的报文打 scanguard 跳过标记。
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/tcp/tcp_packet.h>
#include <vlibmemory/api.h>
#include <ddosguard/ddosguard.h>

always_inline u64
ddosguard_hash64 (u64 x)
{
  x ^= x >> 33;
  x *= 0xff51afd7ed558ccdULL;
  x ^= x >> 33;
  x *= 0xc4ceb9fe1a85ec53ULL;
  x ^= x >> 33;
  return x;
}

always_inline u64
ddosguard_key_hash (const ddosguard_key_t *k)
{
  u64 h = ddosguard_hash64 (k->fib_index + 1);
  u32 i;
  for (i = 0; i < 16; i++)
    h = ddosguard_hash64 (h ^ k->addr[i]);
  return ddosguard_hash64 (h ^ (k->af << 8) ^ k->plen);
}

always_inline void
sketch_inc (u32 *sk, u64 h, u8 bucket, u64 *sat)
{
  u32 r, col, idx;
  for (r = 0; r < DDOSGUARD_SKETCH_ROWS; r++)
    {
      col = (h >> (r * 13)) & (DDOSGUARD_SKETCH_COLS - 1);
      idx = DDOSGUARD_SKETCH_IDX (r, col, bucket);
      if (PREDICT_FALSE (sk[idx] == DDOSGUARD_SKETCH_MAX))
	{
	  (*sat)++;
	  continue;
	}
      sk[idx]++;
    }
}

/* 采样：1/64，写入每 worker 环形缓冲 */
#define DDOSGUARD_SAMPLE_RING 256
always_inline void
sample_add (ddosguard_main_t *dm, u32 thread_index,
	    const ddosguard_key_t *vk, const ddosguard_key_t *sk,
	    u32 sw_if, u8 proto, u16 dport)
{
  ddosguard_sample_t *ring;
  u32 idx;

  if ((sk->addr[0] & 0x3f) != 0)
    return;
  if (PREDICT_FALSE (vec_len (dm->sample_rings) <= thread_index))
    vec_validate (dm->sample_rings, thread_index + 1);
  if (PREDICT_FALSE (dm->sample_rings[thread_index] == 0))
    vec_validate (dm->sample_rings[thread_index], DDOSGUARD_SAMPLE_RING - 1);
  ring = dm->sample_rings[thread_index];
  idx = (u32) unix_time_now () & (DDOSGUARD_SAMPLE_RING - 1);
  ring[idx].sw_if_index = sw_if;
  ring[idx].fib_index = vk->fib_index;
  ring[idx].af = vk->af;
  ring[idx].proto = proto;
  ring[idx].dport = dport;
  clib_memcpy_fast (ring[idx].victim, vk->addr, 16);
  clib_memcpy_fast (ring[idx].src, sk->addr, 16);
}

/* 按协议/标志归类到检测点 */
always_inline u8
classify_attack (int is_ip6, void *l3, u8 proto, u16 sport, u16 dport)
{
  if (proto == 1 || proto == 58)
    return DDOSGUARD_ATTACK_ICMP_FLOOD_DST;
  if (proto == IP_PROTOCOL_UDP)
    {
      if (sport == 53 || sport == 123 || sport == 1900 || sport == 69)
	return DDOSGUARD_ATTACK_AMPLIFY_RESP_FLOOD;
      return DDOSGUARD_ATTACK_UDP_FLOOD_DST;
    }
  if (proto == IP_PROTOCOL_TCP && l3)
    {
      tcp_header_t *tcp;
      if (is_ip6)
	tcp = (tcp_header_t *) ((u8 *) l3 + sizeof (ip6_header_t));
      else
	tcp = (tcp_header_t *) ((u8 *) l3 + ip4_header_bytes ((ip4_header_t *) l3));
      if (tcp_syn (tcp) && !tcp_ack (tcp))
	return DDOSGUARD_ATTACK_SYN_FLOOD_DST;
      return DDOSGUARD_ATTACK_TCP_FLAGS_FLOOD_DST;
    }
  return DDOSGUARD_ATTACK_MIXED_FLOOD_DST;
}

static uword
ddosguard_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
		  vlib_frame_t *frame, int is_ip6, uword next_normal)
{
  ddosguard_main_t *dm = &ddosguard_main;
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left_from = frame->n_vectors;
  u32 next_index = node->cached_next_index;
  u32 thread_index = vm->thread_index;
  ddosguard_snapshot_t *snap;
  ddosguard_per_thread_t *pt;
  u8 bucket;

  snap = __atomic_load_n (&dm->cur, __ATOMIC_ACQUIRE);
  pt = vec_elt_at_index (dm->per_thread, thread_index);
  bucket = __atomic_load_n (&dm->bucket, __ATOMIC_RELAXED);

  while (n_left_from > 0)
    {
      u32 n_left_to_next, *to_next, bi0;
      vlib_buffer_t *b0;
      ip4_header_t *ip4 = 0;
      ip6_header_t *ip6 = 0;
      ddosguard_key_t vk, sk;
      ddosguard_rule_key_t rk;
      clib_bihash_kv_24_8_t bkv;
      clib_bihash_kv_40_8_t rkv;
      u32 next0 = next_normal, sw_if;
      u8 proto, attack, actions = DDOSGUARD_ACTION_NONE;
      u16 sport = 0, dport = 0;
      u64 vh, sh;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);
      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  bi0 = from[0];
	  to_next[0] = bi0;
	  from++;
	  to_next++;
	  n_left_from--;
	  n_left_to_next--;
	  b0 = vlib_get_buffer (vm, bi0);
	  sw_if = vnet_buffer (b0)->sw_if_index[VLIB_RX];

	  if (PREDICT_FALSE (sw_if >= 256 || !snap->if_enabled[sw_if]))
	    goto enqueue;

	  if (is_ip6)
	    {
	      ip6 = vlib_buffer_get_current (b0);
	      proto = ip6->protocol;
	      ddosguard_key_set (&vk, vnet_buffer (b0)->ip.fib_index, 6, 128,
				 (u8 *) &ip6->dst_address);
	      ddosguard_key_set (&sk, vnet_buffer (b0)->ip.fib_index, 6, 128,
				 (u8 *) &ip6->src_address);
	    }
	  else
	    {
	      ip4 = vlib_buffer_get_current (b0);
	      proto = ip4->protocol;
	      ddosguard_key_set (&vk, vnet_buffer (b0)->ip.fib_index, 4, 32,
				 (u8 *) &ip4->dst_address);
	      ddosguard_key_set (&sk, vnet_buffer (b0)->ip.fib_index, 4, 32,
				 (u8 *) &ip4->src_address);
	    }

	  /* UDP 端口读取前校验报文长度与 next-header，避免越界 */
	  if (proto == IP_PROTOCOL_UDP)
	    {
	      u32 off = is_ip6 ? sizeof (ip6_header_t) : ip4_header_bytes (ip4);
	      u32 chain_len = vlib_buffer_length_in_chain (vm, b0);
	      if (chain_len >= off + sizeof (udp_header_t))
		{
		  udp_header_t *udp = (udp_header_t *)
		    (vlib_buffer_get_current (b0) + off);
		  sport = udp->src_port;
		  dport = udp->dst_port;
		}
	      else
		{
		  sport = dport = 0;
		}
	    }

	  attack = classify_attack (is_ip6, is_ip6 ? (void *) ip6 : (void *) ip4,
				    proto, sport, dport);
	  pt->hits[attack]++;

	  /* sketch 先更新，反映到达率，不受 DROP/LIMIT 影响 */
	  vh = ddosguard_mix_hash (ddosguard_key_hash (&vk), attack);
	  sh = ddosguard_mix_hash (ddosguard_key_hash (&sk), attack);
	  sketch_inc (pt->victim, vh, bucket, &pt->sketch_saturated);
	  sketch_inc (pt->src, sh, bucket, &pt->sketch_saturated);
	  sample_add (dm, thread_index, &vk, &sk, sw_if, proto, dport);

	  if (ddosguard_prefix_match (&sk, DDOSGUARD_KIND_WHITELIST_SRC) >= 0)
	    goto enqueue;

	  /* 封禁表：manual/full 语义在动作处二次门控 */
	  clib_memset (&bkv, 0, sizeof (bkv));
	  clib_memcpy_fast (bkv.key, &sk, sizeof (sk));
	  if (clib_bihash_search_24_8 (&dm->block_by_key, &bkv, &bkv) == 0)
	    {
	      ddosguard_block_t *blk = pool_elt_at_index (dm->block_pool,
							 bkv.value - 1);
	      if (snap->enforce == DDOSGUARD_ENFORCE_FULL ||
		  (snap->enforce == DDOSGUARD_ENFORCE_MANUAL && blk->manual))
		{
		  blk->blocked++;
		  pt->blocked[attack]++;
		  next0 = DDOSGUARD_NEXT_DROP;
		  goto enqueue;
		}
	    }

	  clib_memset (&rk, 0, sizeof (rk));
	  rk.fib_index = vk.fib_index;
	  clib_memcpy_fast (rk.victim, vk.addr, 16);
	  clib_memcpy_fast (rk.src, sk.addr, 16);
	  rk.proto = proto;
	  rk.af = vk.af;
	  rk.dport = 0;
	  clib_memset (&rkv, 0, sizeof (rkv));
	  clib_memcpy_fast (rkv.key, &rk, sizeof (rk));
	  if (clib_bihash_search_40_8 (&dm->rule_by_key, &rkv, &rkv) < 0)
	    {
	      clib_memset (&rk.src, 0, sizeof (rk.src));
	      clib_memset (&rkv, 0, sizeof (rkv));
	      clib_memcpy_fast (rkv.key, &rk, sizeof (rk));
	      if (clib_bihash_search_40_8 (&dm->rule_by_key, &rkv, &rkv) < 0)
		goto enqueue;
	    }
	  {
	    ddosguard_rule_t *r = pool_elt_at_index (dm->rule_pool,
						     rkv.value - 1);
	    attack = r->attack;
	    actions = r->actions;
	    r->packets++;

	    if (actions & DDOSGUARD_ACTION_ALERT)
	      pt->alerted[attack]++;

	    /* enforce 二次门控：off 与 manual 下自动规则不得丢弃/限速 */
	    if (snap->enforce != DDOSGUARD_ENFORCE_FULL)
	      goto enqueue;

	    if (actions & DDOSGUARD_ACTION_LIMIT)
	      {
		if (__atomic_load_n (&r->tokens, __ATOMIC_RELAXED) > 0)
		  __atomic_fetch_sub (&r->tokens, 1, __ATOMIC_RELAXED);
		else
		  {
		    pt->limited[attack]++;
		    next0 = DDOSGUARD_NEXT_DROP;
		    goto enqueue;
		  }
	      }
	    else if (actions & (DDOSGUARD_ACTION_DROP |
				DDOSGUARD_ACTION_BLOCK))
	      {
		pt->dropped[attack]++;
		next0 = DDOSGUARD_NEXT_DROP;
		goto enqueue;
	      }
	    else if (actions & DDOSGUARD_ACTION_COPY_TO_CPU)
	      {
		u32 cbuf[2];
		u16 n = vlib_buffer_clone (vm, bi0, cbuf, 2,
					   2 * CLIB_CACHE_LINE_BYTES);
		if (n == 2)
		  {
		    vlib_buffer_t *cp = vlib_get_buffer (vm, cbuf[1]);
		    cp->punt_reason = dm->punt_reason_copy;
		    vlib_buffer_t *f = vlib_get_buffer (vm, cbuf[0]);
		    f->current_config_index = b0->current_config_index;
		    bi0 = cbuf[0];
		    to_next[-1] = bi0;
		  }
		else
		  pt->errors++;
	      }
	  }

	enqueue:
	  /* 给 scanguard 的跳过标记（仅继续转发的包） */
	  if (next0 == next_normal && attack != DDOSGUARD_ATTACK_NONE)
	    {
	      b0->opaque2[0] = DDOSGUARD_MARK_MAGIC;
	      b0->opaque2[1] = attack;
	    }
	  if (PREDICT_FALSE (b0->flags & VLIB_BUFFER_IS_TRACED))
	    {
	      ddosguard_trace_t *t = vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->attack = attack;
	      t->actions = actions;
	      t->af = is_ip6 ? 6 : 4;
	      t->proto = proto;
	      clib_memcpy_fast (t->victim, vk.addr, 16);
	      clib_memcpy_fast (t->src, sk.addr, 16);
	    }
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0, next0);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }
  return frame->n_vectors;
}

VLIB_NODE_FN (ddosguard_ip4_node) (vlib_main_t *vm,
				    vlib_node_runtime_t *node,
				    vlib_frame_t *frame)
{
  return ddosguard_inline (vm, node, frame, 0, DDOSGUARD_NEXT_NORMAL);
}

VLIB_NODE_FN (ddosguard_ip6_node) (vlib_main_t *vm,
				    vlib_node_runtime_t *node,
				    vlib_frame_t *frame)
{
  return ddosguard_inline (vm, node, frame, 1, DDOSGUARD_NEXT_NORMAL);
}

static u8 *
format_ddosguard_trace (u8 *s, va_list *args)
{
  vlib_main_t *vm = va_arg (*args, vlib_main_t *);
  vlib_node_t *node = va_arg (*args, vlib_node_t *);
  ddosguard_trace_t *t = va_arg (*args, ddosguard_trace_t *);
  (void) vm;
  (void) node;
  return format (s, "ddosguard: attack=%U actions=0x%02x af=%u proto=%u",
		 format_ddosguard_attack, t->attack, t->actions, t->af,
		 t->proto);
}

static char *ddosguard_error_strings[] = { "packets", "clone-fail" };

#define DDOSGUARD_REGISTER(sym, drop_node, next_name)			 \
  VLIB_REGISTER_NODE (ddosguard_##sym##_node) = {			 \
    .name = "ddosguard-" #sym,						 \
    .vector_size = sizeof (u32),					 \
    .format_trace = format_ddosguard_trace,				 \
    .n_errors = 2,							 \
    .error_strings = ddosguard_error_strings,				 \
    .n_next_nodes = DDOSGUARD_NEXT_N_NEXT,				 \
    .next_nodes = {							 \
      [DDOSGUARD_NEXT_NORMAL] = next_name,				 \
      [DDOSGUARD_NEXT_DROP] = drop_node,				 \
      [DDOSGUARD_NEXT_PUNT] = "punt-dispatch",			 \
    },									 \
  };

DDOSGUARD_REGISTER (ip4, "ip4-drop", "ip4-lookup")
DDOSGUARD_REGISTER (ip6, "ip6-drop", "ip6-lookup")
