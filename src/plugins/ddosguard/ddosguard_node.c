/* SPDX-License-Identifier: Apache-2.0
 * ddosguard_node.c - 快路径：sketch 更新、规则/封禁查表、动作执行
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ip/icmp46_packet.h>
#include <vnet/udp/udp_packet.h>
#include <vlibmemory/api.h>
#include <ddosguard/ddosguard.h>

/* 64 位混合哈希（无 salt，测试用途；生产可替换为 per-thread salt） */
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
sketch_inc (u16 *sk, u64 h, u8 bucket, u64 *sat)
{
  u32 r, col;
  for (r = 0; r < DDOSGUARD_SKETCH_ROWS; r++)
    {
      col = (h >> (r * 13)) & (DDOSGUARD_SKETCH_COLS - 1);
      if (PREDICT_FALSE (sk[DDOSGUARD_SKETCH_IDX (r, col, bucket)] == 0xffff))
	{
	  (*sat)++;
	  continue;
	}
      sk[DDOSGUARD_SKETCH_IDX (r, col, bucket)]++;
    }
}

/* 采样：1/64，写入每 worker 环形缓冲 */
#define DDOSGUARD_SAMPLE_RING 256
static_always_inline void
sample_add (ddosguard_per_thread_t *pt, u32 thread_index,
	    const ddosguard_key_t *vk, const ddosguard_key_t *sk,
	    u32 sw_if, u8 proto, u16 dport)
{
  ddosguard_main_t *dm = &ddosguard_main;
  ddosguard_sample_t *ring;
  u32 idx;

  if ((sk->addr[0] & 0x3f) != 0)
    return;
  if (PREDICT_FALSE (vec_len (dm->sample_rings) <= thread_index))
    vec_validate (dm->sample_rings, thread_index + 1);
  if (PREDICT_FALSE (dm->sample_rings[thread_index] == 0))
    vec_validate (dm->sample_rings[thread_index], DDOSGUARD_SAMPLE_RING - 1);
  ring = dm->sample_rings[thread_index];
  idx = (u32) vlib_time_now (vlib_get_main ()) & (DDOSGUARD_SAMPLE_RING - 1);
  ring[idx].sw_if_index = sw_if;
  ring[idx].fib_index = vk->fib_index;
  ring[idx].af = vk->af;
  ring[idx].proto = proto;
  ring[idx].dport = dport;
  clib_memcpy_fast (ring[idx].victim, vk->addr, 16);
  clib_memcpy_fast (ring[idx].src, sk->addr, 16);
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
  u8 cur;

  snap = __atomic_load_n (&dm->cur, __ATOMIC_ACQUIRE);
  pt = vec_elt_at_index (dm->per_thread, thread_index);
  cur = __atomic_load_n (&pt->cur, __ATOMIC_RELAXED);

  while (n_left_from > 0)
    {
      u32 n_left_to_next, *to_next, bi0;
      vlib_buffer_t *b0;
      ip4_header_t *ip4;
      ip6_header_t *ip6;
      ddosguard_key_t vk, sk;
      ddosguard_rule_key_t rk;
      clib_bihash_kv_24_8_t bkv;
      clib_bihash_kv_40_8_t rkv;
      u32 next0 = next_normal;
      u8 proto, bucket = (u8) ((u64) vlib_time_now (vm) % 10);
      u16 dport = 0;
      u8 attack = DDOSGUARD_ATTACK_NONE;
      u8 actions = DDOSGUARD_ACTION_NONE;
      u32 sw_if;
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

	  if (PREDICT_FALSE (sw_if >= 256 ||
			     !snap->if_enabled[sw_if]))
	    goto enqueue;

	  if (is_ip6)
	    {
	      ip6 = vlib_buffer_get_current (b0);
	      proto = ip6->protocol;
	      ddosguard_key_set (&vk, vnet_buffer (b0)->ip.fib_index,
				 6, 128, (u8 *) &ip6->dst_address);
	      ddosguard_key_set (&sk, vnet_buffer (b0)->ip.fib_index,
				 6, 128, (u8 *) &ip6->src_address);
	    }
	  else
	    {
	      ip4 = vlib_buffer_get_current (b0);
	      proto = ip4->protocol;
	      ddosguard_key_set (&vk, vnet_buffer (b0)->ip.fib_index,
				 4, 32, (u8 *) &ip4->dst_address);
	      ddosguard_key_set (&sk, vnet_buffer (b0)->ip.fib_index,
				 4, 32, (u8 *) &ip4->src_address);
	    }
	  if (proto == IP_PROTOCOL_UDP)
	    {
	      udp_header_t *udp = (udp_header_t *) (is_ip6 ?
		(vlib_buffer_get_current (b0) + sizeof (ip6_header_t)) :
		(vlib_buffer_get_current (b0) + ip4_header_bytes (ip4)));
	      dport = udp->dst_port;
	    }

	  /* ---- 1. 先更新 sketch（到达率，不受 DROP/LIMIT 影响） ---- */
	  vh = ddosguard_key_hash (&vk);
	  sh = ddosguard_key_hash (&sk);
	  sketch_inc (pt->victim[cur], vh, bucket, &pt->sketch_saturated);
	  sketch_inc (pt->src[cur], sh, bucket, &pt->sketch_saturated);
	  sample_add (pt, thread_index, &vk, &sk, sw_if, proto, dport);

	  /* ---- 2. 白名单源直接放行 ---- */
	  if (ddosguard_prefix_match (&sk, DDOSGUARD_KIND_WHITELIST_SRC) >= 0)
	    goto enqueue;

	  /* ---- 3. 封禁表命中：丢弃 ---- */
	  clib_memset (&bkv, 0, sizeof (bkv));
	  clib_memcpy_fast (bkv.key, &sk, sizeof (sk));
	  if (clib_bihash_search_24_8 (&dm->block_by_key, &bkv, &bkv) == 0)
	    {
	      ddosguard_block_t *blk =
		pool_elt_at_index (dm->block_pool, bkv.value - 1);
	      blk->blocked++;
	      dm->blocked[DDOSGUARD_ATTACK_SRC_FLOOD]++;
	      next0 = DDOSGUARD_NEXT_DROP;
	      goto enqueue;
	    }

	  /* ---- 4. 规则查表：源级优先，victim 级通配兜底 ---- */
	  clib_memset (&rk, 0, sizeof (rk));
	  rk.fib_index = vk.fib_index;
	  clib_memcpy_fast (rk.victim, vk.addr, 16);
	  clib_memcpy_fast (rk.src, sk.addr, 16);
	  rk.proto = proto;
	  rk.af = vk.af;
	  rk.dport = dport;

	  clib_memset (&rkv, 0, sizeof (rkv));
	  clib_memcpy_fast (rkv.key, &rk, sizeof (rk));
	  if (clib_bihash_search_40_8 (&dm->rule_by_key, &rkv, &rkv) < 0)
	    {
	      clib_memset (&rk.src, 0, sizeof (rk.src));
	      rk.dport = 0;
	      clib_memset (&rkv, 0, sizeof (rkv));
	      clib_memcpy_fast (rkv.key, &rk, sizeof (rk));
	      if (clib_bihash_search_40_8 (&dm->rule_by_key, &rkv, &rkv) < 0)
		goto enqueue;
	    }
	  {
	    ddosguard_rule_t *r =
	      pool_elt_at_index (dm->rule_pool, rkv.value - 1);
	    attack = r->attack;
	    actions = r->actions;
	    r->packets++;

	    if (actions & DDOSGUARD_ACTION_ALERT)
	      dm->alerted[attack]++;

	    if (actions & DDOSGUARD_ACTION_LIMIT)
	      {
		if (__atomic_load_n (&r->tokens, __ATOMIC_RELAXED) > 0)
		  __atomic_fetch_sub (&r->tokens, 1, __ATOMIC_RELAXED);
		else
		  {
		    dm->limited[attack]++;
		    next0 = DDOSGUARD_NEXT_DROP;
		    goto enqueue;
		  }
	      }
	    else if (actions & (DDOSGUARD_ACTION_DROP |
				DDOSGUARD_ACTION_BLOCK))
	      {
		dm->dropped[attack]++;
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
		    vlib_buffer_t *cb = vlib_get_buffer (vm, cbuf[1]);
		    cb->punt_reason = dm->punt_reason_copy;
		    /* 原 bi0 已成为共享尾缓冲；转发头改用 cbuf[0] */
		    bi0 = cbuf[0];
		    to_next[-1] = bi0;
		    /* 恢复 feature arc 游标，避免后续 feature 错序 */
		    {
		      vlib_buffer_t *f = vlib_get_buffer (vm, cbuf[0]);
		      f->current_config_index = b0->current_config_index;
		    }
		  }
		else
		  pt->errors++;
	      }
	  }

	enqueue:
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
