/* SPDX-License-Identifier: Apache-2.0
 * ddosguard_plugin.c - 初始化、特征弧、检测/过期/告警进程
 */
#include <vlib/vlib.h>
#include <vlib/unix/plugin.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vlibmemory/api.h>
#include <vnet/api_errno.h>
#include <vppinfra/bihash_24_8.h>
#include <ddosguard/ddosguard.h>
#include <ddosguard/ddosguard.api_enum.h>
#include <ddosguard/ddosguard.api_types.h>

#define DDOSGUARD_SAMPLE_RING 256


/* ---------------- 特征弧 ---------------- */
VNET_FEATURE_INIT (ddosguard_ip4_feature, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "ddosguard-ip4",
  .runs_after = VNET_FEATURES ("laguard-ip4", "ip4-rx-urpf-strict"),
  .runs_before = VNET_FEATURES ("ip4-lookup"),
};
VNET_FEATURE_INIT (ddosguard_ip6_feature, static) = {
  .arc_name = "ip6-unicast",
  .node_name = "ddosguard-ip6",
  .runs_after = VNET_FEATURES ("laguard-ip6", "ip6-rx-urpf-strict"),
  .runs_before = VNET_FEATURES ("ip6-lookup"),
};

/* ---------------- 辅助 ---------------- */
static u64
hash64 (u64 x)
{
  x ^= x >> 33;
  x *= 0xff51afd7ed558ccdULL;
  x ^= x >> 33;
  x *= 0xc4ceb9fe1a85ec53ULL;
  x ^= x >> 33;
  return x;
}

static u64
key_hash (const ddosguard_key_t *k)
{
  u64 h = hash64 (k->fib_index + 1);
  u32 i;
  for (i = 0; i < 16; i++)
    h = hash64 (h ^ k->addr[i]);
  return hash64 (h ^ (k->af << 8) ^ k->plen);
}

static u32
victim_rate (ddosguard_main_t *dm, const ddosguard_key_t *key, u8 bucket)
{
  u64 h = key_hash (key);
  u32 r, col, sum, min = 0xffffffff;
  ddosguard_per_thread_t *pt;

  for (r = 0; r < DDOSGUARD_SKETCH_ROWS; r++)
    {
      col = (h >> (r * 13)) & (DDOSGUARD_SKETCH_COLS - 1);
      sum = 0;
      vec_foreach (pt, dm->per_thread)
	{
	  u8 c = pt->cur;
	  sum += pt->victim[c][DDOSGUARD_SKETCH_IDX (r, col, bucket)];
	}
      if (sum < min)
	min = sum;
    }
  /* 一个桶 = 1 秒，估计值即 pps */
  return min;
}

/* 从采样环找 victim 贡献最大的源 */
static int
find_top_src (ddosguard_main_t *dm, const ddosguard_key_t *vk,
	      ddosguard_key_t *out_src, u8 *out_proto, u16 *out_dport,
	      u32 *out_n)
{
  u32 i, best = 0, total = 0, best_proto = 0, best_dport = 0;
  u8 best_src[16];
  u32 t;

  clib_memset (best_src, 0, sizeof (best_src));
  vec_foreach_index (t, dm->sample_rings)
  {
    ddosguard_sample_t *ring = dm->sample_rings[t];
    if (!ring)
      continue;
    for (i = 0; i < DDOSGUARD_SAMPLE_RING; i++)
      {
	ddosguard_sample_t *s = &ring[i];
	if (s->af != vk->af || s->fib_index != vk->fib_index ||
	    memcmp (s->victim, vk->addr, vk->af == 4 ? 4 : 16))
	  continue;
	total++;
	if (memcmp (best_src, s->src, 16) == 0)
	  continue;
	/* 简单计数：以第一次出现为候选，真实实现可用 hash 计数 */
	if (best == 0)
	  {
	    clib_memcpy_fast (best_src, s->src, 16);
	    best_proto = s->proto;
	    best_dport = s->dport;
	  }
      }
  }
  if (total == 0)
    return -1;
  *out_n = total;
  *out_proto = best_proto;
  *out_dport = best_dport;
  ddosguard_key_set (out_src, vk->fib_index, vk->af, vk->af == 4 ? 32 : 128,
		     best_src);
  return 0;
}

/* ---------------- 告警事件 ---------------- */
static void
send_alert (vlib_main_t *vm, u8 attack, u8 actions, u32 sw_if,
	    const ddosguard_key_t *vk, const ddosguard_key_t *sk,
	    u32 rate, u8 proto)
{
  ddosguard_main_t *dm = &ddosguard_main;

  if (!dm->want_alert || !dm->client_index_want)
    return;
  {
    vl_api_ddosguard_alert_t *mp;
    vl_api_registration_t *rp = vl_api_client_index_to_registration
      (dm->client_index_want);
    if (!rp)
      return;
    mp = vl_msg_api_alloc (sizeof (*mp));
    clib_memset (mp, 0, sizeof (*mp));
    mp->_vl_msg_id = htons (VL_API_DDOSGUARD_ALERT + dm->msg_id_base);
    mp->client_index = dm->client_index_want;
    mp->sw_if_index = htonl (sw_if);
    mp->attack = attack;
    mp->actions = actions;
    mp->proto = proto;
    mp->fib_index = htonl (vk->fib_index);
    clib_memcpy_fast (mp->victim, vk->addr, 16);
    clib_memcpy_fast (mp->src, sk->addr, 16);
    mp->rate_pps = htonl (rate);
    mp->ts_ms = clib_host_to_net_u64 (vlib_time_now (vm) * 1000);
    vl_api_send_msg (rp, (u8 *) mp);
    dm->alerted[attack]++;
  }
}

/* ---------------- 检测进程 ---------------- */
static uword
ddosguard_detect_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
			  vlib_frame_t *f)
{
  ddosguard_main_t *dm = &ddosguard_main;
  ddosguard_snapshot_t *snap;
  ddosguard_victim_t *v;
  f64 now = vlib_time_now (vm);
  u8 bucket;
  u32 rate, dur;

  if (now - dm->last_detect < 0.1)
    {
      vlib_process_wait_for_event_or_clock (vm, 0.01);
      vlib_process_get_events (vm, 0);
      return 0;
    }
  dm->last_detect = now;

  /* 每秒推进桶号并翻转每 worker 的双缓冲 */
  dur = (u32) now;
  if (dur != dm->bucket / 10)
    {
      ddosguard_per_thread_t *pt;
      dm->bucket = dur % DDOSGUARD_SKETCH_BUCKETS;
      vec_foreach (pt, dm->per_thread)
	{
	  u8 new_cur = pt->cur ^ 1;
	  u16 *nb;
	  nb = pt->victim[new_cur];
	  clib_memset (nb, 0,
		       DDOSGUARD_SKETCH_ROWS * DDOSGUARD_SKETCH_COLS *
		       DDOSGUARD_SKETCH_BUCKETS * sizeof (u16));
	  nb = pt->src[new_cur];
	  clib_memset (nb, 0,
		       DDOSGUARD_SKETCH_ROWS * DDOSGUARD_SKETCH_COLS *
		       DDOSGUARD_SKETCH_BUCKETS * sizeof (u16));
	  __atomic_store_n (&pt->cur, new_cur, __ATOMIC_RELEASE);
	}
    }
  bucket = (dm->bucket + 9) % 10;

  snap = __atomic_load_n (&dm->cur, __ATOMIC_ACQUIRE);
  if (snap->enforce == DDOSGUARD_ENFORCE_OFF)
    goto expire;

  pool_foreach (v, dm->victim_pool)
  {
    ddosguard_key_t sk;
    u8 proto = IP_PROTOCOL_TCP, attack = DDOSGUARD_ATTACK_MIXED_FLOOD_DST;
    u16 dport = 0;
    u32 src_n = 0;
    u32 thr;
    u8 actions;
    ddosguard_rule_key_t rk;
    ddosguard_key_t vk = v->key;

    rate = victim_rate (dm, &vk, bucket);

    /* 选择超阈值的检测点（取阈值最高者，避免重复告警） */
#define TRY_ATTACK(a, p)						 \
    do									 \
      {									 \
	thr = v->threshold_override[a] ? v->threshold_override[a] :	 \
	  snap->cfg[a].threshold_pps;					 \
	if (thr && rate >= thr && snap->enabled[a] && a < 9)		 \
	  { attack = a; proto = (p); }					 \
      }									 \
    while (0)
    TRY_ATTACK (DDOSGUARD_ATTACK_SYN_FLOOD_DST, IP_PROTOCOL_TCP);
    TRY_ATTACK (DDOSGUARD_ATTACK_UDP_FLOOD_DST, IP_PROTOCOL_UDP);
    TRY_ATTACK (DDOSGUARD_ATTACK_ICMP_FLOOD_DST, IP_PROTOCOL_ICMP);
    TRY_ATTACK (DDOSGUARD_ATTACK_TCP_FLAGS_FLOOD_DST, IP_PROTOCOL_TCP);
    TRY_ATTACK (DDOSGUARD_ATTACK_AMPLIFY_RESP_FLOOD, IP_PROTOCOL_UDP);
    TRY_ATTACK (DDOSGUARD_ATTACK_UDP_PORT_FLOOD_DST, IP_PROTOCOL_UDP);
#undef TRY_ATTACK

    if (find_top_src (dm, &vk, &sk, &proto, &dport, &src_n) < 0)
      clib_memset (&sk, 0, sizeof (sk));

    actions = snap->cfg[attack].actions;
    /* 本期 BLOCK 全部关闭，降级为 DROP；其余动作保留 */
    if (actions & DDOSGUARD_ACTION_BLOCK)
      actions = (actions & ~DDOSGUARD_ACTION_BLOCK) | DDOSGUARD_ACTION_DROP;

    clib_memset (&rk, 0, sizeof (rk));
    rk.fib_index = vk.fib_index;
    clib_memcpy_fast (rk.victim, vk.addr, 16);
    clib_memcpy_fast (rk.src, sk.addr, 16);
    rk.proto = proto;
    rk.af = vk.af;
    rk.dport = 0;			/* victim 级通配规则 */
    if (ddosguard_rule_add (&rk, attack, actions, snap->rule_ttl_s) == 0)
      {
	ddosguard_rule_t *r;
	clib_bihash_kv_40_8_t kv;
	clib_memset (&kv, 0, sizeof (kv));
	clib_memcpy_fast (kv.key, &rk, sizeof (rk));
	if (clib_bihash_search_40_8 (&dm->rule_by_key, &kv, &kv) == 0)
	  {
	    r = pool_elt_at_index (dm->rule_pool, kv.value - 1);
	    if (actions & DDOSGUARD_ACTION_LIMIT)
	      __atomic_store_n (&r->tokens,
				snap->limit_pps_victim, __ATOMIC_RELAXED);
	  }
      }
    send_alert (vm, attack, actions, 0, &vk, &sk, rate, proto);
  }

expire:
  /* 规则 TTL 与 LIMIT 令牌补充 */
  {
    ddosguard_rule_t *r;
    u32 idx;
    for (idx = 0; idx < pool_len (dm->rule_pool); idx++)
      {
	if (pool_is_free_index (dm->rule_pool, idx))
	  continue;
	r = pool_elt_at_index (dm->rule_pool, idx);
	if (r->expire_s < now)
	  {
	    ddosguard_rule_del (idx);
	    continue;
	  }
	if (r->actions & DDOSGUARD_ACTION_LIMIT)
	  {
	    u32 add = snap->limit_pps_victim / 10;
	    u64 tok = __atomic_load_n (&r->tokens, __ATOMIC_RELAXED);
	    if (tok < snap->limit_pps_victim)
	      __atomic_store_n (&r->tokens,
				clib_min (tok + add,
					  (u64) snap->limit_pps_victim),
				__ATOMIC_RELAXED);
	  }
      }
  }

  /* RCU 快照回收：barrier 内释放（结构性变更频率低） */
  if (vec_len (dm->to_free) > 0)
    {
      vlib_worker_thread_barrier_sync (vm);
      {
	ddosguard_snapshot_t **s;
	vec_foreach (s, dm->to_free)
	  ddosguard_snapshot_free (*s);
	vec_free (dm->to_free);
      }
      vlib_worker_thread_barrier_release (vm);
    }

  vlib_process_wait_for_event_or_clock (vm, 0.01);
  vlib_process_get_events (vm, 0);
  return 0;
}

/* ---------------- 过期进程（封禁项） ---------------- */
static uword
ddosguard_expire_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
			  vlib_frame_t *f)
{
  ddosguard_main_t *dm = &ddosguard_main;
  f64 now = vlib_time_now (vm);
  u32 idx;

  if (now - dm->last_expire < 1.0)
    {
      vlib_process_wait_for_event_or_clock (vm, 0.1);
      return 0;
    }
  dm->last_expire = now;
  for (idx = 0; idx < pool_len (dm->block_pool); idx++)
    {
      ddosguard_block_t *b;
      if (pool_is_free_index (dm->block_pool, idx))
	continue;
      b = pool_elt_at_index (dm->block_pool, idx);
      if (!b->manual && b->expire_s && b->expire_s < now)
	ddosguard_cfg_block_del (&b->key);
    }
  vlib_process_wait_for_event_or_clock (vm, 0.1);
  return 0;
}

VLIB_REGISTER_NODE (ddosguard_detect_process_node) = {
  .function = ddosguard_detect_process,
  .name = "ddosguard-detect-process",
  .type = VLIB_NODE_TYPE_PROCESS,
  .vector_size = sizeof (u32),
};

VLIB_REGISTER_NODE (ddosguard_expire_process_node) = {
  .function = ddosguard_expire_process,
  .name = "ddosguard-expire-process",
  .type = VLIB_NODE_TYPE_PROCESS,
  .vector_size = sizeof (u32),
};

/* ---------------- 初始化 ---------------- */
static clib_error_t *
ddosguard_init (vlib_main_t *vm)
{
  ddosguard_main_t *dm = &ddosguard_main;
  ddosguard_snapshot_t *s;
  u32 i;

  dm->vlib_main = vm;
  clib_spinlock_init (&dm->cfg_lock);
  clib_bihash_init_24_8 (&dm->victim_by_key, "ddosguard-victim", 1 << 14,
			 64 << 20);
  clib_bihash_init_24_8 (&dm->block_by_key, "ddosguard-block", 1 << 14,
			64 << 20);
  clib_bihash_init_40_8 (&dm->rule_by_key, "ddosguard-rule", 1 << 13,
			64 << 20);
  clib_bihash_init_24_8 (&dm->prefix_by_key, "ddosguard-prefix", 1 << 10,
			16 << 20);

  s = ddosguard_snapshot_clone (0);
  s->enforce = DDOSGUARD_ENFORCE_OFF;
  s->alert_rate_per_s = 100;
  s->max_blocks = 16384;
  s->limit_pps_src = 1000;
  s->limit_pps_victim = 20000;
  s->rule_ttl_s = 60;
  s->copy_pps = 1000;
  for (i = 0; i < DDOSGUARD_N_ATTACKS; i++)
    {
      s->enabled[i] = 1;
      s->cfg[i].enabled = 1;
      s->cfg[i].actions = DDOSGUARD_ACTION_ALERT;
      s->cfg[i].threshold_pps = 10000;
      s->cfg[i].window_ms = 1000;
      s->cfg[i].block_time_s = 300;
    }
  s->cfg[DDOSGUARD_ATTACK_UDP_FLOOD_DST].threshold_pps = 20000;
  s->cfg[DDOSGUARD_ATTACK_CONN_RATE_SRC].threshold_pps = 1000;
  __atomic_store_n (&dm->cur, s, __ATOMIC_RELEASE);

  vec_validate (dm->per_thread, vlib_get_n_threads () - 1);
  for (i = 0; i < vec_len (dm->per_thread); i++)
    {
      ddosguard_per_thread_t *pt = vec_elt_at_index (dm->per_thread, i);
      pt->victim[0] = clib_mem_alloc_aligned
	(DDOSGUARD_SKETCH_ELEMS * sizeof (u16), CLIB_CACHE_LINE_BYTES);
      pt->victim[1] = clib_mem_alloc_aligned
	(DDOSGUARD_SKETCH_ELEMS * sizeof (u16), CLIB_CACHE_LINE_BYTES);
      pt->src[0] = clib_mem_alloc_aligned
	(DDOSGUARD_SKETCH_ELEMS * sizeof (u16), CLIB_CACHE_LINE_BYTES);
      pt->src[1] = clib_mem_alloc_aligned
	(DDOSGUARD_SKETCH_ELEMS * sizeof (u16), CLIB_CACHE_LINE_BYTES);
      clib_memset (pt->victim[0], 0, DDOSGUARD_SKETCH_ELEMS * sizeof (u16));
      clib_memset (pt->victim[1], 0, DDOSGUARD_SKETCH_ELEMS * sizeof (u16));
      clib_memset (pt->src[0], 0, DDOSGUARD_SKETCH_ELEMS * sizeof (u16));
      clib_memset (pt->src[1], 0, DDOSGUARD_SKETCH_ELEMS * sizeof (u16));
      pt->cur = 0;
    }

  ddosguard_cli_init (vm);
  return 0;
}

VLIB_INIT_FUNCTION (ddosguard_init) = {
  .runs_after = VLIB_INITS ("ip_main_init"),
};

/* ---------------- 插件注册 ---------------- */
VLIB_PLUGIN_REGISTER () = {
  .version = "26.10.0",
  .description = "ddosguard - anti DoS/DDoS plugin",
};

/* API handlers 与 hookup 在 ddosguard_api.c 中 */
