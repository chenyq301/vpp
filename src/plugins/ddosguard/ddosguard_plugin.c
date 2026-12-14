/* SPDX-License-Identifier: Apache-2.0
 * ddosguard_plugin.c - 初始化、特征弧、检测/过期进程
 *
 * 整改版（P0/P1/P2）：
 *   - enforce 双端门控（检测发布 + 数据面执行）；
 *   - process 常驻循环；
 *   - 单缓冲 10 桶 sketch（worker 写当前桶、process 读上一桶，无翻转竞争）；
 *   - 每检测点独立 sketch 空间（hash 混入 attack id）；
 *   - 无命中不装规则；Top source 按样本聚合；
 *   - 所有 TTL 使用 unix_time_now 单调域；
 *   - 计数 per-worker，控制面聚合；
 *   - 删除诊断字段。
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
#define DDOSGUARD_TOP_SRC_MAX 32

/* ---------------- 特征弧 ---------------- */
VNET_FEATURE_INIT (ddosguard_ip4_feature, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "ddosguard-ip4",
  .runs_after = VNET_FEATURES ("laguard-ip4", "ip4-rx-urpf-strict"),
  .runs_before = VNET_FEATURES ("scanguard-ip4", "ip4-lookup"),
};
VNET_FEATURE_INIT (ddosguard_ip6_feature, static) = {
  .arc_name = "ip6-unicast",
  .node_name = "ddosguard-ip6",
  .runs_after = VNET_FEATURES ("laguard-ip6", "ip6-rx-urpf-strict"),
  .runs_before = VNET_FEATURES ("scanguard-ip6", "ip6-lookup"),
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

/* 每个检测点独立 sketch 空间 */
static u32
victim_rate (ddosguard_main_t *dm, const ddosguard_key_t *key,
	     u8 attack, u8 bucket)
{
  u64 h = ddosguard_mix_hash (key_hash (key), attack);
  u32 r, col, sum, min = 0xffffffff;
  ddosguard_per_thread_t *pt;

  for (r = 0; r < DDOSGUARD_SKETCH_ROWS; r++)
    {
      col = (h >> (r * 13)) & (DDOSGUARD_SKETCH_COLS - 1);
      sum = 0;
      vec_foreach (pt, dm->per_thread)
	sum += pt->victim[DDOSGUARD_SKETCH_IDX (r, col, bucket)];
      if (sum < min)
	min = sum;
    }
  return min;
}

/* 按源聚合采样环，返回贡献最大的源；证据不足返回 -1 */
static int
find_top_src (ddosguard_main_t *dm, const ddosguard_key_t *vk,
	      ddosguard_key_t *out_src, u8 *out_proto, u16 *out_dport,
	      u32 *out_n)
{
  typedef struct { u8 src[16]; u32 n; u8 proto; u16 dport; } top_t;
  top_t tab[DDOSGUARD_TOP_SRC_MAX];
  u32 i, t, slots = 0, total = 0, best = 0;
  u8 best_src[16], best_proto = 0;
  u16 best_dport = 0;

  clib_memset (tab, 0, sizeof (tab));
  clib_memset (best_src, 0, sizeof (best_src));
  vec_foreach_index (t, dm->sample_rings)
    {
      ddosguard_sample_t *ring = dm->sample_rings[t];
      if (!ring)
	continue;
      for (i = 0; i < DDOSGUARD_SAMPLE_RING; i++)
	{
	  ddosguard_sample_t *s = &ring[i];
	  u32 k;
	  if (s->af != vk->af || s->fib_index != vk->fib_index ||
	      memcmp (s->victim, vk->addr, vk->af == 4 ? 4 : 16))
	    continue;
	  total++;
	  for (k = 0; k < slots; k++)
	    if (!memcmp (tab[k].src, s->src, 16))
	      { tab[k].n++; break; }
	  if (k == slots && slots < DDOSGUARD_TOP_SRC_MAX)
	    {
	      clib_memcpy_fast (tab[slots].src, s->src, 16);
	      tab[slots].n = 1;
	      tab[slots].proto = s->proto;
	      tab[slots].dport = s->dport;
	      slots++;
	    }
	}
    }
  if (total == 0)
    return -1;
  for (i = 0; i < slots; i++)
    if (tab[i].n > best)
      {
	best = tab[i].n;
	clib_memcpy_fast (best_src, tab[i].src, 16);
	best_proto = tab[i].proto;
	best_dport = tab[i].dport;
      }
  *out_n = best;
  *out_proto = best_proto;
  *out_dport = best_dport;
  ddosguard_key_set (out_src, vk->fib_index, vk->af,
		     vk->af == 4 ? 32 : 128, best_src);
  return 0;
}

/* ---------------- 控制面统计聚合 ---------------- */
u64
ddosguard_stat_sum (u32 kind, u8 attack)
{
  ddosguard_main_t *dm = &ddosguard_main;
  ddosguard_per_thread_t *pt;
  u64 sum = 0;

  vec_foreach (pt, dm->per_thread)
    switch (kind)
      {
      case DDOSGUARD_STAT_HITS: sum += pt->hits[attack]; break;
      case DDOSGUARD_STAT_DROPPED: sum += pt->dropped[attack]; break;
      case DDOSGUARD_STAT_LIMITED: sum += pt->limited[attack]; break;
      case DDOSGUARD_STAT_BLOCKED: sum += pt->blocked[attack]; break;
      case DDOSGUARD_STAT_ALERTED: sum += pt->alerted[attack]; break;
      case DDOSGUARD_STAT_SAT: sum += pt->sketch_saturated; break;
      default: break;
      }
  return sum;
}

/* ---------------- 告警事件 ---------------- */
static void
send_alert (vlib_main_t *vm, u8 attack, u8 actions, u32 sw_if,
	    const ddosguard_key_t *vk, const ddosguard_key_t *sk,
	    u32 rate, u8 proto)
{
  ddosguard_main_t *dm = &ddosguard_main;
  vl_api_ddosguard_alert_t *mp;
  vl_api_registration_t *rp;

  if (!dm->want_alert || !dm->client_index_want)
    return;
  rp = vl_api_client_index_to_registration (dm->client_index_want);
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
  mp->ts_ms = clib_host_to_net_u64 (unix_time_now () * 1000);
  vl_api_send_msg (rp, (u8 *) mp);
}

/* ---------------- 检测进程（常驻循环） ---------------- */
static uword
ddosguard_detect_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
			  vlib_frame_t *f)
{
  ddosguard_main_t *dm = &ddosguard_main;
  ddosguard_snapshot_t *snap;
  f64 now;
  u32 dur;
  u8 bucket;

  for (;;)
    {
      vlib_process_wait_for_event_or_clock (vm, 0.01);
      vlib_process_get_events (vm, 0);

      now = unix_time_now ();
      if (now - dm->last_detect < 0.1)
	continue;
      dm->last_detect = now;

      dur = (u32) now;
      if (dur != dm->epoch_s)
	{
	  dm->epoch_s = dur;
	  __atomic_store_n (&dm->bucket, dur % DDOSGUARD_SKETCH_BUCKETS,
			    __ATOMIC_RELAXED);
	}
      bucket = (dm->bucket + DDOSGUARD_SKETCH_BUCKETS - 1) %
	DDOSGUARD_SKETCH_BUCKETS;

      snap = __atomic_load_n (&dm->cur, __ATOMIC_ACQUIRE);
      if (snap->enforce == DDOSGUARD_ENFORCE_OFF)
	goto expire;

      for (u32 vi = 0; vi < pool_len (dm->victim_pool); vi++)
	{
	  ddosguard_victim_t *v;
	  ddosguard_key_t sk, vk;
	  ddosguard_rule_key_t rk;
	  u8 proto = IP_PROTOCOL_TCP, attack = DDOSGUARD_ATTACK_NONE;
	  u16 dport = 0;
	  u32 rate, thr, src_n = 0;
	  u8 actions;
	  int hit = 0;

	  if (pool_is_free_index (dm->victim_pool, vi))
	    continue;
	  v = pool_elt_at_index (dm->victim_pool, vi);
	  vk = v->key;

	  /* 按检测点独立取速率，显式比较阈值，不依赖宏调用顺序 */
#define TRY_ATTACK(a, p)						\
	  do								\
	    {								\
	      if (attack == DDOSGUARD_ATTACK_NONE)			\
		{							\
		  thr = v->threshold_override[a] ?			\
		    v->threshold_override[a] : snap->cfg[a].threshold_pps; \
		  if (thr && snap->enabled[a] && a < 9 &&		\
		      victim_rate (dm, &vk, a, bucket) >= thr)		\
		    { attack = a; proto = (p); hit = 1; }		\
		}							\
	    }								\
	  while (0)
	  TRY_ATTACK (DDOSGUARD_ATTACK_SYN_FLOOD_DST, IP_PROTOCOL_TCP);
	  TRY_ATTACK (DDOSGUARD_ATTACK_UDP_FLOOD_DST, IP_PROTOCOL_UDP);
	  TRY_ATTACK (DDOSGUARD_ATTACK_ICMP_FLOOD_DST, IP_PROTOCOL_ICMP);
	  TRY_ATTACK (DDOSGUARD_ATTACK_TCP_FLAGS_FLOOD_DST, IP_PROTOCOL_TCP);
	  TRY_ATTACK (DDOSGUARD_ATTACK_AMPLIFY_RESP_FLOOD, IP_PROTOCOL_UDP);
	  TRY_ATTACK (DDOSGUARD_ATTACK_UDP_PORT_FLOOD_DST, IP_PROTOCOL_UDP);
#undef TRY_ATTACK

	  /* 未达任何阈值：不安装规则，不影响报文 */
	  if (!hit)
	    continue;

	  if (find_top_src (dm, &vk, &sk, &proto, &dport, &src_n) < 0)
	    clib_memset (&sk, 0, sizeof (sk));

	  actions = snap->cfg[attack].actions;
	  if (actions & DDOSGUARD_ACTION_BLOCK)
	    actions = (actions & ~DDOSGUARD_ACTION_BLOCK) |
	      DDOSGUARD_ACTION_DROP;

	  clib_memset (&rk, 0, sizeof (rk));
	  rk.fib_index = vk.fib_index;
	  clib_memcpy_fast (rk.victim, vk.addr, 16);
	  clib_memcpy_fast (rk.src, sk.addr, 16);
	  rk.proto = proto;
	  rk.af = vk.af;
	  rk.dport = 0;			/* victim 级通配规则 */
	  if (ddosguard_rule_add (&rk, attack, actions, snap->rule_ttl_s) == 0)
	    {
	      clib_bihash_kv_40_8_t kv;
	      ddosguard_rule_t *r;
	      clib_memset (&kv, 0, sizeof (kv));
	      clib_memcpy_fast (kv.key, &rk, sizeof (rk));
	      if (clib_bihash_search_40_8 (&dm->rule_by_key, &kv, &kv) == 0)
		{
		  r = pool_elt_at_index (dm->rule_pool, kv.value - 1);
		  if (actions & DDOSGUARD_ACTION_LIMIT)
		    __atomic_store_n (&r->tokens, snap->limit_pps_victim,
				      __ATOMIC_RELAXED);
		}
	    }
	  rate = victim_rate (dm, &vk, attack, bucket);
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

      /* 快照回收：结构性变更频率低，保留 barrier 作为安全回收点 */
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
    }
}

/* ---------------- 过期进程（常驻循环） ---------------- */
static uword
ddosguard_expire_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
			  vlib_frame_t *f)
{
  ddosguard_main_t *dm = &ddosguard_main;
  f64 now;
  u32 idx;

  for (;;)
    {
      vlib_process_wait_for_event_or_clock (vm, 0.1);
      vlib_process_get_events (vm, 0);
      now = unix_time_now ();
      if (now - dm->last_expire < 1.0)
	continue;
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
    }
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
  dm->epoch_s = (u32) unix_time_now ();
  __atomic_store_n (&dm->bucket, dm->epoch_s % DDOSGUARD_SKETCH_BUCKETS,
		    __ATOMIC_RELAXED);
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
      u64 bytes = (u64) DDOSGUARD_SKETCH_ELEMS * sizeof (u32);
      pt->victim = clib_mem_alloc_aligned (bytes, CLIB_CACHE_LINE_BYTES);
      pt->src = clib_mem_alloc_aligned (bytes, CLIB_CACHE_LINE_BYTES);
      clib_memset (pt->victim, 0, bytes);
      clib_memset (pt->src, 0, bytes);
    }

  ddosguard_cli_init (vm);
  return 0;
}

VLIB_INIT_FUNCTION (ddosguard_init) = {
  .runs_after = VLIB_INITS ("ip_main_init"),
};

VLIB_PLUGIN_REGISTER () = {
  .version = "26.10.0",
  .description = "ddosguard - anti DoS/DDoS plugin",
};

/* API handlers 与 hookup 在 ddosguard_api.c 中 */
