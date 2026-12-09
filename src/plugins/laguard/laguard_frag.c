/*
 * SPDX-License-Identifier: Apache-2.0
 * laguard_frag.c - IPv4/IPv6 分片组表（Teardrop 与分片异常判定）
 *
 * 算法（01-方案设计-v4.3.md §4.3.2）：
 *   1) 每个分片一律先做入口检查（与组是否存在无关）：
 *        len == 0                -> FRAG_ZERO_LEN
 *        off + len > 65535       -> FRAG_TOO_LONG (v4) / 65535 (v6 同口径)
 *        more && len % 8 != 0    -> FRAG_ALIGN
 *        v6 原子分片 (off==0&&!more) -> ATOMIC_FRAG
 *   2) 查组：blocked 组 -> TEARDROP；否则与已有区间比较：
 *        完全重复 -> FRAG_DUPLICATE
 *        相交     -> TEARDROP 并置 blocked（后续同 key 分片一律处置）
 *   3) 插入/合并区间。
 *
 * 生命周期：超时后若 seen_last==0 记 FRAG_HOLE；blocked 组保留 tombstone_ttl_ms。
 */
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <laguard/laguard.h>

/* 从 vlib_main 取本线程状态；线程索引统一映射为 vm->thread_index + 1（0 位留给主线程）。 */
always_inline laguard_per_thread_t *
laguard_pt (vlib_main_t *vm)
{
  return &laguard_main.per_thread[vm->thread_index];
}

/*
 * 区间向量插入：保持 first 升序，并把"首尾相接或重叠"的区间合并。
 *
 * 前置条件：调用方已确认 first..last 不与任何已有区间"相交"
 * （相交会走 Teardrop/duplicate 分支）。这里只处理相邻合并。
 *
 * 合并规则（只在真正相邻时合并，避免误判）：
 *   已有 [a,b]，新 [c,d]：
 *     b + 1 == c   → 合并为 [a,d]
 *     d + 1 == a   → 合并为 [c,b]
 */
static void
laguard_range_insert (laguard_group_t *g, u32 first, u32 last)
{
  int i;

  for (i = 0; i < vec_len (g->ranges); i++)
    {
      laguard_range_t *r = &g->ranges[i];

      if (r->last + 1 == first)	/* 新区间接在已有区间之后 */
	{
	  r->last = last;
	  goto try_merge_next;
	}
      if (last + 1 == r->first)	/* 新区间接在已有区间之前 */
	{
	  r->first = first;
	  goto try_merge_prev;
	}
      if (first < r->first)
	break;
    }

  /* 插入到 i 位置，保持升序 */
  vec_insert (g->ranges, 1, i);
  g->ranges[i].first = first;
  g->ranges[i].last = last;
  return;

try_merge_next:
  /* 合并后可能与下一个区间相接 */
  if (i + 1 < vec_len (g->ranges) && g->ranges[i].last + 1 == g->ranges[i + 1].first)
    {
      g->ranges[i].last = g->ranges[i + 1].last;
      vec_del1 (g->ranges, i + 1);
    }
  return;

try_merge_prev:
  /* 合并后可能与上一个区间相接 */
  if (i > 0 && g->ranges[i - 1].last + 1 == g->ranges[i].first)
    {
      g->ranges[i - 1].last = g->ranges[i].last;
      vec_del1 (g->ranges, i);
    }
  return;
}

/* 组为空时回收；cnt 为 ranges 残留，用于统计。 */
static void
laguard_group_free (laguard_per_thread_t *pt, laguard_group_t *g)
{
  clib_bihash_kv_48_8_t kv;

  clib_memset (&kv, 0, sizeof (kv));
  clib_memcpy (kv.key, g->key.as_u64, sizeof (kv.key));
  clib_bihash_add_del_48_8 (&pt->by_key, &kv, 0 /* del */);

  vec_free (g->ranges);
  pool_put (pt->pool, g);
}

/* 逐出最旧组（LRU 近似：扫一遍找 last_heard 最小）。 */
static void
laguard_group_evict_oldest (laguard_per_thread_t *pt)
{
  laguard_group_t *g, *oldest = NULL;

  pool_foreach (g, pt->pool)
  {
    if (!oldest || g->last_heard < oldest->last_heard)
      oldest = g;
  }
  if (oldest)
    {
      laguard_group_free (pt, oldest);
      pt->groups_evicted++;
    }
}

/* 查找组；返回 NULL 表示不存在。 */
static laguard_group_t *
laguard_group_find (laguard_per_thread_t *pt, laguard_group_key_t *key)
{
  clib_bihash_kv_48_8_t kv;
  u64 *v;

  clib_memset (&kv, 0, sizeof (kv));
  clib_memcpy (kv.key, key->as_u64, sizeof (kv.key));

  if (clib_bihash_search_48_8 (&pt->by_key, &kv, &kv))
    return NULL;

  v = (u64 *) &kv.value;
  if (*v >= pool_len (pt->pool) || pool_is_free_index (pt->pool, *v))
    return NULL;		/* 防御：bihash 里残留了已释放的索引 */
  return pool_elt_at_index (pt->pool, *v);
}

/* 新建组并加入 bihash；成功返回组指针。 */
static laguard_group_t *
laguard_group_create (laguard_main_t *lm, laguard_per_thread_t *pt,
		      laguard_group_key_t *key)
{
  clib_bihash_kv_48_8_t kv;
  laguard_group_t *g;
  laguard_snapshot_t *s;

  s = __atomic_load_n (&lm->cur, __ATOMIC_ACQUIRE);
  if (pool_elts (pt->pool) >= s->g.max_groups)
    laguard_group_evict_oldest (pt);

  pool_get (pt->pool, g);
  clib_memset (g, 0, sizeof (*g));
  g->key = *key;
  g->last_heard = vlib_time_now (lm->vlib_main);
  g->ctx_id = (u32) (g - pt->pool);

  clib_memset (&kv, 0, sizeof (kv));
  clib_memcpy (kv.key, key->as_u64, sizeof (kv.key));
  kv.value = (u64) g->ctx_id;
  clib_bihash_add_del_48_8 (&pt->by_key, &kv, 1 /* add */);
  return g;
}

/*
 * 分片跟踪主入口。
 *
 * 返回 0 表示"已记录/无异常"，*hit 表示命中的攻击（LAGUARD_ATTACK_NONE 表示没有）。
 * 调用方（数据面）根据 *hit 取接口配置的 actions 并执行动作。
 */
int
laguard_frag_track (vlib_main_t *vm, laguard_per_thread_t *pt,
		    laguard_group_key_t *key, u32 off, u32 len, int more,
		    laguard_attack_t *hit)
{
  laguard_main_t *lm = &laguard_main;
  laguard_group_t *g;
  laguard_range_t *r;
  u32 last;
  u32 i;
  int is_v6 = (key->af == AF_IP6);

  /* more 必须是 0/1：ip4 侧调用方已用 !! 归一化；v6 的 ip6_frag_hdr_more
   * 本身返回 0/1。这里再兜底一次，避免位掩码值导致 len%8 误判。 */
  more = !!more;

  *hit = LAGUARD_ATTACK_NONE;

  /* ---- 1) 入口检查：每个分片都查（B4） ---- */
  if (len == 0)
    {
      *hit = LAGUARD_ATTACK_FRAG_ZERO_LEN;
      return 0;
    }
  if (!is_v6 && ((u64) off + len > 65535))
    {
      *hit = LAGUARD_ATTACK_FRAG_TOO_LONG;
      return 0;
    }
  if (is_v6 && ((u64) off + len > 65535))
    {
      *hit = LAGUARD_ATTACK_PING_OF_DEATH_V6;
      return 0;
    }
  if (more && (len % 8) != 0)
    {
      *hit = LAGUARD_ATTACK_FRAG_ALIGN;
      return 0;
    }
  if (is_v6 && off == 0 && !more)
    {
      *hit = LAGUARD_ATTACK_ATOMIC_FRAG;
      return 0;
    }

  last = off + len - 1;

  /* ---- 2) 查组 ---- */
  g = laguard_group_find (pt, key);

  if (g && g->blocked)
    {
      /* 已被判为攻击：后续同 key 分片一律处置（B2） */
      g->last_heard = vlib_time_now (vm);
      *hit = is_v6 ? LAGUARD_ATTACK_TEARDROP_V6 : LAGUARD_ATTACK_TEARDROP;
      return 0;
    }

  if (g == NULL)
    {
      g = laguard_group_create (lm, pt, key);
      if (g == NULL)
	{
	  pt->error_counters[LAGUARD_ERROR_FRAG_NO_BUF]++;
	  return -1;
	}
      laguard_range_insert (g, off, last);
      g->n_frag = 1;
      pt->total_fragments++;
    }
  else
    {
      /* 与已有区间比较 */
      for (i = 0; i < vec_len (g->ranges); i++)
	{
	  r = &g->ranges[i];
	  if (off > r->last || last < r->first)
	    continue;

	  if (off == r->first && last == r->last)
	    {
	      /* 完全重复 */
	      *hit = LAGUARD_ATTACK_FRAG_DUPLICATE;
	      return 0;
	    }

	  /* 相交：置 blocked 并记录（去掉 blocked_ranges，仅保留标志） */
	  g->blocked = 1;
	  g->last_heard = vlib_time_now (vm);
	  *hit = is_v6 ? LAGUARD_ATTACK_TEARDROP_V6 : LAGUARD_ATTACK_TEARDROP;
	  return 0;
	}

      laguard_range_insert (g, off, last);
      g->n_frag++;
      g->last_heard = vlib_time_now (vm);
    }

  if (!more)
    {
      g->seen_last = 1;
      g->last_packet_octet = last;
    }
  return 0;
}

/*
 * 过期推进（由 laguard-expire-process 每 expire_interval_ms 调一次）。
 *
 * 规则：
 *   - 未 blocked 且超时：若 seen_last==0 记 FRAG_HOLE（只统计），然后释放；
 *   - blocked 组：超时后置 tombstone，再保留 tombstone_ttl_ms，期间刷新 last_heard；
 *   - tombstone 到期：释放。
 */
void
laguard_frag_expire (vlib_main_t *vm, laguard_per_thread_t *pt)
{
  laguard_main_t *lm = &laguard_main;
  laguard_snapshot_t *s;
  laguard_group_t *g;
  f64 now = vlib_time_now (vm);
  laguard_group_t **dead = NULL;
  int i;

  s = __atomic_load_n (&lm->cur, __ATOMIC_ACQUIRE);

  pool_foreach (g, pt->pool)
  {
    if (now - g->last_heard < (f64) s->g.group_timeout_ms / 1000.0)
      continue;

    if (g->blocked)
      {
	if (!g->tombstone)
	  {
	    g->tombstone = 1;
	    g->last_heard = now;
	    continue;
	  }
	if (now - g->last_heard < (f64) s->g.tombstone_ttl_ms / 1000.0)
	  continue;
      }
    else if (!g->seen_last)
      {
	pt->attack_counters[LAGUARD_ATTACK_FRAG_HOLE]++;
      }

    vec_add1 (dead, g);
  }

  for (i = 0; i < vec_len (dead); i++)
    laguard_group_free (pt, dead[i]);
  vec_free (dead);
}

/* 清空某线程的全部组（CLI clear / API group_flush）。 */
void
laguard_frag_flush (vlib_main_t *vm, u32 sw_if_index, u8 af)
{
  laguard_per_thread_t *pt = laguard_pt (vm);
  laguard_group_t *g;
  laguard_group_t **dead = NULL;
  int i;

  pool_foreach (g, pt->pool)
  {
    if (af != 0xff && g->key.af != af)
      continue;
    /* sw_if_index 不在 key 里（组跨接口按 5 元组聚合），
     * 因此 sw_if_index 过滤只在单接口维度"尽力"：~0 时全清。 */
    if (sw_if_index != ~0)
      continue;
    vec_add1 (dead, g);
  }
  for (i = 0; i < vec_len (dead); i++)
    laguard_group_free (pt, dead[i]);
  vec_free (dead);
}
