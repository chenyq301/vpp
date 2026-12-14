/*
 * SPDX-License-Identifier: Apache-2.0
 * scanguard_det.c - 本地（每 worker）distinct 检测（scanguard/01 §4.2）。
 *
 * 分组与元素：
 *   ip-sweep：分组 = 源地址，元素 = 目的地址；
 *   port-scan：分组 = （源，目的），元素 = 目的端口。
 * 每个分组维护按最近出现时间排序的双向链表（头部最旧）；窗口外的元素从头部弹出；
 * 元素个数 n 达到 max_rate 时触发（跳变计 triggered）。
 *
 * 索引：两张自研开放寻址哈希（sg_ht_t，线性探测、墓碑删除，墓碑过多时按池重建）。
 *   说明：早期版本使用 VPP 的 clib_bihash_16_8，单元验证中出现 add 成功但 search 不命中，
 *   原因未查明，故改用自研哈希（见 scanguard/01 §4.2 的实现记录）。
 *
 * 预算：每线程、每接口、每类的分组数 ≤ SG_SRC_TABLE_MAX；每线程元素数 ≤ SG_ELEM_BUDGET。
 * 耗尽：新元素不入表，计 table_full，已有元素的计数与触发不变（scanguard/01 §4.4）。
 */
#include <scanguard/scanguard.h>

#define SG_NONE_IDX (~0u)
#define SG_GROUP_HT_CAP 65536
#define SG_ELEM_HT_CAP 1048576

static inline u32
sg_hash (u64 k0, u64 k1)
{
  u64 h = k0 * 0x9E3779B97F4A7C15ULL ^ ((k1 + 0x632BE59BD9B4E019ULL) * 0xC2B2AE3D27D4EB4FULL);

  h ^= h >> 29;
  h *= 0xBF58476D1CE4E5B9ULL;
  h ^= h >> 32;
  return (u32) h;
}

static int
sg_ht_init (sg_ht_t *ht, u32 cap)
{
  ht->e = clib_mem_alloc_aligned (cap * sizeof (sg_hent_t), CLIB_CACHE_LINE_BYTES);
  if (!ht->e)
    return -1;
  clib_memset (ht->e, 0, cap * sizeof (sg_hent_t));
  ht->cap = cap;
  ht->n_live = 0;
  ht->n_tomb = 0;
  return 0;
}

static u32
sg_ht_find (sg_ht_t *ht, u64 k0, u64 k1)
{
  u32 i = sg_hash (k0, k1) & (ht->cap - 1), n;

  for (n = 0; n < ht->cap; n++, i = (i + 1) & (ht->cap - 1))
    {
      sg_hent_t *h = &ht->e[i];

      if (h->v == 0)
	return SG_NONE_IDX;
      if (h->v >= 2 && h->k0 == k0 && h->k1 == k1)
	return h->v - 2;
    }
  return SG_NONE_IDX;
}

/* 调用方保证键不存在。 */
static void
sg_ht_put (sg_ht_t *ht, u64 k0, u64 k1, u32 idx)
{
  u32 i = sg_hash (k0, k1) & (ht->cap - 1), n;

  for (n = 0; n < ht->cap; n++, i = (i + 1) & (ht->cap - 1))
    {
      sg_hent_t *h = &ht->e[i];

      if (h->v <= 1)
	{
	  if (h->v == 1)
	    ht->n_tomb--;
	  h->k0 = k0;
	  h->k1 = k1;
	  h->v = idx + 2;
	  ht->n_live++;
	  return;
	}
    }
}

static void
sg_ht_del (sg_ht_t *ht, u64 k0, u64 k1)
{
  u32 i = sg_hash (k0, k1) & (ht->cap - 1), n;

  for (n = 0; n < ht->cap; n++, i = (i + 1) & (ht->cap - 1))
    {
      sg_hent_t *h = &ht->e[i];

      if (h->v == 0)
	return;
      if (h->v >= 2 && h->k0 == k0 && h->k1 == k1)
	{
	  h->v = 1;
	  ht->n_live--;
	  ht->n_tomb++;
	  return;
	}
    }
}

static inline void
sg_ekeys (u64 *k0, u64 *k1, u32 ifx, u32 src, u32 gdst, u8 cls, u32 val)
{
  *k0 = ((u64) ifx << 32) | src;
  *k1 = ((u64) gdst << 32) | ((u64) val << 8) | cls;
}

/* 墓碑过多时按池重建两张哈希（池不变，仅重插键）。 */
static void
sg_ht_rebuild (sg_thread_t *t)
{
  sg_group_t *g;
  sg_elem_t *e;
  u64 k0, k1;

  clib_memset (t->group_ht.e, 0, t->group_ht.cap * sizeof (sg_hent_t));
  clib_memset (t->elem_ht.e, 0, t->elem_ht.cap * sizeof (sg_hent_t));
  t->group_ht.n_live = t->group_ht.n_tomb = 0;
  t->elem_ht.n_live = t->elem_ht.n_tomb = 0;

  pool_foreach (g, t->groups)
    {
      sg_gkeys (&k0, &k1, g->ifx, g->src, g->dst, g->cls);
      sg_ht_put (&t->group_ht, k0, k1, g - t->groups);
    }
  pool_foreach (e, t->elems)
    {
      g = pool_elt_at_index (t->groups, e->group);
      sg_ekeys (&k0, &k1, g->ifx, g->src, g->dst, g->cls, e->val);
      sg_ht_put (&t->elem_ht, k0, k1, e - t->elems);
    }
}

static void
sg_maybe_rebuild (sg_thread_t *t)
{
  if (t->group_ht.n_tomb > t->group_ht.cap / 4 ||
      t->elem_ht.n_tomb > t->elem_ht.cap / 4)
    sg_ht_rebuild (t);
}

int
sg_det_thread_init (u32 thread_index)
{
  sg_thread_t *t;

  if (thread_index > SG_AGG_IDX)
    return -1;
  t = &scanguard_main.th[thread_index];
  if (t->inited)
    return 0;
  if (sg_ht_init (&t->group_ht, SG_GROUP_HT_CAP) ||
      sg_ht_init (&t->elem_ht, SG_ELEM_HT_CAP))
    return -1;
  t->last_sweep = 0;
  t->tokens = 0;
  t->last_refill = 0;
  t->inited = 1;
  return 0;
}

static void
sg_elem_free (sg_thread_t *t, u32 gi, u32 ei)
{
  sg_group_t *g = pool_elt_at_index (t->groups, gi);
  sg_elem_t *e = pool_elt_at_index (t->elems, ei);
  u64 k0, k1;

  if (e->prev != SG_NONE_IDX)
    pool_elt_at_index (t->elems, e->prev)->next = e->next;
  else
    g->head = e->next;
  if (e->next != SG_NONE_IDX)
    pool_elt_at_index (t->elems, e->next)->prev = e->prev;
  else
    g->tail = e->prev;

  sg_ekeys (&k0, &k1, g->ifx, g->src, g->dst, g->cls, e->val);
  sg_ht_del (&t->elem_ht, k0, k1);
  g->n--;
  pool_put (t->elems, e);
}

static void
sg_group_free (sg_thread_t *t, u32 gi)
{
  sg_group_t *g = pool_elt_at_index (t->groups, gi);
  u64 k0, k1;

  sg_gkeys (&k0, &k1, g->ifx, g->src, g->dst, g->cls);
  sg_ht_del (&t->group_ht, k0, k1);
  t->n_groups[g->ifx][g->cls]--;
  pool_put (t->groups, g);
}

static void
sg_group_expire (sg_thread_t *t, u32 gi, f64 win_s, f64 now)
{
  sg_group_t *g = pool_elt_at_index (t->groups, gi);

  while (g->head != SG_NONE_IDX &&
	 pool_elt_at_index (t->elems, g->head)->ts < now - win_s)
    sg_elem_free (t, gi, g->head);
}

/*
 * 处理一个报文对某一类的计数。
 * 返回 1 表示该报文属于已触发分组（matched）；*transition 为 1 表示本报文使分组首次触发。
 */
u8
sg_detect (sg_thread_t *t, u32 ifx, u8 cls, const sg_attack_cfg_t *c, u32 src,
	   u32 gdst, u32 elem, f64 now, u8 *transition)
{
  sg_cnt_t *cnt = &t->cnt[ifx][cls];
  sg_group_t *g;
  sg_elem_t *e;
  u64 k0, k1;
  u32 gi, ei;
  f64 win_s = c->window_ms / 1000.0;

  *transition = 0;
  sg_gkeys (&k0, &k1, ifx, src, gdst, cls);
  gi = sg_ht_find (&t->group_ht, k0, k1);
  if (gi == SG_NONE_IDX)
    {
      if (t->n_groups[ifx][cls] >= SG_SRC_TABLE_MAX ||
	  t->group_ht.n_live >= t->group_ht.cap / 2)
	{
	  cnt->table_full++;
	  return 0;
	}
      pool_get_zero (t->groups, g);
      gi = g - t->groups;
      g->ifx = ifx;
      g->src = src;
      g->dst = gdst;
      g->cls = cls;
      g->used = 1;
      g->head = g->tail = SG_NONE_IDX;
      g->n = 0;
      t->n_groups[ifx][cls]++;
      sg_ht_put (&t->group_ht, k0, k1, gi);
    }

  sg_group_expire (t, gi, win_s, now);

  sg_ekeys (&k0, &k1, ifx, src, gdst, cls, elem);
  ei = sg_ht_find (&t->elem_ht, k0, k1);
  if (ei != SG_NONE_IDX)
    {
      /* 已见过：移到尾部（最新），刷新时间 */
      e = pool_elt_at_index (t->elems, ei);
      g = pool_elt_at_index (t->groups, gi);
      if (g->tail != ei)
	{
	  if (e->prev != SG_NONE_IDX)
	    pool_elt_at_index (t->elems, e->prev)->next = e->next;
	  else
	    g->head = e->next;
	  pool_elt_at_index (t->elems, e->next)->prev = e->prev;
	  e->prev = g->tail;
	  e->next = SG_NONE_IDX;
	  pool_elt_at_index (t->elems, g->tail)->next = ei;
	  g->tail = ei;
	}
      e->ts = now;
    }
  else
    {
      if (pool_elts (t->elems) >= SG_ELEM_BUDGET ||
	  t->elem_ht.n_live >= t->elem_ht.cap / 2)
	{
	  cnt->table_full++;
	  goto out;
	}
      pool_get_zero (t->elems, e);
      ei = e - t->elems;
      g = pool_elt_at_index (t->groups, gi);
      e->group = gi;
      e->val = elem;
      e->ts = now;
      e->next = SG_NONE_IDX;
      e->prev = g->tail;
      if (g->tail != SG_NONE_IDX)
	pool_elt_at_index (t->elems, g->tail)->next = ei;
      else
	g->head = ei;
      g->tail = ei;
      g->n++;
      sg_ht_put (&t->elem_ht, k0, k1, ei);
      if (t != &scanguard_main.th[SG_AGG_IDX])
	sg_dist_push (t, ifx, cls, src, gdst, elem, now);
    }

out:
  g = pool_elt_at_index (t->groups, gi);
  if (g->n >= c->max_rate)
    {
      if (!g->triggered)
	{
	  g->triggered = 1;
	  cnt->triggered++;
	  *transition = 1;
	}
      cnt->matched++;
      sg_maybe_rebuild (t);
      return 1;
    }
  g->triggered = 0;
  sg_maybe_rebuild (t);
  return 0;
}

/* 周期清理（由所属 worker 调用，约每秒一次）：弹出过期元素，释放空分组。 */
void
sg_det_sweep (sg_thread_t *t, f64 now)
{
  sg_group_t *g;
  u32 *dead = 0;
  u32 i;

  pool_foreach (g, t->groups)
    {
      u32 gi = g - t->groups;
      f64 win_s = scanguard_main.cfg[g->ifx][g->cls].window_ms / 1000.0;

      sg_group_expire (t, gi, win_s, now);
      if (g->n == 0)
	vec_add1 (dead, gi);
    }
  for (i = 0; i < vec_len (dead); i++)
    sg_group_free (t, dead[i]);
  vec_free (dead);
  sg_maybe_rebuild (t);
}

/* 告警：令牌桶 + 每线程 SPSC 环（worker 生产，主线程进程消费）。 */
void
sg_alert_emit (sg_thread_t *t, u32 ifx, u8 cls, u8 action, u32 src, u32 dst,
	       u16 dport, u32 count, f64 now)
{
  sg_cnt_t *cnt = &t->cnt[ifx][cls];
  u32 workers = scanguard_main.n_threads > 1 ? scanguard_main.n_threads - 1 : 1;
  f64 rate = scanguard_main.alert_rate_per_s / (f64) workers;
  u32 head, tail;
  sg_alert_t *a;

  if (rate < 1)
    rate = 1;
  if (t->last_refill == 0)
    {
      /* 首次：令牌桶置满（一秒突发量） */
      t->last_refill = now;
      t->tokens = rate;
    }
  t->tokens += (now - t->last_refill) * rate;
  if (t->tokens > rate)
    t->tokens = rate;
  t->last_refill = now;

  head = __atomic_load_n (&t->ring_head, __ATOMIC_RELAXED);
  tail = __atomic_load_n (&t->ring_tail, __ATOMIC_ACQUIRE);
  if (t->tokens < 1 || head - tail >= SG_ALERT_RING)
    {
      cnt->alert_dropped++;
      return;
    }
  t->tokens -= 1;
  a = &t->ring[head % SG_ALERT_RING];
  a->kind = 0;
  a->cap = 0;
  a->hyst = 0;
  a->cls = cls;
  a->action = action;
  a->ifx = ifx;
  a->src = src;
  a->dst = dst;
  a->dport = dport;
  a->count = count;
  a->ts = now;
  __atomic_store_n (&t->ring_head, head + 1, __ATOMIC_RELEASE);
  cnt->alerted++;
}

/* worker：上报 DISTINCT 事件（SPSC；满则丢弃并计 dist_dropped）。 */
void
sg_dist_push (sg_thread_t *t, u32 ifx, u8 cls, u32 src, u32 gdst, u32 elem, f64 now)
{
  u32 head = __atomic_load_n (&t->ev_head, __ATOMIC_RELAXED);
  u32 tail = __atomic_load_n (&t->ev_tail, __ATOMIC_ACQUIRE);
  sg_dist_t *e;

  if (head - tail >= SG_EV_RING)
    {
      t->cnt[ifx][cls].dist_dropped++;
      return;
    }
  e = &t->ev[head % SG_EV_RING];
  e->ifx = ifx;
  e->cls = cls;
  e->src = src;
  e->gdst = gdst;
  e->elem = elem;
  e->ts = now;
  __atomic_store_n (&t->ev_head, head + 1, __ATOMIC_RELEASE);
}

