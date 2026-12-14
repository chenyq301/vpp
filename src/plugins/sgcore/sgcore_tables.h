/*
 * sgcore_tables.h（由 sgcore/poc/sg_tables.h 同步，已 static inline）- sgcore 的 block 表（单字原子槽位）与 verdict 表（指针替换）。
 *
 * 与 VPP 无关的纯 C 实现，便于单元测试；插件中通过 SG_WAIT_SAFE() 接入
 * vlib_worker_wait_one_loop()（见 01 §4.4、§8.2）。
 *
 * 并发约定：
 *   - 所有写者（insert、del、expire、rebuild、reclaim）只在主线程、事务内调用；
 *   - 读者（lookup）可在任意 worker 上无锁调用；
 *   - 数组、记录的释放必须在 SG_WAIT_SAFE() 之后。
 */
#ifndef SG_TABLES_H
#define SG_TABLES_H

#include <errno.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef SG_WAIT_SAFE
#define SG_WAIT_SAFE() ((void) 0)
#endif

static inline uint32_t
sg_hash32 (uint32_t x)
{
  x ^= x >> 16;
  x *= 0x7feb352du;
  x ^= x >> 15;
  x *= 0x846ca68bu;
  x ^= x >> 16;
  return x;
}

/* ====================== block 表 ====================== */

/* 槽位编码：bit0-31 地址；bit32-33 状态；bit34-63 过期秒（0 = 永久） */
#define SG_BLK_EMPTY 0u
#define SG_BLK_VALID 1u
#define SG_BLK_TOMB 2u

#define SG_BLK_ENC(addr, st, exp)                                             \
  ((uint64_t) (addr) | ((uint64_t) (st) << 32) | ((uint64_t) (exp) << 34))
#define SG_BLK_ADDR(w) ((uint32_t) (w))
#define SG_BLK_STATE(w) ((unsigned) (((w) >> 32) & 3u))
#define SG_BLK_EXP(w) ((uint32_t) ((w) >> 34))

typedef struct
{
  _Atomic uint64_t *slot;
  uint32_t cap; /* 2 的幂 */
} sg_blk_arr_t;

typedef struct
{
  _Atomic (sg_blk_arr_t *) arr;
  uint32_t live;	/* VALID 数量（写者维护） */
  uint32_t tomb;	/* TOMBSTONE 数量（写者维护） */
  uint32_t max_live;	/* 负载上限 */
  uint32_t rebuilds;	/* 统计 */
} sg_blk_t;

static inline sg_blk_arr_t *
sg_blk_arr_new (uint32_t cap)
{
  sg_blk_arr_t *a = calloc (1, sizeof (*a));

  if (!a)
    return NULL;
  a->slot = calloc (cap, sizeof (*a->slot));
  if (!a->slot)
    {
      free (a);
      return NULL;
    }
  a->cap = cap;
  return a;
}

static inline void
sg_blk_arr_free (sg_blk_arr_t *a)
{
  if (!a)
    return;
  free (a->slot);
  free (a);
}

static inline int
sg_blk_init (sg_blk_t *t, uint32_t cap)
{
  sg_blk_arr_t *a = sg_blk_arr_new (cap);

  if (!a)
    return -ENOMEM;
  atomic_init (&t->arr, a);
  t->live = t->tomb = 0;
  t->max_live = cap / 2;
  t->rebuilds = 0;
  return 0;
}

/* 释放（仅在无读者时调用）。 */
static inline void
sg_blk_destroy (sg_blk_t *t)
{
  sg_blk_arr_free (atomic_load_explicit (&t->arr, memory_order_relaxed));
  atomic_store_explicit (&t->arr, NULL, memory_order_relaxed);
}

/* 读者：无锁查找。返回 true 表示命中且未过期。 */
static inline bool
sg_blk_lookup (sg_blk_t *t, uint32_t addr, uint32_t now_s)
{
  sg_blk_arr_t *a = atomic_load_explicit (&t->arr, memory_order_acquire);
  uint32_t mask = a->cap - 1, i = sg_hash32 (addr) & mask, n;

  for (n = 0; n < a->cap; n++, i = (i + 1) & mask)
    {
      uint64_t w = atomic_load_explicit (&a->slot[i], memory_order_acquire);
      unsigned st = SG_BLK_STATE (w);

      if (st == SG_BLK_EMPTY)
	return false;
      if (st == SG_BLK_VALID && SG_BLK_ADDR (w) == addr)
	{
	  uint32_t exp = SG_BLK_EXP (w);
	  return exp == 0 || exp > now_s;
	}
    }
  return false;
}

/* 写者：查找 addr 所在的槽位下标；未找到返回 -1。 */
static inline int64_t
sg_blk_find (sg_blk_arr_t *a, uint32_t addr)
{
  uint32_t mask = a->cap - 1, i = sg_hash32 (addr) & mask, n;

  for (n = 0; n < a->cap; n++, i = (i + 1) & mask)
    {
      uint64_t w = atomic_load_explicit (&a->slot[i], memory_order_relaxed);
      unsigned st = SG_BLK_STATE (w);

      if (st == SG_BLK_EMPTY)
	return -1;
      if (st == SG_BLK_VALID && SG_BLK_ADDR (w) == addr)
	return (int64_t) i;
    }
  return -1;
}

static inline int sg_blk_rebuild (sg_blk_t *t);

/* 写者：添加或更新。新增时受 max_live 限制。 */
static inline int
sg_blk_put (sg_blk_t *t, uint32_t addr, uint32_t exp_s)
{
  sg_blk_arr_t *a = atomic_load_explicit (&t->arr, memory_order_relaxed);
  uint32_t mask = a->cap - 1, i = sg_hash32 (addr) & mask, n;
  int64_t first_free = -1;
  bool free_is_tomb = false;

  for (n = 0; n < a->cap; n++, i = (i + 1) & mask)
    {
      uint64_t w = atomic_load_explicit (&a->slot[i], memory_order_relaxed);
      unsigned st = SG_BLK_STATE (w);

      if (st == SG_BLK_VALID && SG_BLK_ADDR (w) == addr)
	{
	  atomic_store_explicit (&a->slot[i],
				 SG_BLK_ENC (addr, SG_BLK_VALID, exp_s),
				 memory_order_release);
	  return 0;
	}
      if (st == SG_BLK_TOMB && first_free < 0)
	{
	  first_free = i;
	  free_is_tomb = true;
	}
      if (st == SG_BLK_EMPTY)
	{
	  if (first_free < 0)
	    first_free = i;
	  break;
	}
    }
  if (t->live >= t->max_live)
    return -ENOSPC;
  if (first_free < 0)
    return -ENOSPC;
  atomic_store_explicit (&a->slot[first_free],
			 SG_BLK_ENC (addr, SG_BLK_VALID, exp_s),
			 memory_order_release);
  t->live++;
  if (free_is_tomb)
    t->tomb--;
  return 0;
}

/* 写者：删除。TOMBSTONE 不回退为 EMPTY，保证探测链不断。 */
static inline int
sg_blk_del (sg_blk_t *t, uint32_t addr)
{
  sg_blk_arr_t *a = atomic_load_explicit (&t->arr, memory_order_relaxed);
  int64_t i = sg_blk_find (a, addr);

  if (i < 0)
    return -ENOENT;
  atomic_store_explicit (&a->slot[i], SG_BLK_ENC (addr, SG_BLK_TOMB, 0),
			 memory_order_release);
  t->live--;
  t->tomb++;
  if (t->tomb > a->cap / 4)
    return sg_blk_rebuild (t);
  return 0;
}

/* 写者：过期清理，把过期 VALID 改为 TOMBSTONE。返回清理数量。 */
static inline uint32_t
sg_blk_expire (sg_blk_t *t, uint32_t now_s)
{
  sg_blk_arr_t *a = atomic_load_explicit (&t->arr, memory_order_relaxed);
  uint32_t i, n = 0;

  for (i = 0; i < a->cap; i++)
    {
      uint64_t w = atomic_load_explicit (&a->slot[i], memory_order_relaxed);
      uint32_t exp;

      if (SG_BLK_STATE (w) != SG_BLK_VALID)
	continue;
      exp = SG_BLK_EXP (w);
      if (exp != 0 && exp <= now_s)
	{
	  atomic_store_explicit (&a->slot[i],
				 SG_BLK_ENC (SG_BLK_ADDR (w), SG_BLK_TOMB, 0),
				 memory_order_release);
	  t->live--;
	  t->tomb++;
	  n++;
	}
    }
  if (t->tomb > a->cap / 4)
    (void) sg_blk_rebuild (t);
  return n;
}

/* 写者：重建。新数组只含 VALID 条目；发布后等待安全点，再释放旧数组。 */
static inline int
sg_blk_rebuild (sg_blk_t *t)
{
  sg_blk_arr_t *old = atomic_load_explicit (&t->arr, memory_order_relaxed);
  sg_blk_arr_t *nw = sg_blk_arr_new (old->cap);
  uint32_t i, mask;

  if (!nw)
    return -ENOMEM;
  mask = nw->cap - 1;
  for (i = 0; i < old->cap; i++)
    {
      uint64_t w = atomic_load_explicit (&old->slot[i], memory_order_relaxed);
      uint32_t j, addr;

      if (SG_BLK_STATE (w) != SG_BLK_VALID)
	continue;
      addr = SG_BLK_ADDR (w);
      j = sg_hash32 (addr) & mask;
      while (SG_BLK_STATE (atomic_load_explicit (&nw->slot[j],
						 memory_order_relaxed)) !=
	     SG_BLK_EMPTY)
	j = (j + 1) & mask;
      atomic_store_explicit (&nw->slot[j], w, memory_order_relaxed);
    }
  atomic_store_explicit (&t->arr, nw, memory_order_release);
  SG_WAIT_SAFE ();
  sg_blk_arr_free (old);
  t->tomb = 0;
  t->rebuilds++;
  return 0;
}

/* ====================== verdict 表 ====================== */

typedef struct
{
  uint32_t ifx;
  uint8_t cls;
  uint32_t src;
  uint32_t dst;
  uint64_t since_ms;
  _Atomic uint64_t hits;
} sg_vrec_t;

#define SG_VTOMB ((sg_vrec_t *) 1)

typedef struct
{
  _Atomic (sg_vrec_t *) *slot;
  uint32_t cap;
} sg_varr_t;

typedef struct
{
  _Atomic (sg_varr_t *) arr;
  uint32_t live;
  uint32_t tomb;
  uint32_t max_live; /* verdict_drop_cap */
  sg_vrec_t **retire;
  uint32_t nretire, capretire;
  uint32_t rebuilds;
} sg_vt_t;

static inline uint32_t
sg_vkey_hash (uint32_t ifx, uint8_t cls, uint32_t src, uint32_t dst)
{
  return sg_hash32 (sg_hash32 (src ^ sg_hash32 (dst)) ^ (ifx * 31u) ^ cls);
}

static inline sg_varr_t *
sg_varr_new (uint32_t cap)
{
  sg_varr_t *a = calloc (1, sizeof (*a));

  if (!a)
    return NULL;
  a->slot = calloc (cap, sizeof (*a->slot));
  if (!a->slot)
    {
      free (a);
      return NULL;
    }
  a->cap = cap;
  return a;
}

static inline int
sg_vt_init (sg_vt_t *t, uint32_t cap, uint32_t max_live)
{
  sg_varr_t *a = sg_varr_new (cap);

  if (!a)
    return -ENOMEM;
  atomic_init (&t->arr, a);
  t->live = t->tomb = 0;
  t->max_live = max_live;
  t->retire = NULL;
  t->nretire = t->capretire = 0;
  t->rebuilds = 0;
  return 0;
}

/* 读者：无锁查找。命中时原子加 hits。 */
static inline sg_vrec_t *
sg_vt_lookup (sg_vt_t *t, uint32_t ifx, uint8_t cls, uint32_t src, uint32_t dst)
{
  sg_varr_t *a = atomic_load_explicit (&t->arr, memory_order_acquire);
  uint32_t mask = a->cap - 1, i = sg_vkey_hash (ifx, cls, src, dst) & mask, n;

  for (n = 0; n < a->cap; n++, i = (i + 1) & mask)
    {
      sg_vrec_t *p = atomic_load_explicit (&a->slot[i], memory_order_acquire);

      if (!p)
	return NULL;
      if (p == SG_VTOMB)
	continue;
      if (p->ifx == ifx && p->cls == cls && p->src == src && p->dst == dst)
	{
	  atomic_fetch_add_explicit (&p->hits, 1, memory_order_relaxed);
	  return p;
	}
    }
  return NULL;
}

static inline int64_t
sg_vt_find (sg_varr_t *a, uint32_t ifx, uint8_t cls, uint32_t src, uint32_t dst)
{
  uint32_t mask = a->cap - 1, i = sg_vkey_hash (ifx, cls, src, dst) & mask, n;

  for (n = 0; n < a->cap; n++, i = (i + 1) & mask)
    {
      sg_vrec_t *p = atomic_load_explicit (&a->slot[i], memory_order_relaxed);

      if (!p)
	return -1;
      if (p == SG_VTOMB)
	continue;
      if (p->ifx == ifx && p->cls == cls && p->src == src && p->dst == dst)
	return (int64_t) i;
    }
  return -1;
}

static inline int sg_vt_rebuild (sg_vt_t *t);

/* 写者：新增裁决。已存在返回 -EEXIST；达到上限返回 -ENOSPC（满表）。 */
static inline int
sg_vt_put (sg_vt_t *t, uint32_t ifx, uint8_t cls, uint32_t src, uint32_t dst,
	   uint64_t since_ms)
{
  sg_varr_t *a = atomic_load_explicit (&t->arr, memory_order_relaxed);
  uint32_t mask = a->cap - 1, i = sg_vkey_hash (ifx, cls, src, dst) & mask, n;
  int64_t first_free = -1;
  bool free_is_tomb = false;
  sg_vrec_t *r;

  if (sg_vt_find (a, ifx, cls, src, dst) >= 0)
    return -EEXIST;
  if (t->live >= t->max_live)
    return -ENOSPC;
  for (n = 0; n < a->cap; n++, i = (i + 1) & mask)
    {
      sg_vrec_t *p = atomic_load_explicit (&a->slot[i], memory_order_relaxed);

      if (p == SG_VTOMB && first_free < 0)
	{
	  first_free = i;
	  free_is_tomb = true;
	}
      if (!p)
	{
	  if (first_free < 0)
	    first_free = i;
	  break;
	}
    }
  if (first_free < 0)
    return -ENOSPC;
  r = calloc (1, sizeof (*r));
  if (!r)
    return -ENOMEM;
  r->ifx = ifx;
  r->cls = cls;
  r->src = src;
  r->dst = dst;
  r->since_ms = since_ms;
  atomic_init (&r->hits, 0);
  atomic_store_explicit (&a->slot[first_free], r, memory_order_release);
  t->live++;
  if (free_is_tomb)
    t->tomb--;
  return 0;
}

static inline int
sg_vt_push_retire (sg_vt_t *t, sg_vrec_t *r)
{
  if (t->nretire == t->capretire)
    {
      uint32_t nc = t->capretire ? t->capretire * 2 : 64;
      sg_vrec_t **nr = realloc (t->retire, nc * sizeof (*nr));

      if (!nr)
	return -ENOMEM;
      t->retire = nr;
      t->capretire = nc;
    }
  t->retire[t->nretire++] = r;
  return 0;
}

/* 释放（仅在无读者时调用）：含待回收记录。 */
static inline void
sg_vt_destroy (sg_vt_t *t)
{
  sg_varr_t *a = atomic_load_explicit (&t->arr, memory_order_relaxed);
  uint32_t i;

  for (i = 0; i < a->cap; i++)
    {
      sg_vrec_t *p = atomic_load_explicit (&a->slot[i], memory_order_relaxed);

      if (p && p != SG_VTOMB)
	free (p);
    }
  for (i = 0; i < t->nretire; i++)
    free (t->retire[i]);
  free (t->retire);
  free (a->slot);
  free (a);
  atomic_store_explicit (&t->arr, NULL, memory_order_relaxed);
}

/* 写者：删除。记录进入待回收列表，槽位改为 TOMBSTONE。 */
static inline int
sg_vt_del (sg_vt_t *t, uint32_t ifx, uint8_t cls, uint32_t src, uint32_t dst)
{
  sg_varr_t *a = atomic_load_explicit (&t->arr, memory_order_relaxed);
  int64_t i = sg_vt_find (a, ifx, cls, src, dst);
  sg_vrec_t *r;
  int rv;

  if (i < 0)
    return -ENOENT;
  r = atomic_load_explicit (&a->slot[i], memory_order_relaxed);
  atomic_store_explicit (&a->slot[i], SG_VTOMB, memory_order_release);
  t->live--;
  t->tomb++;
  rv = sg_vt_push_retire (t, r);
  if (rv)
    return rv;
  return 0;
}

/*
 * 写者：统一回收。一批删除完成后调用一次：等待安全点，释放待回收记录；
 * TOMBSTONE 比例超过 25% 时重建槽位数组。
 */
static inline int
sg_vt_reclaim (sg_vt_t *t)
{
  sg_varr_t *a = atomic_load_explicit (&t->arr, memory_order_relaxed);
  uint32_t i;

  if (t->nretire)
    {
      SG_WAIT_SAFE ();
      for (i = 0; i < t->nretire; i++)
	free (t->retire[i]);
      t->nretire = 0;
    }
  if (t->tomb > a->cap / 4)
    return sg_vt_rebuild (t);
  return 0;
}

/* 写者：重建。只复制指针，记录本身不动；发布后等待安全点，释放旧数组。 */
static inline int
sg_vt_rebuild (sg_vt_t *t)
{
  sg_varr_t *old = atomic_load_explicit (&t->arr, memory_order_relaxed);
  sg_varr_t *nw = sg_varr_new (old->cap);
  uint32_t i, mask;

  if (!nw)
    return -ENOMEM;
  mask = nw->cap - 1;
  for (i = 0; i < old->cap; i++)
    {
      sg_vrec_t *p = atomic_load_explicit (&old->slot[i], memory_order_relaxed);
      uint32_t j;

      if (!p || p == SG_VTOMB)
	continue;
      j = sg_vkey_hash (p->ifx, p->cls, p->src, p->dst) & mask;
      while (atomic_load_explicit (&nw->slot[j], memory_order_relaxed))
	j = (j + 1) & mask;
      atomic_store_explicit (&nw->slot[j], p, memory_order_relaxed);
    }
  atomic_store_explicit (&t->arr, nw, memory_order_release);
  SG_WAIT_SAFE ();
  free (old->slot);
  free (old);
  t->tomb = 0;
  t->rebuilds++;
  return 0;
}

#endif /* SG_TABLES_H */
