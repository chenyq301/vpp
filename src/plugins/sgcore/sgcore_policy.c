/*
 * SPDX-License-Identifier: Apache-2.0
 * sgcore_policy.c - 源策略控制面（P1）。
 *
 * 全部写入在主线程，经 sg_txn_enter()/sg_txn_leave() 串行化（01 §3.2）。
 * 地址约定：控制面接口与表键使用网络序原始值（与数据面 ip4 头一致）；
 * 前缀控制副本与掩码运算使用主机序。
 *
 * 顺序约束（01 §3.4、§4.4、v0.5 批量规则）：
 *   新增 allow：先控制副本，后 mtrie；
 *   删除 allow：先 mtrie（按长度从长到短，cover 排除已从 mtrie 删除的条目），
 *               统一等待一次安全点，最后清控制副本。
 */
#include <sgcore/sgcore.h>
#include <vnet/ip/ip.h>
#include <vnet/ip/ip4_mtrie.h>
#include <vnet/ip/ip4.h>
#include <vnet/interface.h>
#include <vlib/unix/plugin.h>
#include <errno.h>
#include <string.h>

sgcore_main_t sgcore_main;

/* urpf_get_mode(af, dir, sw_if_index) 返回 urpf_mode_t（1 字节）。 */
typedef u8 (*sg_urpf_get_mode_fn_t) (int af, int dir, u32 sw_if_index);
#define SG_URPF_STRICT 2

static inline u32
sg_mask (u32 len)
{
  return len ? (0xffffffffu << (32 - len)) : 0;
}

static inline u32
sg_net2h (u32 net)
{
  return clib_net_to_host_u32 (net);
}

static inline u32
sg_h2net (u32 h)
{
  return clib_host_to_net_u32 (h);
}

int
sg_txn_enter (void)
{
  if (sgcore_main.txn_active)
    {
      sgcore_main.txn_reentry++;
      return -EBUSY;
    }
  sgcore_main.txn_active = 1;
  return 0;
}

void
sg_txn_leave (void)
{
  sgcore_main.txn_active = 0;
}

int
sg_reason_ok (const char *r)
{
  size_t n, i;

  if (!r)
    return -EINVAL;
  n = strlen (r);
  if (n < 1 || n > SG_REASON_MAX)
    return -EINVAL;
  for (i = 0; i < n; i++)
    if (r[i] <= 0x20 || r[i] >= 0x7f)
      return -EINVAL;
  return 0;
}

u64
sg_cfg_get (void)
{
  return __atomic_load_n (&sgcore_main.cfg, __ATOMIC_ACQUIRE);
}

static void
sg_cfg_update (u64 clear, u64 set)
{
  u64 old = sg_cfg_get (), nw;

  nw = (old & ~clear) | set;
  nw &= 0xffffffffull;
  nw |= ((old >> SG_CFG_VERSION_SHIFT) + 1) << SG_CFG_VERSION_SHIFT;
  __atomic_store_n (&sgcore_main.cfg, nw, __ATOMIC_RELEASE);
}

/* ---------------- 全局开关与参数 ---------------- */

int
sg_auto_mitigation_set (u8 on, const char *reason)
{
  int rv = sg_reason_ok (reason);

  if (rv)
    return rv;
  rv = sg_txn_enter ();
  if (rv)
    return rv;
  sg_cfg_update (SG_CFG_AUTO_MITIGATION, on ? SG_CFG_AUTO_MITIGATION : 0);
  sg_txn_leave ();
  return 0;
}

int
sg_block_policy_set (u8 auto_block, u8 gate_mask, const char *reason)
{
  int rv = sg_reason_ok (reason);
  u64 set = 0;

  if (rv)
    return rv;
  if (gate_mask & 0x01)
    return -ENOSYS; /* SYN_COMPLETE：P1 未实现（01 §6.1） */
  if (gate_mask & ~0x02)
    return -EINVAL;
  if (gate_mask & 0x02)
    set |= SG_CFG_GATE_URPF_STRICT;
  if (auto_block)
    set |= SG_CFG_AUTO_BLOCK;
  rv = sg_txn_enter ();
  if (rv)
    return rv;
  sg_cfg_update (SG_CFG_AUTO_BLOCK | SG_CFG_GATE_MASK, set);
  sg_txn_leave ();
  return 0;
}

int
sg_global_set (u32 verdict_cap, const char *reason)
{
  int rv = sg_reason_ok (reason);

  if (rv)
    return rv;
  if (verdict_cap < 1 || verdict_cap > SG_VERDICT_CAP_MAX)
    return -EINVAL;
  rv = sg_txn_enter ();
  if (rv)
    return rv;
  sgcore_main.verdict_cap = verdict_cap;
  sgcore_main.verdict.max_live = verdict_cap;
  sg_txn_leave ();
  return 0;
}

/* ---------------- 前缀控制副本 ---------------- */

static int
pfx_host_bits_ok (u32 addr_h, u8 len)
{
  return len <= 32 && (addr_h & ~sg_mask (len)) == 0;
}

static int
pfx_find (sg_pfx_t *arr, u32 n, u32 addr_h, u8 len)
{
  u32 i;

  for (i = 0; i < n; i++)
    if (arr[i].used && arr[i].len == len && arr[i].addr == addr_h)
      return (int) i;
  return -1;
}

static int
pfx_free_slot (sg_pfx_t *arr, u32 n)
{
  u32 i;

  for (i = 0; i < n; i++)
    if (!arr[i].used)
      return (int) i;
  return -1;
}

/* 地址是否被任一有效前缀覆盖。 */
static int
pfx_covers (sg_pfx_t *arr, u32 n, u32 addr_h)
{
  u32 i;

  for (i = 0; i < n; i++)
    if (arr[i].used && (addr_h & sg_mask (arr[i].len)) == arr[i].addr)
      return 1;
  return 0;
}

/* 块表中是否有主机落在给定前缀之内（manual allow 与 block 冲突检查）。 */
static int
block_in_prefix (u32 addr_h, u8 len)
{
  u32 i;
  sg_blk_arr_t *a =
    atomic_load_explicit (&sgcore_main.block.arr, memory_order_relaxed);

  for (i = 0; i < a->cap; i++)
    {
      uint64_t w = atomic_load_explicit (&a->slot[i], memory_order_relaxed);

      if (SG_BLK_STATE (w) == SG_BLK_VALID &&
	  (sg_net2h (SG_BLK_ADDR (w)) & sg_mask (len)) == addr_h)
	return 1;
    }
  return 0;
}

/*
 * 从 mtrie 删除 allow 条目 idx。cover 为仍在 mtrie 中的最长严格较短前缀
 * （dying_gone 的条目不计入），无则 cover=0/adj=0。
 */
static void
allow_mtrie_del (u32 idx)
{
  sg_pfx_t *e = &sgcore_main.allow[idx];
  int best = -1;
  u32 i;
  u8 cl = 0;
  u32 ca = 0;

  for (i = 0; i < SG_ALLOW_MAX; i++)
    {
      sg_pfx_t *c = &sgcore_main.allow[i];

      if (i == idx || !c->used || c->dying_gone)
	continue;
      if (c->len < e->len && (e->addr & sg_mask (c->len)) == c->addr &&
	  (best < 0 || c->len > sgcore_main.allow[best].len))
	best = (int) i;
    }
  if (best >= 0)
    {
      cl = sgcore_main.allow[best].len;
      ca = (u32) best + 1;
    }
  ip4_mtrie_16_route_del (sgcore_main.allow_mtrie,
			  &(ip4_address_t){ .as_u32 = sg_h2net (e->addr) },
			  e->len, idx + 1, cl, ca);
  e->dying_gone = 1;
}

static u32
exp_abs (u32 expire_min)
{
  return expire_min ? sgcore_main.now_s + 60 * expire_min : 0;
}

/* ---------------- allow ---------------- */

int
sg_allow_add (u32 addr_net, u8 len, u32 expire_min, const char *reason)
{
  u32 addr = sg_net2h (addr_net);
  int idx, rv;
  sg_pfx_t *e;

  rv = sg_reason_ok (reason);
  if (rv)
    return rv;
  if (!pfx_host_bits_ok (addr, len) || expire_min > 1000)
    return -EINVAL;
  rv = sg_txn_enter ();
  if (rv)
    return rv;

  idx = pfx_find (sgcore_main.allow, SG_ALLOW_MAX, addr, len);
  if (idx >= 0)
    {
      e = &sgcore_main.allow[idx];
      e->expire_s = exp_abs (expire_min);
      strncpy (e->reason, reason, SG_REASON_MAX);
      sg_txn_leave ();
      return 0;
    }
  if (block_in_prefix (addr, len))
    {
      sg_txn_leave ();
      return -EEXIST; /* manual allow 与 block 冲突（05 §4.3） */
    }
  idx = pfx_free_slot (sgcore_main.allow, SG_ALLOW_MAX);
  if (idx < 0)
    {
      sg_txn_leave ();
      return -ENOSPC;
    }
  e = &sgcore_main.allow[idx];
  e->used = 1;
  e->dying = 0;
  e->dying_gone = 0;
  e->len = len;
  e->addr = addr;
  e->expire_s = exp_abs (expire_min);
  strncpy (e->reason, reason, SG_REASON_MAX);
  /* 先控制副本（已写入），后 mtrie（01 §3.4） */
  ip4_mtrie_16_route_add (sgcore_main.allow_mtrie,
			  &(ip4_address_t){ .as_u32 = sg_h2net (addr) }, len,
			  (u32) idx + 1);
  sg_txn_leave ();
  return 0;
}

int
sg_allow_del (u32 addr_net, u8 len, const char *reason)
{
  u32 addr = sg_net2h (addr_net);
  int idx, rv;

  rv = sg_reason_ok (reason);
  if (rv)
    return rv;
  if (!pfx_host_bits_ok (addr, len))
    return -EINVAL;
  rv = sg_txn_enter ();
  if (rv)
    return rv;
  idx = pfx_find (sgcore_main.allow, SG_ALLOW_MAX, addr, len);
  if (idx < 0)
    {
      sg_txn_leave ();
      return -ENOENT;
    }
  allow_mtrie_del ((u32) idx);	    /* 1. mtrie 先删除 */
  vlib_worker_wait_one_loop ();	    /* 2. 安全点等待 */
  sgcore_main.allow[idx].used = 0;  /* 3. 控制副本后删除 */
  sgcore_main.allow[idx].dying_gone = 0;
  sg_txn_leave ();
  return 0;
}

/* 批量清除 allow：先逐条从 mtrie 删除（长前缀优先，cover 正确），安全点等待一次，再清空控制副本。 */
int
sg_allow_clear (const char *reason)
{
  u32 i;
  int rv = sg_reason_ok (reason);

  if (rv)
    return rv;
  rv = sg_txn_enter ();
  if (rv)
    return rv;
  for (i = 0; i < SG_ALLOW_MAX; i++)
    if (sgcore_main.allow[i].used)
      sgcore_main.allow[i].dying = 1;
  for (;;)
    {
      int best = -1;

      for (i = 0; i < SG_ALLOW_MAX; i++)
	{
	  sg_pfx_t *e = &sgcore_main.allow[i];

	  if (e->used && e->dying && !e->dying_gone &&
	      (best < 0 || e->len > sgcore_main.allow[best].len))
	    best = (int) i;
	}
      if (best < 0)
	break;
      allow_mtrie_del ((u32) best);
    }
  vlib_worker_wait_one_loop ();
  for (i = 0; i < SG_ALLOW_MAX; i++)
    {
      sg_pfx_t *e = &sgcore_main.allow[i];

      e->used = 0;
      e->dying = 0;
      e->dying_gone = 0;
    }
  sg_txn_leave ();
  return 0;
}

/* ---------------- protect（仅控制副本） ---------------- */

int
sg_protect_clear (const char *reason)
{
  u32 i;
  int rv = sg_reason_ok (reason);

  if (rv)
    return rv;
  rv = sg_txn_enter ();
  if (rv)
    return rv;
  for (i = 0; i < SG_PROTECT_MAX; i++)
    sgcore_main.protect[i].used = 0;
  sg_txn_leave ();
  return 0;
}

/* 节点错误计数（allow / block 命中）：各线程合计，主线程读取（统计用，允许轻微滞后）。 */
u64
sg_node_error_sum (u32 err)
{
  vlib_main_t *vm = vlib_get_main ();
  vlib_node_t *n = vlib_get_node_by_name (vm, (u8 *) "sgcore-policy-ip4");
  u64 sum = 0;
  u32 i;

  if (!n)
    return 0;
  for (i = 0; i < vec_len (vlib_global_main.vlib_mains); i++)
    {
      vlib_main_t *m = vlib_global_main.vlib_mains[i];
      u32 idx = n->error_heap_index + err;

      if (m && idx < vec_len (m->error_main.counters))
	sum += m->error_main.counters[idx];
    }
  return sum;
}

int
sg_protect_add (u32 addr_net, u8 len, const char *reason)
{
  u32 addr = sg_net2h (addr_net);
  int idx, rv;
  sg_pfx_t *e;

  rv = sg_reason_ok (reason);
  if (rv)
    return rv;
  if (!pfx_host_bits_ok (addr, len))
    return -EINVAL;
  rv = sg_txn_enter ();
  if (rv)
    return rv;
  idx = pfx_find (sgcore_main.protect, SG_PROTECT_MAX, addr, len);
  if (idx < 0)
    idx = pfx_free_slot (sgcore_main.protect, SG_PROTECT_MAX);
  if (idx < 0)
    {
      sg_txn_leave ();
      return -ENOSPC;
    }
  e = &sgcore_main.protect[idx];
  e->used = 1;
  e->len = len;
  e->addr = addr;
  e->expire_s = 0;
  strncpy (e->reason, reason, SG_REASON_MAX);
  sg_txn_leave ();
  return 0;
}

int
sg_protect_del (u32 addr_net, u8 len, const char *reason)
{
  u32 addr = sg_net2h (addr_net);
  int idx, rv;

  rv = sg_reason_ok (reason);
  if (rv)
    return rv;
  rv = sg_txn_enter ();
  if (rv)
    return rv;
  idx = pfx_find (sgcore_main.protect, SG_PROTECT_MAX, addr, len);
  if (idx < 0)
    {
      sg_txn_leave ();
      return -ENOENT;
    }
  sgcore_main.protect[idx].used = 0;
  sg_txn_leave ();
  return 0;
}

int
sg_policy_covers (u32 addr_net)
{
  u32 a = sg_net2h (addr_net);

  return pfx_covers (sgcore_main.allow, SG_ALLOW_MAX, a) ||
	 pfx_covers (sgcore_main.protect, SG_PROTECT_MAX, a);
}

/* ---------------- block 冷数据（SDK-4，主线程） ---------------- */

static sg_bmeta_t *
bmeta_find (u32 addr_net)
{
  u32 i;

  for (i = 0; i < ARRAY_LEN (sgcore_main.bmeta); i++)
    if (sgcore_main.bmeta[i].used && sgcore_main.bmeta[i].addr == addr_net)
      return &sgcore_main.bmeta[i];
  return NULL;
}

/* 写入或更新：首次写入决定 origin 与 owner（D-H），之后更新 reason 与计数。 */
static void
bmeta_put (u32 addr_net, u8 origin, u8 owner, u8 attack, const char *reason)
{
  sg_bmeta_t *e = bmeta_find (addr_net);
  u32 i;

  if (!e)
    {
      for (i = 0; i < ARRAY_LEN (sgcore_main.bmeta); i++)
	if (!sgcore_main.bmeta[i].used)
	  {
	    e = &sgcore_main.bmeta[i];
	    break;
	  }
      if (!e)
	return;
      clib_memset (e, 0, sizeof (*e));
      e->used = 1;
      e->origin = origin;
      e->owner = owner;
      e->attack = attack;
      e->addr = addr_net;
    }
  e->count++;
  strncpy (e->reason, reason, SG_REASON_MAX);
  e->reason[SG_REASON_MAX] = '\0';
}

static void
bmeta_del (u32 addr_net)
{
  sg_bmeta_t *e = bmeta_find (addr_net);

  if (e)
    e->used = 0;
}

/* 块表中已不存在（过期或删除）的冷数据随之清理。 */
static void
bmeta_prune (void)
{
  sg_blk_arr_t *a = atomic_load_explicit (&sgcore_main.block.arr, memory_order_relaxed);
  u32 i;

  for (i = 0; i < ARRAY_LEN (sgcore_main.bmeta); i++)
    {
      sg_bmeta_t *e = &sgcore_main.bmeta[i];

      if (e->used && sg_blk_find (a, e->addr) < 0)
	e->used = 0;
    }
}

/* ---------------- block（手工与自动共用表） ---------------- */

int
sg_block_add (u32 addr_net, u32 expire_min, const char *reason)
{
  int rv = sg_reason_ok (reason);

  if (rv)
    return rv;
  if (expire_min > 1000)
    return -EINVAL;
  rv = sg_txn_enter ();
  if (rv)
    return rv;
  if (sg_policy_covers (addr_net))
    {
      sg_txn_leave ();
      return -EEXIST;
    }
  rv = sg_blk_put (&sgcore_main.block, addr_net, exp_abs (expire_min));
  if (!rv)
    bmeta_put (addr_net, SG_ORIGIN_MANUAL, SG_OWNER_MANUAL, SG_ATTACK_ANY, reason);
  sg_txn_leave ();
  return rv;
}

/* 批量清除块表（按来源）：SG_CLEAR_MANUAL、SG_CLEAR_AUTO 或 SG_CLEAR_ALL。 */
int
sg_block_clear (u8 scope, const char *reason)
{
  u32 i;
  int rv = sg_reason_ok (reason);

  if (rv)
    return rv;
  if (scope > SG_CLEAR_ALL)
    return -EINVAL;
  rv = sg_txn_enter ();
  if (rv)
    return rv;
  for (i = 0; i < ARRAY_LEN (sgcore_main.bmeta); i++)
    {
      sg_bmeta_t *e = &sgcore_main.bmeta[i];

      if (!e->used || (scope != SG_CLEAR_ALL && e->origin != scope))
	continue;
      (void) sg_blk_del (&sgcore_main.block, e->addr);
      e->used = 0;
    }
  sg_txn_leave ();
  return 0;
}

int
sg_block_del (u32 addr_net, const char *reason)
{
  int rv = sg_reason_ok (reason);

  if (rv)
    return rv;
  rv = sg_txn_enter ();
  if (rv)
    return rv;
  rv = sg_blk_del (&sgcore_main.block, addr_net);
  if (!rv)
    bmeta_del (addr_net);
  sg_txn_leave ();
  return rv;
}

/* ---------------- 持久 DROP 裁决 ---------------- */

int
sg_verdict_clear_range (u8 all, u32 sw_if_index, u8 attack, u32 src_net,
			const char *reason)
{
  sg_varr_t *a;
  u32 i;
  int rv = sg_reason_ok (reason);

  if (rv)
    return rv;
  rv = sg_txn_enter ();
  if (rv)
    return rv;
  a = atomic_load_explicit (&sgcore_main.verdict.arr, memory_order_relaxed);
  for (i = 0; i < a->cap; i++)
    {
      sg_vrec_t *p = atomic_load_explicit (&a->slot[i], memory_order_relaxed);

      if (!p || p == SG_VTOMB)
	continue;
      if (!all && sw_if_index != ~0u && p->ifx != sw_if_index)
	continue;
      if (!all && attack != SG_ATTACK_ANY && p->cls != attack)
	continue;
      if (!all && src_net && p->src != src_net)
	continue;
      (void) sg_vt_del (&sgcore_main.verdict, p->ifx, p->cls, p->src, p->dst);
    }
  rv = sg_vt_reclaim (&sgcore_main.verdict);
  sg_txn_leave ();
  return rv;
}

int
sg_retention_set (u32 audit_retain, u32 hyst_pct, const char *reason)
{
  int rv = sg_reason_ok (reason);

  if (rv)
    return rv;
  if (audit_retain < 1 || audit_retain > SG_AUDIT_RETAIN_MAX)
    return -EINVAL;
  if (hyst_pct < 1 || hyst_pct > SG_VERDICT_HYST_MAX)
    return -EINVAL;
  rv = sg_txn_enter ();
  if (rv)
    return rv;
  sgcore_main.audit_retain = audit_retain;
  sgcore_main.verdict_hyst_pct = hyst_pct;
  sg_txn_leave ();
  return 0;
}

/* 满表状态迟滞：达到上限进入 FULL；降到上限的 (100 - hyst)% 以下才恢复（01 §8.3，C-21）。 */
static void
verdict_state_update (void)
{
  u32 cap = sgcore_main.verdict_cap;
  u32 live = sgcore_main.verdict.live;

  if (!sgcore_main.verdict_full && live >= cap)
    {
      sgcore_main.verdict_full = 1;
      clib_warning ("sgcore: DROP verdict table full (cap %u)", cap);
    }
  else if (sgcore_main.verdict_full &&
	   live * 100 <= cap * (100 - sgcore_main.verdict_hyst_pct))
    {
      sgcore_main.verdict_full = 0;
      clib_warning ("sgcore: DROP verdict table recovered (live %u)", live);
    }
}

/* ---------------- 过期 ---------------- */

int
sg_expire_sweep (u32 now_s)
{
  u32 n_allow = 0, i;
  int rv;

  (void) sg_blk_expire (&sgcore_main.block, now_s);
  bmeta_prune ();

  rv = sg_txn_enter ();
  if (rv)
    return rv;
  /* 标记到期 allow，按长度从长到短删除 mtrie 叶子（cover 随之正确） */
  for (i = 0; i < SG_ALLOW_MAX; i++)
    {
      sg_pfx_t *e = &sgcore_main.allow[i];

      if (e->used && e->expire_s && e->expire_s <= now_s)
	{
	  e->dying = 1;
	  e->dying_gone = 0;
	  n_allow++;
	}
    }
  if (n_allow)
    {
      for (;;)
	{
	  int best = -1;

	  for (i = 0; i < SG_ALLOW_MAX; i++)
	    {
	      sg_pfx_t *e = &sgcore_main.allow[i];

	      if (e->used && e->dying && !e->dying_gone &&
		  (best < 0 || e->len > sgcore_main.allow[best].len))
		best = (int) i;
	    }
	  if (best < 0)
	    break;
	  allow_mtrie_del ((u32) best);
	}
      vlib_worker_wait_one_loop ();
      for (i = 0; i < SG_ALLOW_MAX; i++)
	{
	  sg_pfx_t *e = &sgcore_main.allow[i];

	  if (e->used && e->dying)
	    {
	      e->used = 0;
	      e->dying = 0;
	      e->dying_gone = 0;
	    }
	}
    }
  sg_txn_leave ();
  return (int) n_allow;
}

/* ---------------- uRPF 轮询（1 s） ---------------- */

void
sg_urpf_poll (void)
{
  sg_urpf_get_mode_fn_t fn = sgcore_main.urpf_get_mode_fn;
  u32 i, n;

  n = vec_len (vnet_get_main ()->interface_main.sw_interfaces);
  if (n > ARRAY_LEN (sgcore_main.urpf_ok))
    n = ARRAY_LEN (sgcore_main.urpf_ok);
  for (i = 0; i < n; i++)
    sgcore_main.urpf_ok[i] =
      fn ? (fn (AF_IP4, VLIB_RX, i) == SG_URPF_STRICT) : 0;
}

/* ---------------- 请求环 ---------------- */

__clib_export int
sgcore_request_push (sg_req_t *req)
{
  u32 ti = vlib_get_thread_index ();
  sg_ring_t *r;

  if (ti >= vec_len (sgcore_main.rings))
    return -EINVAL; /* 环未分配（线程数未就绪）：不越界写 */
  r = &sgcore_main.rings[ti];
  u32 head = __atomic_load_n (&r->head, __ATOMIC_RELAXED);
  u32 tail = __atomic_load_n (&r->tail, __ATOMIC_ACQUIRE);

  if (head - tail >= SG_REQ_RING)
    {
      r->dropped++;
      return -ENOSPC;
    }
  r->slot[head % SG_REQ_RING] = *req;
  r->pushed++;
  __atomic_store_n (&r->head, head + 1, __ATOMIC_RELEASE);
  return 0;
}

u64
sgcore_req_pushed (void)
{
  u64 n = 0;
  u32 t;

  for (t = 0; t < vec_len (sgcore_main.rings); t++)
    n += sgcore_main.rings[t].pushed;
  return n;
}

u64
sgcore_req_dropped (void)
{
  u64 n = 0;
  u32 t;

  for (t = 0; t < vec_len (sgcore_main.rings); t++)
    n += sgcore_main.rings[t].dropped;
  return n;
}

/* 记录按接口的 BLOCK 拒绝原因（0 表示最近一次请求已生效）。 */
static void
blk_deny_set (u32 sw, u8 code)
{
  if (sw < ARRAY_LEN (sgcore_main.block_deny))
    sgcore_main.block_deny[sw] = code;
}

static void
req_handle (sg_req_t *q)
{
  if (q->type == SG_REQ_VERDICT)
    {
      int rv = sg_vt_put (&sgcore_main.verdict, q->sw_if_index, q->attack,
			  q->src, q->dst, (u64) q->now_s * 1000);
      if (rv == -ENOSPC)
	{
	  sgcore_main.verdict_drop_rejected++;
	  sgcore_main.table_full++;
	}
      return;
    }
  if (q->type == SG_REQ_BLOCK)
    {
      u64 cfg = sg_cfg_get ();

      if (!(cfg & SG_CFG_AUTO_BLOCK))
	{
	  sgcore_main.gate_denied++;
	  blk_deny_set (q->sw_if_index, SG_DENY_GATE);
	  return;
	}
      if (sg_policy_covers (q->src))
	{
	  sgcore_main.policy_skip++;
	  blk_deny_set (q->sw_if_index, SG_DENY_POLICY);
	  return;
	}
      if ((cfg & SG_CFG_GATE_URPF_STRICT) &&
	  !(q->sw_if_index < ARRAY_LEN (sgcore_main.urpf_ok) &&
	    sgcore_main.urpf_ok[q->sw_if_index]))
	{
	  sgcore_main.urpf_denied++;
	  blk_deny_set (q->sw_if_index, SG_DENY_URPF);
	  return;
	}
      if (sg_blk_put (&sgcore_main.block, q->src,
		      exp_abs (q->block_min)))
	{
	  sgcore_main.table_full++;
	  blk_deny_set (q->sw_if_index, SG_DENY_TABLE);
	  return;
	}
      bmeta_put (q->src, SG_ORIGIN_AUTO, SG_OWNER_SCANGUARD, SG_ATTACK_ANY,
		 "scanguard-block");
      blk_deny_set (q->sw_if_index, 0);
    }
}

void
sg_drain_rings (vlib_main_t *vm)
{
  u32 t, n = vec_len (sgcore_main.rings);

  for (t = 0; t < n; t++)
    {
      sg_ring_t *r = &sgcore_main.rings[t];
      u32 tail = r->tail;

      while (tail != __atomic_load_n (&r->head, __ATOMIC_ACQUIRE))
	{
	  req_handle (&r->slot[tail % SG_REQ_RING]);
	  tail++;
	  __atomic_store_n (&r->tail, tail, __ATOMIC_RELEASE);
	}
    }
  verdict_state_update ();
  (void) vm;
}

/* ---------------- 初始化 ---------------- */

/*
 * 请求环按线程数分配。必须在 worker 启动之后（start_workers）分配：
 * 插件 init 早于线程创建，此时 vlib_get_n_threads() 只有主线程（见 sgcore_plugin.c）。
 */
int
sg_rings_alloc (void)
{
  vec_validate_aligned (sgcore_main.rings, vlib_get_n_threads () - 1,
			CLIB_CACHE_LINE_BYTES);
  return 0;
}


int
sg_policy_init (vlib_main_t *vm)
{
  sgcore_main_t *sm = &sgcore_main;
  int rv;

  sm->vlib_main = vm;
  sm->cfg = SG_CFG_DEFAULT;
  sm->verdict_cap = SG_VERDICT_CAP_DEFAULT;
  sm->audit_retain = SG_AUDIT_RETAIN_DEFAULT;
  sm->verdict_hyst_pct = SG_VERDICT_HYST_DEFAULT;

  sm->allow_mtrie =
    clib_mem_alloc_aligned (sizeof (*sm->allow_mtrie), CLIB_CACHE_LINE_BYTES);
  if (!sm->allow_mtrie)
    return -ENOMEM;
  ip4_mtrie_16_init (sm->allow_mtrie);

  rv = sg_blk_init (&sm->block, SG_BLOCK_SLOTS);
  if (rv)
    return rv;
  rv = sg_vt_init (&sm->verdict, SG_VERDICT_SLOTS, SG_VERDICT_CAP_DEFAULT);
  if (rv)
    return rv;

  sm->urpf_get_mode_fn =
    vlib_get_plugin_symbol ("urpf_plugin.so", "urpf_get_mode");
  if (!sm->urpf_get_mode_fn)
    clib_warning ("sgcore: urpf_get_mode not found; BLOCK gate denies");
  return 0;
}

/* ---------------- 导出给 scanguard（sgcore/01 §5.2、§7.3） ---------------- */

__clib_export int
sgcore_request_verdict (u32 sw_if_index, u8 attack, u32 src, u32 dst)
{
  sg_req_t req;

  clib_memset (&req, 0, sizeof (req));
  req.type = SG_REQ_VERDICT;
  req.attack = attack;
  req.sw_if_index = sw_if_index;
  req.src = src;
  req.dst = dst;
  req.now_s = sgcore_main.now_s;
  return sgcore_request_push (&req);
}

__clib_export int
sgcore_request_block (u32 sw_if_index, u32 src, u32 block_min)
{
  sg_req_t req;

  clib_memset (&req, 0, sizeof (req));
  req.type = SG_REQ_BLOCK;
  req.sw_if_index = sw_if_index;
  req.src = src;
  req.block_min = block_min;
  req.now_s = sgcore_main.now_s;
  return sgcore_request_push (&req);
}

__clib_export int
sgcore_auto_block_on (void)
{
  return !!(sg_cfg_get () & SG_CFG_AUTO_BLOCK);
}

/* P-3：按接口的最近一次 BLOCK 拒绝原因（SG_SUSP_* 数值，0 为无）。 */
__clib_export u8
sgcore_block_deny_reason (u32 sw_if_index)
{
  if (sw_if_index >= ARRAY_LEN (sgcore_main.block_deny))
    return 0;
  return sgcore_main.block_deny[sw_if_index];
}

/* C-20：当前审计保留条数（scanguard 审计环的容量上限，SG_SUSP 不适用）。 */
__clib_export u32
sgcore_audit_retain (void)
{
  return sgcore_main.audit_retain;
}

__clib_export int
sgcore_auto_mitigation_on (void)
{
  return !!(sg_cfg_get () & SG_CFG_AUTO_MITIGATION);
}

/* 裁决表用量（P-7）：live/cap/满标志/恢复迟滞百分比。 */
__clib_export void
sgcore_verdict_usage (u32 *live, u32 *cap, u8 *full, u32 *hyst)
{
  *live = sgcore_main.verdict.live;
  *cap = sgcore_main.verdict_cap;
  *full = sgcore_main.verdict_full;
  *hyst = sgcore_main.verdict_hyst_pct;
}

__clib_export int
sgcore_verdict_clear (u8 all, u32 sw_if_index, u8 attack, u32 src,
		      const char *reason)
{
  return sg_verdict_clear_range (all, sw_if_index, attack, src, reason);
}
