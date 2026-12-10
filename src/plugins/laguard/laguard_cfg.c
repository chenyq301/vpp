/*
 * SPDX-License-Identifier: Apache-2.0
 * laguard_cfg.c - 配置模型、快照发布、接口子网表
 *
 * 职责（对应 01-方案设计-v4.3.md §4.5）：
 *   1) 配置单元的读写：attack_enable_disable / attack_set_action / interface_set；
 *   2) 快照的 clone / publish，以及"待释放"队列（真正 free 在 alert-process 的 barrier 内）；
 *   3) 特征弧启停：接口 enabled_bitmap 0<->非0 时插入/移除 laguard 节点（保留组表与计数）；
 *   4) Smurf 判定用的接口子网表：通过 ip4/ip6 add_del_interface_address_callbacks 维护。
 *
 * 并发模型：
 *   - 写：只允许在主线程（API handler / CLI / process），持 cfg_lock；
 *   - 读：数据面 __atomic_load_n(..., ACQUIRE)，不加锁；
 *   - 旧快照：只入队 to_free，由 alert-process 在 vlib_worker_thread_barrier_sync 内释放。
 */
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/feature/feature.h>
#include <vnet/l2/l2_input.h>
#include <vnet/interface.h>
#include <laguard/laguard.h>

laguard_main_t laguard_main;

/* 特征弧名（顺序与 laguard_main.node_index[] / LAGUARD_ARC_* 一致） */
static const char *laguard_arcs[LAGUARD_ARC_MAX] = {
  "ip4-unicast",
  "ip4-multicast",
  "ip4-local",
  "ip6-unicast",
  "ip6-multicast",
  "ip6-local",
  "l2-input-ip4",
  "l2-input-ip6",
};

static const char *laguard_nodes[LAGUARD_ARC_MAX] = {
  "laguard-ip4",
  "laguard-ip4-mcast",
  "laguard-ip4-local",
  "laguard-ip6",
  "laguard-ip6-mcast",
  "laguard-ip6-local",
  "laguard-l2_ip4",
  "laguard-l2_ip6",
};

/* ---------------- 快照 ---------------- */

/* 克隆一份快照（含 ifcfg 的深拷贝）；失败返回 NULL。 */
laguard_snapshot_t *
laguard_snapshot_clone (laguard_snapshot_t *s)
{
  laguard_snapshot_t *n;
  u32 i, n_if;

  n = clib_mem_alloc (sizeof (*n));
  if (!n)
    return NULL;
  clib_memset (n, 0, sizeof (*n));

  n->g = s->g;

  /* 深拷贝 ifcfg：先按原长度 vec_validate，再逐个复制。
   * 注意 vec_validate 会把 _vec_len 改成 len+1，所以必须用 n_if-1。 */
  n_if = vec_len (s->ifcfg);
  if (n_if)
    {
      vec_validate (n->ifcfg, n_if - 1);
      for (i = 0; i < n_if; i++)
	n->ifcfg[i] = s->ifcfg[i];
    }
  else
    n->ifcfg = 0;

  return n;
}

/* 释放快照（只能在 worker barrier 内调用）。 */
void
laguard_snapshot_free (laguard_snapshot_t *s)
{
  if (!s)
    return;
  vec_free (s->ifcfg);
  clib_mem_free (s);
}

/*
 * 发布新快照：原子替换 cur，并把旧快照入 to_free 队列。
 *
 * 注意（A4 / R1 相关）：
 *   - 这里【绝不】直接 free 旧快照；数据面可能正持有它；
 *   - to_free 的入队（本节，主线程）与出队（alert-process，主线程）都在主线程，
 *     因此不需要额外加锁；但 cfg_lock 仍保护 cur 的替换顺序。
 */
void
laguard_snapshot_publish (laguard_main_t *lm, laguard_snapshot_t *s)
{
  laguard_snapshot_t *old;

  clib_spinlock_lock (&lm->cfg_lock);
  s->gen = ++lm->gen;
  old = __atomic_exchange_n (&lm->cur, s, __ATOMIC_ACQ_REL);
  if (old)
    vec_add1 (lm->to_free, old);
  clib_spinlock_unlock (&lm->cfg_lock);
}

/* ---------------- 特征弧启停 ---------------- */

/*
 * 根据接口当前 enabled_bitmap 决定是否插入/移除特征节点。
 *
 * 规则（01 §5）：
 *   - bitmap == 0：该接口不插入任何 laguard 节点（零开销）；
 *   - bitmap != 0：6 个节点全部插入（各节点内部再按位图逐攻击判定）。
 *
 * 注意（C8）：去使能时只移除 arc，不清组表、不清计数。
 */
/*
 * 接口是否处于 L2 桥接模式。
 *
 * 判据（实测）：l2_input 每接口配置的 bd_index。
 *   未桥接：bd_index = 0
 *   已桥接：bd_index 为该 BD 的内部索引（非 0）
 *
 * 注意：
 *   - VPP 26.10 没有公开的 vnet_sw_interface_is_l2()；
 *   - L2_INPUT_FLAG_BRIDGE 在退出 BD 后可能仍有残留，不如 bd_index 可靠。
 */
static int
laguard_if_is_l2 (u32 sw_if_index)
{
  l2_input_config_t *cfg = l2input_intf_config (sw_if_index);

  if (!cfg)
    return 0;
  return cfg->bd_index != 0;
}

/*
 * 按接口模式挂载/摘除检测节点。
 *
 * 规则：
 *   - 未配置 laguard（bitmap == 0）：全部摘除，零开销；
 *   - L2 接口：只挂 l2-input-ip4 / l2-input-ip6；
 *   - L3 接口：挂 ip4/ip6 的 unicast/multicast/local 共 6 条。
 *
 * 状态编码进 if_bitmap：
 *   0 = 未挂载，1 = 已挂 L2 弧，2 = 已挂 L3 弧。
 * 接口在 switchport 与路由口之间切换时会因状态变化而重新挂载。
 *
 * L2 接口额外必须打开 L2INPUT_FEAT_INPUT_FEAT_ARC 位，
 * 否则 l2-input 节点不会把报文送进 l2-input-ip4/ip6 子弧。
 */
void
laguard_arc_sync (laguard_main_t *lm, u32 sw_if_index)
{
  laguard_snapshot_t *s = __atomic_load_n (&lm->cur, __ATOMIC_ACQUIRE);
  u32 bitmap;
  u32 was_state, want_state;
  int want_on, is_l2, i;

  if (sw_if_index >= vec_len (s->ifcfg))
    return;

  bitmap = s->ifcfg[sw_if_index].enabled_bitmap;
  want_on = (bitmap != 0);
  is_l2 = laguard_if_is_l2 (sw_if_index);
  want_state = want_on ? (is_l2 ? 1 : 2) : 0;

  was_state = (vec_len (lm->if_bitmap) > sw_if_index
	       ? lm->if_bitmap[sw_if_index]
	       : 0);

  /* 状态未变化：不重复 enable（否则节点会在弧里出现两次） */
  if (want_state == was_state)
    return;

  /* 先全部摘除，再按当前模式挂载，避免模式切换后残留 */
  for (i = 0; i < LAGUARD_ARC_MAX; i++)
    {
      if (lm->node_index[i] == ~0)
	continue;
      vnet_feature_enable_disable (laguard_arcs[i], laguard_nodes[i],
				   sw_if_index, 0, 0, 0);
    }

  for (i = 0; i < LAGUARD_ARC_MAX; i++)
    {
      int enable_for_if;

      if (lm->node_index[i] == ~0)
	continue;

      if (i == LAGUARD_ARC_L2_IP4 || i == LAGUARD_ARC_L2_IP6)
	enable_for_if = want_on && is_l2;
      else
	enable_for_if = want_on && !is_l2;

      vnet_feature_enable_disable (laguard_arcs[i], laguard_nodes[i],
				   sw_if_index, enable_for_if, 0, 0);
    }

  /* L2 接口：打开/关闭 L2 输入特征弧位 */
  if (is_l2)
    l2input_intf_bitmap_enable (sw_if_index, L2INPUT_FEAT_INPUT_FEAT_ARC,
				want_on ? 1 : 0);

  vec_validate (lm->if_bitmap, sw_if_index);
  lm->if_bitmap[sw_if_index] = want_state;
}

/* ---------------- 配置修改 ---------------- */

/* 确保 vec 覆盖 sw_if_index；只对"新扩出来的"元素置 0，已有的配置保留。 */
static void
laguard_if_ensure (laguard_snapshot_t *s, u32 sw_if_index)
{
  u32 old_len = vec_len (s->ifcfg);

  if (sw_if_index < old_len)
    return;

  vec_validate (s->ifcfg, sw_if_index);
  while (old_len <= sw_if_index)
    {
      clib_memset (&s->ifcfg[old_len], 0, sizeof (s->ifcfg[old_len]));
      old_len++;
    }
}

int
laguard_cfg_attack_enable_disable (laguard_main_t *lm, u32 sw_if_index,
				   u8 attack, u8 enable)
{
  laguard_snapshot_t *s, *n;
  laguard_if_cfg_t *ic;

  if (attack >= LAGUARD_ATTACK_NONE)
    return VNET_API_ERROR_INVALID_VALUE;
  if (enable > 1)
    return VNET_API_ERROR_INVALID_VALUE;

  s = __atomic_load_n (&lm->cur, __ATOMIC_ACQUIRE);
  n = laguard_snapshot_clone (s);
  if (!n)
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  laguard_if_ensure (n, sw_if_index);
  ic = &n->ifcfg[sw_if_index];
  ic->cfg[attack].enabled = enable;
  if (enable)
    ic->enabled_bitmap |= (1u << attack);
  else
    ic->enabled_bitmap &= ~(1u << attack);

  laguard_snapshot_publish (lm, n);
  laguard_arc_sync (lm, sw_if_index);
  return 0;
}

int
laguard_cfg_attack_set_action (laguard_main_t *lm, u32 sw_if_index,
			       u8 attack, u16 actions)
{
  laguard_snapshot_t *s, *n;
  laguard_if_cfg_t *ic;

  if (attack >= LAGUARD_ATTACK_NONE)
    return VNET_API_ERROR_INVALID_VALUE;
  if (laguard_action_classify (actions) < 0)
    return VNET_API_ERROR_INVALID_VALUE;

  s = __atomic_load_n (&lm->cur, __ATOMIC_ACQUIRE);
  n = laguard_snapshot_clone (s);
  if (!n)
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  laguard_if_ensure (n, sw_if_index);
  ic = &n->ifcfg[sw_if_index];
  ic->cfg[attack].actions = actions;

  laguard_snapshot_publish (lm, n);
  return 0;
}

int
laguard_cfg_interface_set (laguard_main_t *lm, u32 sw_if_index,
			   const u8 *enabled, const u16 *actions)
{
  laguard_snapshot_t *s, *n;
  laguard_if_cfg_t *ic;
  u32 i;

  for (i = 0; i < LAGUARD_ATTACK_NONE; i++)
    if (laguard_action_classify (actions[i]) < 0)
      return VNET_API_ERROR_INVALID_VALUE;

  s = __atomic_load_n (&lm->cur, __ATOMIC_ACQUIRE);
  n = laguard_snapshot_clone (s);
  if (!n)
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  laguard_if_ensure (n, sw_if_index);
  ic = &n->ifcfg[sw_if_index];
  ic->enabled_bitmap = 0;
  for (i = 0; i < LAGUARD_ATTACK_NONE; i++)
    {
      ic->cfg[i].enabled = enabled[i] ? 1 : 0;
      ic->cfg[i].actions = actions[i];
      if (enabled[i])
	ic->enabled_bitmap |= (1u << i);
    }

  laguard_snapshot_publish (lm, n);
  laguard_arc_sync (lm, sw_if_index);
  return 0;
}

/*
 * 全局批量：对所有已存在的顶层接口设置某攻击的 enable 与/或 actions。
 *
 * set_action = 0：只改 enabled；set_action = 1：只改 actions。
 * 部分接口失败时继续处理其余接口，返回第一个错误（Q6）。
 */
typedef struct
{
  laguard_main_t *lm;
  u8 attack;
  u8 enable;
  int set_action;
  u16 actions;
  int first_error;
} laguard_all_ctx_t;

/*
 * 批量遍历回调：只处理顶层接口（N7：子接口一期不支持）。
 *
 * 判断"顶层接口"：sup_sw_if_index == sw_if_index（与 vpp-sdk 的不变量一致），
 * 不要用 sup_sw_if_index == 0。
 */
static walk_rc_t
laguard_attack_all_cb (vnet_main_t *vnm, vnet_sw_interface_t *si, void *arg)
{
  laguard_all_ctx_t *ctx = arg;
  int rv;

  (void) vnm;
  if (si->sup_sw_if_index != si->sw_if_index)
    return WALK_CONTINUE;

  rv = ctx->set_action ?
    laguard_cfg_attack_set_action (ctx->lm, si->sw_if_index, ctx->attack,
				   ctx->actions) :
    laguard_cfg_attack_enable_disable (ctx->lm, si->sw_if_index, ctx->attack,
				       ctx->enable);
  if (rv && !ctx->first_error)
    ctx->first_error = rv;
  return WALK_CONTINUE;
}

/*
 * 全局批量：对所有已存在的顶层接口设置某攻击的 enable 与/或 actions。
 *
 * set_action = 0：只改 enabled；set_action = 1：只改 actions。
 * 部分接口失败时继续处理其余接口，返回第一个错误（Q6）。
 */
int
laguard_cfg_attack_all (laguard_main_t *lm, u8 attack, u8 enable,
			int set_action, u16 actions)
{
  laguard_all_ctx_t ctx;

  if (attack >= LAGUARD_ATTACK_NONE)
    return VNET_API_ERROR_INVALID_VALUE;
  if (!set_action && enable > 1)
    return VNET_API_ERROR_INVALID_VALUE;
  if (set_action && laguard_action_classify (actions) < 0)
    return VNET_API_ERROR_INVALID_VALUE;

  clib_memset (&ctx, 0, sizeof (ctx));
  ctx.lm = lm;
  ctx.attack = attack;
  ctx.enable = enable;
  ctx.set_action = set_action;
  ctx.actions = actions;

  vnet_sw_interface_walk (vnet_get_main (), laguard_attack_all_cb, &ctx);
  return ctx.first_error;
}

/* 全局参数：只改 flags 中置位的字段。 */
int
laguard_cfg_set_global (laguard_main_t *lm, const laguard_global_cfg_t *g,
			u32 flags, u8 port_op, u32 port, const u32 *ports,
			u32 n_ports)
{
  laguard_snapshot_t *s, *n;
  laguard_global_cfg_t *ng;
  u32 i;

  if (flags & ~(LAGUARD_GF_GROUP_TIMEOUT | LAGUARD_GF_TOMBSTONE_TTL |
		LAGUARD_GF_EXPIRE_INTERVAL | LAGUARD_GF_MAX_GROUPS |
		LAGUARD_GF_MAX_FRAG_PER_GRP | LAGUARD_GF_MTU_LIMIT |
		LAGUARD_GF_FRAGGLE_PORT | LAGUARD_GF_LOG_LEVEL))
    return VNET_API_ERROR_INVALID_VALUE;
  if ((flags & LAGUARD_GF_FRAGGLE_PORT) && port_op > 3 /* REPLACE */)
    return VNET_API_ERROR_INVALID_VALUE;

  s = __atomic_load_n (&lm->cur, __ATOMIC_ACQUIRE);
  n = laguard_snapshot_clone (s);
  if (!n)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  ng = &n->g;

#define SET_IF(f, dst, v)                                                     \
  do { if (flags & (f)) (dst) = (v); } while (0)

  SET_IF (LAGUARD_GF_GROUP_TIMEOUT, ng->group_timeout_ms, g->group_timeout_ms);
  SET_IF (LAGUARD_GF_TOMBSTONE_TTL, ng->tombstone_ttl_ms, g->tombstone_ttl_ms);
  SET_IF (LAGUARD_GF_EXPIRE_INTERVAL, ng->expire_interval_ms,
	  g->expire_interval_ms);
  SET_IF (LAGUARD_GF_MAX_GROUPS, ng->max_groups, g->max_groups);
  SET_IF (LAGUARD_GF_MAX_FRAG_PER_GRP, ng->max_frag_per_group,
	  g->max_frag_per_group);
  SET_IF (LAGUARD_GF_MTU_LIMIT, ng->mtu_limit, g->mtu_limit);
  SET_IF (LAGUARD_GF_LOG_LEVEL, ng->log_level, g->log_level);
#undef SET_IF

  if (flags & LAGUARD_GF_FRAGGLE_PORT)
    {
      switch (port_op)
	{
	case 0:			/* ADD */
	  if (ng->n_fraggle_ports >= ARRAY_LEN (ng->fraggle_ports))
	    { laguard_snapshot_free (n); return VNET_API_ERROR_INVALID_VALUE; }
	  ng->fraggle_ports[ng->n_fraggle_ports++] = port;
	  break;
	case 1:			/* DEL */
	  for (i = 0; i < ng->n_fraggle_ports; i++)
	    if (ng->fraggle_ports[i] == port)
	      {
		ng->fraggle_ports[i] = ng->fraggle_ports[--ng->n_fraggle_ports];
		break;
	      }
	  break;
	case 2:			/* CLEAR */
	  ng->n_fraggle_ports = 0;
	  break;
	case 3:			/* REPLACE */
	  if (n_ports > ARRAY_LEN (ng->fraggle_ports))
	    { laguard_snapshot_free (n); return VNET_API_ERROR_INVALID_VALUE; }
	  ng->n_fraggle_ports = n_ports;
	  for (i = 0; i < n_ports; i++)
	    ng->fraggle_ports[i] = ports[i];
	  break;
	}
    }

  /* 刷新只读 punt reason，供 API/CLI 查询 */
  ng->punt_reason[0] = lm->punt_reason[0][LAGUARD_PUNT_KIND_DROP_PUNT];
  ng->punt_reason[1] = lm->punt_reason[0][LAGUARD_PUNT_KIND_COPY];
  ng->punt_reason[2] = lm->punt_reason[1][LAGUARD_PUNT_KIND_DROP_PUNT];
  ng->punt_reason[3] = lm->punt_reason[1][LAGUARD_PUNT_KIND_COPY];

  laguard_snapshot_publish (lm, n);
  return 0;
}

/* 初始化：创建第一份快照（全 0 配置 + 默认全局参数）。 */
void
laguard_cfg_init (laguard_main_t *lm)
{
  laguard_snapshot_t *s;
  static const u32 def_ports[] = { 7, 13, 19, 37, 53, 123, 389, 1900 };
  u32 i;

  s = clib_mem_alloc (sizeof (*s));
  clib_memset (s, 0, sizeof (*s));
  s->ifcfg = 0;			/* 空 vec：所有接口默认未配置 */

  s->g.group_timeout_ms = 200;
  s->g.tombstone_ttl_ms = 2000;
  s->g.expire_interval_ms = 50;
  s->g.max_groups = 2048;
  s->g.max_frag_per_group = 32;
  s->g.mtu_limit = 9000;
  s->g.n_fraggle_ports = ARRAY_LEN (def_ports);
  for (i = 0; i < ARRAY_LEN (def_ports); i++)
    s->g.fraggle_ports[i] = def_ports[i];
  s->g.log_level = 2;

  clib_spinlock_init (&lm->cfg_lock);
  lm->gen = 1;
  s->gen = 1;
  lm->cur = s;
}

/* ---------------- 接口子网表（Smurf/广播判定） ---------------- */

static void
laguard_ip4_addr_cb (ip4_main_t *im, uword opaque, u32 sw_if_index,
		     ip4_address_t *address, u32 address_length,
		     u32 if_address_index, u32 is_del)
{
  laguard_main_t *lm = &laguard_main;
  int i;

  (void) im;
  (void) opaque;
  (void) if_address_index;
  vec_validate (lm->ip4_subnets, sw_if_index);

  if (is_del)
    {
      for (i = 0; i < vec_len (lm->ip4_subnets[sw_if_index]); i++)
	{
	  if (lm->ip4_subnets[sw_if_index][i].addr.as_u32 ==
	      address->as_u32 &&
	      lm->ip4_subnets[sw_if_index][i].len == address_length)
	    {
	      vec_del1 (lm->ip4_subnets[sw_if_index], i);
	      return;
	    }
	}
      return;
    }

  {
    struct laguard_ip4_subnet *e;
    vec_add2 (lm->ip4_subnets[sw_if_index], e, 1);
    e->addr = *address;
    e->len = address_length;
  }
}

static void
laguard_ip6_addr_cb (ip6_main_t *im, uword opaque, u32 sw_if_index,
		     ip6_address_t *address, u32 address_length,
		     u32 if_address_index, u32 is_del)
{
  laguard_main_t *lm = &laguard_main;
  int i;

  (void) im;
  (void) opaque;
  (void) if_address_index;
  vec_validate (lm->ip6_subnets, sw_if_index);

  if (is_del)
    {
      for (i = 0; i < vec_len (lm->ip6_subnets[sw_if_index]); i++)
	{
	  if (ip6_address_is_equal (&lm->ip6_subnets[sw_if_index][i].addr,
				    address) &&
	      lm->ip6_subnets[sw_if_index][i].len == address_length)
	    {
	      vec_del1 (lm->ip6_subnets[sw_if_index], i);
	      return;
	    }
	}
      return;
    }

  {
    struct laguard_ip6_subnet *e;
    vec_add2 (lm->ip6_subnets[sw_if_index], e, 1);
    e->addr = *address;
    e->len = address_length;
  }
}

void
laguard_subnet_callbacks_register (void)
{
  ip4_add_del_interface_address_callback_t cb4 = {
    .function = laguard_ip4_addr_cb,
  };
  ip6_add_del_interface_address_callback_t cb6 = {
    .function = laguard_ip6_addr_cb,
  };

  vec_add1 (ip4_main.add_del_interface_address_callbacks, cb4);
  vec_add1 (ip6_main.add_del_interface_address_callbacks, cb6);
}
