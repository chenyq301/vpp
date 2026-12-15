/*
 * Copyright (c) 2026
 * SPDX-License-Identifier: Apache-2.0
 *
 * punt_policy_cfg.c - 默认策略表、配置快照（原子发布/延迟回收）、校验
 *
 * 配置写入在主线程（API handler / CLI），读在数据面：
 *   - 写方 clone 当前快照 -> 修改 -> __atomic_exchange_n 发布新快照，
 *     旧快照入 to_free，由 process 节点在 worker barrier 后释放；
 *   - 数据面 __atomic_load_n(ACQUIRE) 读 cur，只读不改。
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vlibmemory/api.h>
#include <punt-policy/punt_policy.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>

const char *punt_policy_reason_names[PUNT_POLICY_MAX_REASON] = {
  [0] = "bpdu",
  [1] = "lacp",
  [2] = "eapol",
  [3] = "lldp",
  [4] = "ptp",
  [5] = "arp",
  [6] = "other",
  [7] = "FWD_CPU",
  [8] = "IP_EXCEPTION",
};

/* 协议名：0..8 知名（7=FWD_CPU、8=IP_EXCEPTION：IP 路由 CPU nexthop 上送）
 * ；9..320 统一 "custom"（自定义 reason，绑定
 * 到 l2-punt 自定义规则；具体 reason_id 由事件/CLI 的 reason 数值体现）。 */
const char *
punt_policy_reason_name (u16 reason)
{
  if (reason >= PUNT_POLICY_MAX_REASON)
    return "unknown";
  if (reason >= PUNT_POLICY_REASON_CUSTOM_BASE)
    return "custom";
  if (reason >= 9)
    return "custom";
  return punt_policy_reason_names[reason];
}

const char *
punt_policy_color_name_str (u8 color)
{
  switch (color)
    {
    case PUNT_POLICY_COLOR_NONE:
      return "none";
    case PUNT_POLICY_COLOR_GREEN:
      return "green";
    case PUNT_POLICY_COLOR_YELLOW:
      return "yellow";
    case PUNT_POLICY_COLOR_RED:
      return "red";
    default:
      return "unknown";
    }
}

const char *
punt_policy_alert_reason_name_str (u8 alert_reason)
{
  switch (alert_reason)
    {
    case PUNT_POLICY_ALERT_RATE_EXCEEDED:
      return "rate-exceeded";
    case PUNT_POLICY_ALERT_BURST_EXCEEDED:
      return "burst-exceeded";
    case PUNT_POLICY_ALERT_COLOR_RED:
      return "color-red";
    default:
      return "unknown";
    }
}

/*
 * 默认策略表（与 SDK vpp_sdk_punt_policy_reason_default() 保持一致）：
 *
 *   reason  pps   burst color   prio alert alert_pps
 *   bpdu    1000  128   green   0    1     10
 *   lacp    1000  128   green   0    1     10
 *   eapol   500   64    green   1    1     10
 *   lldp    500   64    green   1    1     10
 *   ptp     1000  128   yellow  2    1     10
 *   arp     1000  128   yellow  3    1     10
 *   other   500   64    yellow  4    1     10
 *   reserved 0    0     none    7    0     10
 *
 * 本期 over_limit 固定 DROP（需求：超过 pps 的报文 drop）。
 */
void
punt_policy_defaults (punt_policy_snapshot_t * s)
{
  static const struct
  {
    u32 pps;
    u32 burst;
    u8 color;
    u8 prio;
    u8 alert;
  } tbl[9] = {
    { 1000, 128, PUNT_POLICY_COLOR_GREEN, 0, 1 },	/* bpdu */
    { 1000, 128, PUNT_POLICY_COLOR_GREEN, 0, 1 },	/* lacp */
    { 500, 64, PUNT_POLICY_COLOR_GREEN, 1, 1 },	/* eapol */
    { 500, 64, PUNT_POLICY_COLOR_GREEN, 1, 1 },	/* lldp */
    { 1000, 128, PUNT_POLICY_COLOR_YELLOW, 2, 1 },	/* ptp */
    { 1000, 128, PUNT_POLICY_COLOR_YELLOW, 3, 1 },	/* arp */
    { 500, 64, PUNT_POLICY_COLOR_YELLOW, 4, 1 },	/* other */
    { 2000, 256, PUNT_POLICY_COLOR_YELLOW, 5, 1 },	/* 7: FWD_CPU */
    { 2000, 256, PUNT_POLICY_COLOR_YELLOW, 5, 1 },	/* 8: IP_EXCEPTION */
  };
  int i;

  clib_memset (s, 0, sizeof (*s));
  s->enabled = 1;
  s->alert_enable = 1;
  s->global_pps = 0;
  s->global_burst = 0;
  /* 9..64 预留 + 65..320 自定义：默认全 0（不限制、不告警）。 */
  for (i = 0; i < PUNT_POLICY_MAX_REASON; i++)
    {
      if (i >= 9)
	{
	  s->reason[i].pps = 0;
	  s->reason[i].burst = 0;
	  s->reason[i].color = PUNT_POLICY_COLOR_NONE;
	  s->reason[i].priority = PUNT_POLICY_PRIO_MAX;
	  s->reason[i].over_limit = PUNT_POLICY_OVER_DROP;
	  s->reason[i].alert_enable = 0;
	  s->reason[i].color_enable = 0;
	  s->reason[i].alert_pps = PUNT_POLICY_DEFAULT_ALERT_PPS;
	  s->reason[i].drop_pps = 0;
	  continue;
	}
      s->reason[i].pps = tbl[i].pps;
      s->reason[i].burst = tbl[i].burst;
      s->reason[i].color = tbl[i].color;
      s->reason[i].priority = tbl[i].prio;
      s->reason[i].over_limit = PUNT_POLICY_OVER_DROP;
      s->reason[i].alert_enable = tbl[i].alert;
      s->reason[i].color_enable = 0;
      s->reason[i].alert_pps = PUNT_POLICY_DEFAULT_ALERT_PPS;
      s->reason[i].drop_pps = 0;
    }
}

punt_policy_snapshot_t *
punt_policy_snapshot_get (void)
{
  return __atomic_load_n (&punt_policy_main.cur, __ATOMIC_ACQUIRE);
}

static void
snapshot_publish (punt_policy_snapshot_t * n)
{
  punt_policy_main_t *pm = &punt_policy_main;
  punt_policy_snapshot_t *old;

  clib_spinlock_lock (&pm->cfg_lock);
  n->gen = ++pm->gen;
  old = __atomic_exchange_n (&pm->cur, n, __ATOMIC_ACQ_REL);
  if (old)
    vec_add1 (pm->to_free, old);
  clib_spinlock_unlock (&pm->cfg_lock);
}

/* 回收旧快照：调用方须处于 worker barrier（process 节点）内。 */
void
punt_policy_snapshot_free_old (void)
{
  punt_policy_main_t *pm = &punt_policy_main;
  punt_policy_snapshot_t **oldp;

  clib_spinlock_lock (&pm->cfg_lock);
  vec_foreach (oldp, pm->to_free)
    clib_mem_free (*oldp);
  vec_free (pm->to_free);
  clib_spinlock_unlock (&pm->cfg_lock);
}

static int
reason_cfg_validate (u16 reason, punt_policy_reason_cfg_t * cfg)
{
  if (reason >= PUNT_POLICY_MAX_REASON)
    return -EINVAL;
  if (cfg->color >= PUNT_POLICY_COLOR_MAX)
    return -EINVAL;
  if (cfg->priority > PUNT_POLICY_PRIO_MAX)
    return -EINVAL;
  if (cfg->over_limit > PUNT_POLICY_OVER_FWD)
    return -EINVAL;
  if (cfg->pps > 0 && cfg->burst == 0)
    cfg->burst = cfg->pps;	/* 未显式给 burst 时取 pps（与 SDK 约定一致） */
  if (cfg->pps > 0x7fffffff)
    return -EINVAL;
  return 0;
}

int
punt_policy_cfg_reason_set (u16 reason, u32 mask,
			    const punt_policy_reason_cfg_t * in)
{
  punt_policy_main_t *pm = &punt_policy_main;
  punt_policy_snapshot_t *cur, *n;
  punt_policy_reason_cfg_t cfg;
  int rv;

  if (!in || reason >= PUNT_POLICY_MAX_REASON)
    return -EINVAL;
  if (mask == 0)
    mask = PUNT_POLICY_F_ALL;

  cur = __atomic_load_n (&pm->cur, __ATOMIC_ACQUIRE);
  n = clib_mem_alloc (sizeof (*n));
  clib_memcpy_fast (n, cur, sizeof (*n));

  cfg = n->reason[reason];
  if (mask & PUNT_POLICY_F_PPS)
    cfg.pps = in->pps;
  if (mask & PUNT_POLICY_F_BURST)
    cfg.burst = in->burst;
  if (mask & PUNT_POLICY_F_COLOR)
    cfg.color = in->color;
  if (mask & PUNT_POLICY_F_PRIORITY)
    cfg.priority = in->priority;
  if (mask & PUNT_POLICY_F_OVER_LIMIT)
    cfg.over_limit = in->over_limit;
  if (mask & PUNT_POLICY_F_ALERT)
    cfg.alert_enable = in->alert_enable ? 1 : 0;
  if (mask & PUNT_POLICY_F_ALERT_PPS)
    cfg.alert_pps = in->alert_pps;
  if (mask & PUNT_POLICY_F_DROP_PPS)
    cfg.drop_pps = in->drop_pps;
  if (mask & PUNT_POLICY_F_COLOR_EN)
    cfg.color_enable = in->color_enable ? 1 : 0;

  rv = reason_cfg_validate (reason, &cfg);
  if (rv)
    {
      clib_mem_free (n);
      return rv;
    }

  /* 未知位拒绝，防止误用。 */
  if (mask & ~PUNT_POLICY_F_ALL)
    {
      clib_mem_free (n);
      return -EINVAL;
    }

  n->reason[reason] = cfg;
  snapshot_publish (n);
  return 0;
}

int
punt_policy_cfg_reason_get (u16 reason, punt_policy_reason_cfg_t * out)
{
  punt_policy_snapshot_t *cur;

  if (!out || reason >= PUNT_POLICY_MAX_REASON)
    return -EINVAL;
  cur = __atomic_load_n (&punt_policy_main.cur, __ATOMIC_ACQUIRE);
  *out = cur->reason[reason];
  return 0;
}

int
punt_policy_cfg_global_set (u8 enabled, u8 alert_enable, u32 global_pps,
			    u32 global_burst)
{
  punt_policy_main_t *pm = &punt_policy_main;
  punt_policy_snapshot_t *cur, *n;

  if (global_pps > 0 && global_burst == 0)
    global_burst = global_pps;
  if (global_pps > 0x7fffffff)
    return -EINVAL;

  cur = __atomic_load_n (&pm->cur, __ATOMIC_ACQUIRE);
  n = clib_mem_alloc (sizeof (*n));
  clib_memcpy_fast (n, cur, sizeof (*n));
  n->enabled = enabled ? 1 : 0;
  n->alert_enable = alert_enable ? 1 : 0;
  n->global_pps = global_pps;
  n->global_burst = global_burst;
  snapshot_publish (n);
  return 0;
}

int
punt_policy_cfg_global_get (u8 * enabled, u8 * alert_enable, u32 * global_pps,
			    u32 * global_burst)
{
  punt_policy_snapshot_t *cur;

  cur = __atomic_load_n (&punt_policy_main.cur, __ATOMIC_ACQUIRE);
  if (enabled)
    *enabled = cur->enabled;
  if (alert_enable)
    *alert_enable = cur->alert_enable;
  if (global_pps)
    *global_pps = cur->global_pps;
  if (global_burst)
    *global_burst = cur->global_burst;
  return 0;
}
