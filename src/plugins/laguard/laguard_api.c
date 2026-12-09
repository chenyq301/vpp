/*
 * SPDX-License-Identifier: Apache-2.0
 * laguard_api.c - binary API handlers
 *
 * 模板来源：src/plugins/policer/policer_api.c、mss_clamp/mss_clamp_api.c
 *
 * 顺序（N2）：#define REPLY_MSG_ID_BASE 必须在 include api_helper_macros.h 之前；
 * 生成的 laguard.api.c 在 handler 之后 include；msg_id_base 用 setup_message_id_table()。
 */
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/interface.h>
#include <vnet/api_errno.h>
#include <vlibmemory/api.h>
#include <vnet/format_fns.h>
#include <laguard/laguard.h>
#include <laguard/laguard.api_enum.h>
#include <laguard/laguard.api_types.h>

#define REPLY_MSG_ID_BASE laguard_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

extern void laguard_frag_flush (vlib_main_t *vm, u32 sw_if_index, u8 af);

/* ---------------- 单攻击 ---------------- */

static void
vl_api_laguard_attack_enable_disable_t_handler (
  vl_api_laguard_attack_enable_disable_t *mp)
{
  vl_api_laguard_attack_enable_disable_reply_t *rmp;
  laguard_main_t *lm = &laguard_main;
  int rv;

  if (mp->attack >= VL_API_LAGUARD_ATTACK_NONE)
    rv = VNET_API_ERROR_INVALID_VALUE;
  else if (!vnet_sw_interface_is_api_valid (vnet_get_main (),
					    ntohl (mp->sw_if_index)))
    rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
  else
    rv = laguard_cfg_attack_enable_disable (lm, ntohl (mp->sw_if_index),
					    mp->attack, mp->enable);

  REPLY_MACRO (VL_API_LAGUARD_ATTACK_ENABLE_DISABLE_REPLY);
}

static void
vl_api_laguard_attack_set_action_t_handler (
  vl_api_laguard_attack_set_action_t *mp)
{
  vl_api_laguard_attack_set_action_reply_t *rmp;
  laguard_main_t *lm = &laguard_main;
  int rv;

  if (mp->attack >= VL_API_LAGUARD_ATTACK_NONE)
    rv = VNET_API_ERROR_INVALID_VALUE;
  else if (!vnet_sw_interface_is_api_valid (vnet_get_main (),
					    ntohl (mp->sw_if_index)))
    rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
  else
    rv = laguard_cfg_attack_set_action (lm, ntohl (mp->sw_if_index),
					mp->attack, ntohs (mp->actions));

  REPLY_MACRO (VL_API_LAGUARD_ATTACK_SET_ACTION_REPLY);
}

static void
vl_api_laguard_attack_get_t_handler (vl_api_laguard_attack_get_t *mp)
{
  laguard_main_t *lm = &laguard_main;
  vl_api_laguard_attack_get_reply_t *rmp;
  laguard_snapshot_t *s;
  u32 sw_if_index = ntohl (mp->sw_if_index);
  int rv = 0;

  if (mp->attack >= VL_API_LAGUARD_ATTACK_NONE ||
      !vnet_sw_interface_is_api_valid (vnet_get_main (), sw_if_index))
    {
      REPLY_MACRO_END (VL_API_LAGUARD_ATTACK_GET_REPLY);
      return;
    }

  s = __atomic_load_n (&lm->cur, __ATOMIC_ACQUIRE);
  REPLY_MACRO2 (VL_API_LAGUARD_ATTACK_GET_REPLY, ({
    rmp->sw_if_index = htonl (sw_if_index);
    rmp->attack = mp->attack;
    if (sw_if_index < vec_len (s->ifcfg))
      {
	rmp->enabled = s->ifcfg[sw_if_index].cfg[mp->attack].enabled;
	rmp->actions =
	  htons (s->ifcfg[sw_if_index].cfg[mp->attack].actions);
      }
  }));
}

static void
vl_api_laguard_attack_dump_t_handler (vl_api_laguard_attack_dump_t *mp)
{
  laguard_main_t *lm = &laguard_main;
  vl_api_registration_t *reg;
  laguard_snapshot_t *s;
  u32 sw_if_index = ntohl (mp->sw_if_index);
  u32 i;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  s = __atomic_load_n (&lm->cur, __ATOMIC_ACQUIRE);

  for (i = 0; i < VL_API_LAGUARD_ATTACK_NONE; i++)
    {
      vl_api_laguard_attack_details_t *d = vl_msg_api_alloc (sizeof (*d));
      clib_memset (d, 0, sizeof (*d));
      d->_vl_msg_id = htons (VL_API_LAGUARD_ATTACK_DETAILS + lm->msg_id_base);
      d->context = mp->context;
      d->sw_if_index = htonl (sw_if_index);
      d->attack = i;
      if (sw_if_index < vec_len (s->ifcfg))
	{
	  d->enabled = s->ifcfg[sw_if_index].cfg[i].enabled;
	  d->actions = htons (s->ifcfg[sw_if_index].cfg[i].actions);
	}
      vl_api_send_msg (reg, (u8 *) d);
    }
}

/* ---------------- 整接口 ---------------- */

static void
vl_api_laguard_interface_set_t_handler (vl_api_laguard_interface_set_t *mp)
{
  vl_api_laguard_interface_set_reply_t *rmp;
  laguard_main_t *lm = &laguard_main;
  u8 enabled[LAGUARD_ATTACK_NONE];
  u16 actions[LAGUARD_ATTACK_NONE];
  int rv;
  u32 i;

  for (i = 0; i < LAGUARD_ATTACK_NONE; i++)
    {
      enabled[i] = mp->enabled[i];
      actions[i] = ntohs (mp->actions[i]);
    }

  if (!vnet_sw_interface_is_api_valid (vnet_get_main (),
				       ntohl (mp->sw_if_index)))
    rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
  else
    rv = laguard_cfg_interface_set (lm, ntohl (mp->sw_if_index), enabled,
				    actions);

  REPLY_MACRO (VL_API_LAGUARD_INTERFACE_SET_REPLY);
}

static void
vl_api_laguard_interface_get_t_handler (vl_api_laguard_interface_get_t *mp)
{
  laguard_main_t *lm = &laguard_main;
  vl_api_laguard_interface_get_reply_t *rmp;
  laguard_snapshot_t *s;
  u32 sw_if_index = ntohl (mp->sw_if_index);
  u32 i;
  int rv = 0;

  if (!vnet_sw_interface_is_api_valid (vnet_get_main (), sw_if_index))
    {
      REPLY_MACRO_END (VL_API_LAGUARD_INTERFACE_GET_REPLY);
      return;
    }

  s = __atomic_load_n (&lm->cur, __ATOMIC_ACQUIRE);
  REPLY_MACRO2 (VL_API_LAGUARD_INTERFACE_GET_REPLY, ({
    rmp->sw_if_index = htonl (sw_if_index);
    if (sw_if_index < vec_len (s->ifcfg))
      {
	rmp->enable_mask = htonl (s->ifcfg[sw_if_index].enabled_bitmap);
	for (i = 0; i < LAGUARD_ATTACK_NONE; i++)
	  rmp->actions[i] = htons (s->ifcfg[sw_if_index].cfg[i].actions);
      }
  }));
}

/* ---------------- 批量 ---------------- */

static void
vl_api_laguard_attack_enable_all_t_handler (
  vl_api_laguard_attack_enable_all_t *mp)
{
  vl_api_laguard_attack_enable_all_reply_t *rmp;
  laguard_main_t *lm = &laguard_main;
  int rv;

  if (ntohl (mp->flags) & ~VL_API_LAGUARD_ALL_FLAG_ALL_IFS)
    rv = VNET_API_ERROR_INVALID_VALUE;
  else
    rv = laguard_cfg_attack_all (lm, mp->attack, mp->enable, 0, 0);

  REPLY_MACRO (VL_API_LAGUARD_ATTACK_ENABLE_ALL_REPLY);
}

static void
vl_api_laguard_attack_set_action_all_t_handler (
  vl_api_laguard_attack_set_action_all_t *mp)
{
  vl_api_laguard_attack_set_action_all_reply_t *rmp;
  laguard_main_t *lm = &laguard_main;
  int rv;

  if (ntohl (mp->flags) & ~VL_API_LAGUARD_ALL_FLAG_ALL_IFS)
    rv = VNET_API_ERROR_INVALID_VALUE;
  else
    rv = laguard_cfg_attack_all (lm, mp->attack, 0, 1, ntohs (mp->actions));

  REPLY_MACRO (VL_API_LAGUARD_ATTACK_SET_ACTION_ALL_REPLY);
}

/* ---------------- 全局参数 ---------------- */

static void
vl_api_laguard_set_global_t_handler (vl_api_laguard_set_global_t *mp)
{
  vl_api_laguard_set_global_reply_t *rmp;
  laguard_main_t *lm = &laguard_main;
  laguard_global_cfg_t g;
  u32 ports[32];
  u32 i, n;
  int rv;

  clib_memset (&g, 0, sizeof (g));
  g.group_timeout_ms = ntohl (mp->group_timeout_ms);
  g.tombstone_ttl_ms = ntohl (mp->tombstone_ttl_ms);
  g.expire_interval_ms = ntohl (mp->expire_interval_ms);
  g.max_groups = ntohl (mp->max_groups);
  g.max_frag_per_group = ntohl (mp->max_frag_per_group);
  g.mtu_limit = ntohl (mp->mtu_limit);
  g.log_level = mp->log_level;

  n = ntohl (mp->n_fraggle_ports);
  if (n > 32)
    n = 32;
  for (i = 0; i < n; i++)
    ports[i] = ntohl (mp->fraggle_ports[i]);

  rv = laguard_cfg_set_global (lm, &g, ntohl (mp->flags), mp->fraggle_port_op,
			       ntohl (mp->fraggle_port), ports, n);

  REPLY_MACRO (VL_API_LAGUARD_SET_GLOBAL_REPLY);
}

static void
vl_api_laguard_get_global_t_handler (vl_api_laguard_get_global_t *mp)
{
  laguard_main_t *lm = &laguard_main;
  vl_api_laguard_get_global_reply_t *rmp;
  laguard_snapshot_t *s = __atomic_load_n (&lm->cur, __ATOMIC_ACQUIRE);
  laguard_global_cfg_t *g = &s->g;
  u32 i;
  int rv = 0;

  REPLY_MACRO2 (VL_API_LAGUARD_GET_GLOBAL_REPLY, ({
    rmp->group_timeout_ms = htonl (g->group_timeout_ms);
    rmp->tombstone_ttl_ms = htonl (g->tombstone_ttl_ms);
    rmp->expire_interval_ms = htonl (g->expire_interval_ms);
    rmp->max_groups = htonl (g->max_groups);
    rmp->max_frag_per_group = htonl (g->max_frag_per_group);
    rmp->mtu_limit = htonl (g->mtu_limit);
    rmp->n_fraggle_ports = htonl (g->n_fraggle_ports);
    for (i = 0; i < 32; i++)
      rmp->fraggle_ports[i] =
	htonl (i < g->n_fraggle_ports ? g->fraggle_ports[i] : 0);
    rmp->icmp_amp_window_ms = htonl (g->icmp_amp_window_ms);
    rmp->icmp_amp_limit = htonl (g->icmp_amp_limit);
    rmp->log_level = g->log_level;
    for (i = 0; i < 4; i++)
      rmp->punt_reason[i] = htonl (g->punt_reason[i]);
  }));
}

/* ---------------- 统计 ---------------- */

static void
vl_api_laguard_stats_dump_t_handler (vl_api_laguard_stats_dump_t *mp)
{
  laguard_main_t *lm = &laguard_main;
  vl_api_registration_t *reg;
  laguard_snapshot_t *s = __atomic_load_n (&lm->cur, __ATOMIC_ACQUIRE);
  u32 sw_if_index = ntohl (mp->sw_if_index);
  u32 a;
  uword t;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  for (a = 0; a < LAGUARD_ATTACK_NONE; a++)
    {
      vl_api_laguard_stats_details_t *d;
      u64 packets = 0;

      if (mp->attack != VL_API_LAGUARD_ATTACK_NONE && mp->attack != a)
	continue;

      /* 计数按攻击全局汇总（未按接口分桶），sw_if_index 仅用于回显 */
      vec_foreach_index (t, lm->per_thread)
	packets += lm->per_thread[t].attack_counters[a];

      d = vl_msg_api_alloc (sizeof (*d));
      clib_memset (d, 0, sizeof (*d));
      d->_vl_msg_id = htons (VL_API_LAGUARD_STATS_DETAILS + lm->msg_id_base);
      d->context = mp->context;
      d->sw_if_index = htonl (sw_if_index);
      d->attack = a;
      if (sw_if_index < vec_len (s->ifcfg))
	{
	  d->enabled = s->ifcfg[sw_if_index].cfg[a].enabled;
	  d->actions = htons (s->ifcfg[sw_if_index].cfg[a].actions);
	}
      d->packets = clib_host_to_net_u64 (packets);
      vl_api_send_msg (reg, (u8 *) d);
    }
}

/* ---------------- 组表 ---------------- */

static void
vl_api_laguard_group_stats_dump_t_handler (
  vl_api_laguard_group_stats_dump_t *mp)
{
  laguard_main_t *lm = &laguard_main;
  vl_api_registration_t *reg;
  vl_api_laguard_group_stats_details_t *d;
  laguard_snapshot_t *s = __atomic_load_n (&lm->cur, __ATOMIC_ACQUIRE);
  laguard_group_t *g;
  u32 active = 0, blocked = 0, tomb = 0, evicted = 0;
  u64 total = 0;
  uword t;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  vec_foreach_index (t, lm->per_thread)
    {
      laguard_per_thread_t *pt = &lm->per_thread[t];
      pool_foreach (g, pt->pool)
      {
	active++;
	if (g->blocked)
	  blocked++;
	if (g->tombstone)
	  tomb++;
      }
      evicted += pt->groups_evicted;
      total += pt->total_fragments;
    }

  d = vl_msg_api_alloc (sizeof (*d));
  clib_memset (d, 0, sizeof (*d));
  d->_vl_msg_id = htons (VL_API_LAGUARD_GROUP_STATS_DETAILS + lm->msg_id_base);
  d->context = mp->context;
  d->groups_active = htonl (active);
  d->groups_blocked = htonl (blocked);
  d->groups_tombstone = htonl (tomb);
  d->groups_evicted = htonl (evicted);
  d->total_fragments = clib_host_to_net_u64 (total);
  d->max_groups = htonl (s->g.max_groups);
  d->max_frag_per_group = htonl (s->g.max_frag_per_group);
  vl_api_send_msg (reg, (u8 *) d);
}

static void
vl_api_laguard_group_dump_t_handler (vl_api_laguard_group_dump_t *mp)
{
  laguard_main_t *lm = &laguard_main;
  vl_api_registration_t *reg;
  laguard_group_t *g;
  uword t;
  u32 n = 0, last_heard_ms;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  vec_foreach_index (t, lm->per_thread)
    {
      laguard_per_thread_t *pt = &lm->per_thread[t];

      pool_foreach (g, pt->pool)
      {
	vl_api_laguard_group_details_t *d;

	if (n++ >= 1024)	/* 防止一次 dump 过大 */
	  break;
	if (mp->af != 0xff && g->key.af != mp->af)
	  continue;

	d = vl_msg_api_alloc (sizeof (*d));
	clib_memset (d, 0, sizeof (*d));
	d->_vl_msg_id = htons (VL_API_LAGUARD_GROUP_DETAILS + lm->msg_id_base);
	d->context = mp->context;
	d->ctx_id = htonl (g->ctx_id);
	d->af = g->key.af;
	d->proto = g->key.proto;
	d->tombstone = g->tombstone;
	d->blocked = g->blocked;
	if (g->key.af == 1)
	  {
	    clib_memcpy (d->src, &g->key.src, 4);
	    clib_memcpy (d->dst, &g->key.dst, 4);
	  }
	else
	  {
	    clib_memcpy (d->src, &g->key.src, 16);
	    clib_memcpy (d->dst, &g->key.dst, 16);
	  }
	d->frag_id = htonl (g->key.frag_id);
	d->n_frag = htons (g->n_frag);
	last_heard_ms = (u32) (g->last_heard * 1000.0);
	d->last_heard_ms = htonl (last_heard_ms);
	vl_api_send_msg (reg, (u8 *) d);
      }
    }
}

static void
vl_api_laguard_group_flush_t_handler (vl_api_laguard_group_flush_t *mp)
{
  vl_api_laguard_group_flush_reply_t *rmp;
  laguard_main_t *lm = &laguard_main;
  int rv = 0;

  /* 组表 per-thread：这里只清主线程那一份，其余线程靠 expire 自然超时。 */
  laguard_frag_flush (lm->vlib_main, ntohl (mp->sw_if_index), mp->af);
  REPLY_MACRO (VL_API_LAGUARD_GROUP_FLUSH_REPLY);
}

/* ---------------- 告警订阅 ---------------- */

static void
vl_api_laguard_want_alert_t_handler (vl_api_laguard_want_alert_t *mp)
{
  vl_api_laguard_want_alert_reply_t *rmp;
  laguard_main_t *lm = &laguard_main;
  u32 pos;
  int rv = 0;

  pos = vec_search (lm->alert_clients, mp->client_index);

  if (mp->enable && pos == ~0)
    vec_add1 (lm->alert_clients, mp->client_index);
  else if (!mp->enable && pos != ~0)
    vec_del1 (lm->alert_clients, pos);

  REPLY_MACRO (VL_API_LAGUARD_WANT_ALERT_REPLY);
}

/* ---------------- 注册 ---------------- */

#include <laguard/laguard.api.c>

static clib_error_t *
laguard_api_hookup (vlib_main_t *vm)
{
  REPLY_MSG_ID_BASE = setup_message_id_table ();
  return 0;
}

VLIB_API_INIT_FUNCTION (laguard_api_hookup);
