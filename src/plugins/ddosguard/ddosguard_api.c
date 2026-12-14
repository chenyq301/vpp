/* SPDX-License-Identifier: Apache-2.0
 * ddosguard_api.c - binary API handlers
 *
 * 顺序：先 #define REPLY_MSG_ID_BASE，再 include api_helper_macros.h；
 * 生成的 ddosguard.api.c 在 handler 之后 include。
 */
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/interface.h>
#include <vnet/api_errno.h>
#include <vlibmemory/api.h>
#include <vnet/format_fns.h>
#include <ddosguard/ddosguard.h>
#include <ddosguard/ddosguard.api_enum.h>
#include <ddosguard/ddosguard.api_types.h>

#define REPLY_MSG_ID_BASE ddosguard_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

/* ---------------- if ---------------- */
static void
vl_api_ddosguard_if_set_t_handler (vl_api_ddosguard_if_set_t *mp)
{
  vl_api_ddosguard_if_set_reply_t *rmp;
  int rv = ddosguard_cfg_if_set (ntohl (mp->sw_if_index), mp->enabled,
				mp->block_allowed);
  REPLY_MACRO (VL_API_DDOSGUARD_IF_SET_REPLY);
}

static void
vl_api_ddosguard_if_get_t_handler (vl_api_ddosguard_if_get_t *mp)
{
  vl_api_ddosguard_if_get_reply_t *rmp;
  ddosguard_snapshot_t *s;
  int rv = 0;
  u32 sw = ntohl (mp->sw_if_index);

  s = __atomic_load_n (&ddosguard_main.cur, __ATOMIC_ACQUIRE);
  if (sw >= 256)
    rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;

  rmp = vl_msg_api_alloc (sizeof (*rmp));
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = htons (VL_API_DDOSGUARD_IF_GET_REPLY +
			   ddosguard_main.msg_id_base);
  rmp->context = mp->context;
  rmp->retval = htonl (rv);
  rmp->sw_if_index = mp->sw_if_index;
  if (!rv)
    {
      rmp->enabled = s->if_enabled[sw];
      rmp->block_allowed = s->if_block_allowed[sw];
    }
  vl_api_send_msg (vl_api_client_index_to_registration (mp->client_index),
		   (u8 *) rmp);
}

/* ---------------- 攻击配置 ---------------- */
static void
vl_api_ddosguard_attack_set_t_handler (vl_api_ddosguard_attack_set_t *mp)
{
  vl_api_ddosguard_attack_set_reply_t *rmp;
  ddosguard_attack_cfg_t cfg;
  int rv;

  clib_memset (&cfg, 0, sizeof (cfg));
  cfg.enabled = mp->enabled;
  cfg.actions = mp->actions;
  cfg.threshold_pps = ntohl (mp->threshold_pps);
  cfg.window_ms = ntohl (mp->window_ms);
  cfg.block_time_s = ntohl (mp->block_time_s);
  rv = ddosguard_cfg_attack_set (mp->attack, &cfg);
  REPLY_MACRO (VL_API_DDOSGUARD_ATTACK_SET_REPLY);
}

static void
vl_api_ddosguard_attack_get_t_handler (vl_api_ddosguard_attack_get_t *mp)
{
  vl_api_ddosguard_attack_get_reply_t *rmp;
  ddosguard_snapshot_t *s;
  ddosguard_attack_cfg_t *c;
  int rv = 0;

  if (mp->attack >= DDOSGUARD_N_ATTACKS)
    rv = VNET_API_ERROR_INVALID_VALUE;
  s = __atomic_load_n (&ddosguard_main.cur, __ATOMIC_ACQUIRE);

  rmp = vl_msg_api_alloc (sizeof (*rmp));
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = htons (VL_API_DDOSGUARD_ATTACK_GET_REPLY +
			   ddosguard_main.msg_id_base);
  rmp->context = mp->context;
  rmp->retval = htonl (rv);
  if (!rv)
    {
      c = &s->cfg[mp->attack];
      rmp->attack = mp->attack;
      rmp->enabled = c->enabled;
      rmp->actions = c->actions;
      rmp->threshold_pps = htonl (c->threshold_pps);
      rmp->window_ms = htonl (c->window_ms);
      rmp->block_time_s = htonl (c->block_time_s);
    }
  vl_api_send_msg (vl_api_client_index_to_registration (mp->client_index),
		   (u8 *) rmp);
}

static void
vl_api_ddosguard_attack_dump_t_handler (vl_api_ddosguard_attack_dump_t *mp)
{
  vl_api_registration_t *reg;
  ddosguard_snapshot_t *s;
  u32 i;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  s = __atomic_load_n (&ddosguard_main.cur, __ATOMIC_ACQUIRE);
  for (i = 0; i < DDOSGUARD_N_ATTACKS; i++)
    {
      vl_api_ddosguard_attack_details_t *d =
	vl_msg_api_alloc (sizeof (*d));
      clib_memset (d, 0, sizeof (*d));
      d->_vl_msg_id = htons (VL_API_DDOSGUARD_ATTACK_DETAILS +
			     ddosguard_main.msg_id_base);
      d->context = mp->context;
      d->attack = i;
      d->enabled = s->cfg[i].enabled;
      d->actions = s->cfg[i].actions;
      d->threshold_pps = htonl (s->cfg[i].threshold_pps);
      d->window_ms = htonl (s->cfg[i].window_ms);
      d->block_time_s = htonl (s->cfg[i].block_time_s);
      vl_api_send_msg (reg, (u8 *) d);
    }
}

/* ---------------- victim ---------------- */
static void
vl_api_ddosguard_victim_add_del_t_handler
  (vl_api_ddosguard_victim_add_del_t *mp)
{
  vl_api_ddosguard_victim_add_del_reply_t *rmp;
  ddosguard_key_t key;
  int rv;

  if (mp->af != 4 && mp->af != 6)
    rv = VNET_API_ERROR_INVALID_VALUE;
  else
    {
      ddosguard_key_set (&key, ntohl (mp->fib_index), mp->af, mp->plen,
			 mp->addr);
      rv = mp->is_add ? ddosguard_cfg_victim_add (&key, 0) :
	ddosguard_cfg_victim_del (&key);
    }
  REPLY_MACRO (VL_API_DDOSGUARD_VICTIM_ADD_DEL_REPLY);
}

static void
vl_api_ddosguard_victim_dump_t_handler (vl_api_ddosguard_victim_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration
    (mp->client_index);
  ddosguard_victim_t *v;

  if (!reg)
    return;
  pool_foreach (v, ddosguard_main.victim_pool)
  {
    vl_api_ddosguard_victim_details_t *d = vl_msg_api_alloc (sizeof (*d));
    clib_memset (d, 0, sizeof (*d));
    d->_vl_msg_id = htons (VL_API_DDOSGUARD_VICTIM_DETAILS +
			   ddosguard_main.msg_id_base);
    d->context = mp->context;
    d->af = v->key.af;
    d->plen = v->key.plen;
    d->fib_index = htonl (v->key.fib_index);
    clib_memcpy_fast (d->addr, v->key.addr, 16);
    vl_api_send_msg (reg, (u8 *) d);
  }
}

/* ---------------- 前缀类 ---------------- */
static void
vl_api_ddosguard_prefix_add_del_t_handler
  (vl_api_ddosguard_prefix_add_del_t *mp)
{
  vl_api_ddosguard_prefix_add_del_reply_t *rmp;
  ddosguard_key_t key;
  int rv;

  if (mp->kind >= DDOSGUARD_KIND_N || (mp->af != 4 && mp->af != 6))
    rv = VNET_API_ERROR_INVALID_VALUE;
  else
    {
      ddosguard_key_set (&key, ntohl (mp->fib_index), mp->af, mp->plen,
			 mp->addr);
      rv = mp->is_add ? ddosguard_cfg_prefix_add (&key, mp->kind) :
	ddosguard_cfg_prefix_del (&key, mp->kind);
    }
  REPLY_MACRO (VL_API_DDOSGUARD_PREFIX_ADD_DEL_REPLY);
}

static void
vl_api_ddosguard_prefix_dump_t_handler (vl_api_ddosguard_prefix_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration
    (mp->client_index);
  ddosguard_prefix_t *p;

  if (!reg)
    return;
  pool_foreach (p, ddosguard_main.prefix_pool)
  {
    if (p->kind != mp->kind)
      continue;
    vl_api_ddosguard_prefix_details_t *d = vl_msg_api_alloc (sizeof (*d));
    clib_memset (d, 0, sizeof (*d));
    d->_vl_msg_id = htons (VL_API_DDOSGUARD_PREFIX_DETAILS +
			   ddosguard_main.msg_id_base);
    d->context = mp->context;
    d->kind = p->kind;
    d->af = p->key.af;
    d->plen = p->key.plen;
    d->fib_index = htonl (p->key.fib_index & 0x00ffffff);
    clib_memcpy_fast (d->addr, p->key.addr, 16);
    vl_api_send_msg (reg, (u8 *) d);
  }
}

/* ---------------- 封禁 ---------------- */
static void
vl_api_ddosguard_block_add_del_t_handler
  (vl_api_ddosguard_block_add_del_t *mp)
{
  vl_api_ddosguard_block_add_del_reply_t *rmp;
  ddosguard_key_t key;
  int rv;

  if (mp->af != 4 && mp->af != 6)
    rv = VNET_API_ERROR_INVALID_VALUE;
  else
    {
      ddosguard_key_set (&key, ntohl (mp->fib_index), mp->af, mp->plen,
			 mp->addr);
      rv = mp->is_add ?
	ddosguard_cfg_block_add (&key, ntohl (mp->timeout_s), mp->manual, 0xFE) :
	ddosguard_cfg_block_del (&key);
    }
  REPLY_MACRO (VL_API_DDOSGUARD_BLOCK_ADD_DEL_REPLY);
}

static void
vl_api_ddosguard_block_dump_t_handler (vl_api_ddosguard_block_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration
    (mp->client_index);
  ddosguard_block_t *b;

  if (!reg)
    return;
  pool_foreach (b, ddosguard_main.block_pool)
  {
    vl_api_ddosguard_block_details_t *d = vl_msg_api_alloc (sizeof (*d));
    clib_memset (d, 0, sizeof (*d));
    d->_vl_msg_id = htons (VL_API_DDOSGUARD_BLOCK_DETAILS +
			   ddosguard_main.msg_id_base);
    d->context = mp->context;
    d->af = b->key.af;
    d->plen = b->key.plen;
    d->manual = b->manual;
    d->fib_index = htonl (b->key.fib_index);
    d->attack_id = htonl (b->attack_id);
    d->expire_s = htonl (b->expire_s);
    d->blocked = clib_host_to_net_u64 (b->blocked);
    clib_memcpy_fast (d->addr, b->key.addr, 16);
    vl_api_send_msg (reg, (u8 *) d);
  }
}

/* ---------------- 全局 ---------------- */
static void
vl_api_ddosguard_global_set_t_handler (vl_api_ddosguard_global_set_t *mp)
{
  vl_api_ddosguard_global_set_reply_t *rmp;
  ddosguard_snapshot_t g;
  int rv = 0;

  clib_memset (&g, 0, sizeof (g));
  g.enforce = mp->enforce;
  g.alert_rate_per_s = ntohl (mp->alert_rate_per_s);
  g.max_blocks = ntohl (mp->max_blocks);
  g.limit_pps_src = ntohl (mp->limit_pps_src);
  g.limit_pps_victim = ntohl (mp->limit_pps_victim);
  g.rule_ttl_s = ntohl (mp->rule_ttl_s);
  g.copy_pps = ntohl (mp->copy_pps);
  ddosguard_cfg_global_set (&g);
  REPLY_MACRO (VL_API_DDOSGUARD_GLOBAL_SET_REPLY);
}

static void
vl_api_ddosguard_global_get_t_handler (vl_api_ddosguard_global_get_t *mp)
{
  vl_api_ddosguard_global_get_reply_t *rmp;
  ddosguard_snapshot_t *s = __atomic_load_n (&ddosguard_main.cur,
					     __ATOMIC_ACQUIRE);

  rmp = vl_msg_api_alloc (sizeof (*rmp));
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = htons (VL_API_DDOSGUARD_GLOBAL_GET_REPLY +
			   ddosguard_main.msg_id_base);
  rmp->context = mp->context;
  rmp->enforce = s->enforce;
  rmp->alert_rate_per_s = htonl (s->alert_rate_per_s);
  rmp->max_blocks = htonl (s->max_blocks);
  rmp->limit_pps_src = htonl (s->limit_pps_src);
  rmp->limit_pps_victim = htonl (s->limit_pps_victim);
  rmp->rule_ttl_s = htonl (s->rule_ttl_s);
  rmp->copy_pps = htonl (s->copy_pps);
  vl_api_send_msg (vl_api_client_index_to_registration (mp->client_index),
		   (u8 *) rmp);
}

/* ---------------- 统计 ---------------- */
static void
vl_api_ddosguard_stats_dump_t_handler (vl_api_ddosguard_stats_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration
    (mp->client_index);
  ddosguard_main_t *dm = &ddosguard_main;
  u32 i;

  if (!reg)
    return;
  for (i = 0; i < DDOSGUARD_N_ATTACKS; i++)
    {
      vl_api_ddosguard_stats_details_t *d = vl_msg_api_alloc (sizeof (*d));
      clib_memset (d, 0, sizeof (*d));
      d->_vl_msg_id = htons (VL_API_DDOSGUARD_STATS_DETAILS +
			     dm->msg_id_base);
      d->context = mp->context;
      d->attack = i;
      d->hits = clib_host_to_net_u64 (ddosguard_stat_sum (DDOSGUARD_STAT_HITS, i));
      d->dropped = clib_host_to_net_u64 (ddosguard_stat_sum (DDOSGUARD_STAT_DROPPED, i));
      d->limited = clib_host_to_net_u64 (ddosguard_stat_sum (DDOSGUARD_STAT_LIMITED, i));
      d->blocked = clib_host_to_net_u64 (ddosguard_stat_sum (DDOSGUARD_STAT_BLOCKED, i));
      d->alerted = clib_host_to_net_u64 (ddosguard_stat_sum (DDOSGUARD_STAT_ALERTED, i));
      d->alert_dropped = clib_host_to_net_u64 (dm->alert_dropped);
      vl_api_send_msg (reg, (u8 *) d);
    }
}

/* ---------------- 告警订阅 ---------------- */
static void
vl_api_ddosguard_want_alert_t_handler (vl_api_ddosguard_want_alert_t *mp)
{
  vl_api_ddosguard_want_alert_reply_t *rmp;
  int rv = 0;

  ddosguard_main.want_alert = mp->enable;
  ddosguard_main.client_index_want = mp->client_index;
  REPLY_MACRO (VL_API_DDOSGUARD_WANT_ALERT_REPLY);
}

#include <ddosguard/ddosguard.api.c>

static clib_error_t *
ddosguard_api_hookup (vlib_main_t *vm)
{
  REPLY_MSG_ID_BASE = setup_message_id_table ();
  return 0;
}

VLIB_API_INIT_FUNCTION (ddosguard_api_hookup);
