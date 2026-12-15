/*
 * SPDX-License-Identifier: Apache-2.0
 * scanguard_api.c - binary API 处理函数（P1）。
 *
 * 顺序：#define REPLY_MSG_ID_BASE 必须在 api_helper_macros.h 之前；
 * 生成的 scanguard.api.c 在 handler 之后 include（同 sgcore_api.c）。
 */
#include <scanguard/scanguard.h>
#include <vnet/api_errno.h>
#include <vnet/interface.h>
#include <vlibmemory/api.h>
#include <scanguard/scanguard.api_enum.h>
#include <scanguard/scanguard.api_types.h>

#define REPLY_MSG_ID_BASE scanguard_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
sg_api_reason (const u8 *in, char *out)
{
  size_t n = strnlen ((const char *) in, SG_REASON_MAX + 1);

  if (n > SG_REASON_MAX)
    n = SG_REASON_MAX;
  memcpy (out, in, n);
  out[n] = '\0';
}

/* P-8：审计保留条数（C-20）。sgcore 不可用时用默认值。 */
static u32
sg_audit_retain_now (void)
{
  scanguard_main_t *sm = &scanguard_main;
  u32 r = SG_AUDIT_RETAIN_DEFAULT;

  if (__atomic_load_n (&sm->sgcore_ok, __ATOMIC_ACQUIRE))
    r = sm->sgc_audit_retain ();
  return r > SG_AUDIT_MAX ? SG_AUDIT_MAX : r;
}

/* P-8：把审计记录推送给已订阅的客户端（与告警共用订阅）。 */
static void
sg_audit_push_event (const sg_audit_t *r)
{
  scanguard_main_t *sm = &scanguard_main;
  u32 i;

  for (i = 0; i < vec_len (sm->alert_clients); i++)
    {
      u32 ci = sm->alert_clients[i];
      vl_api_registration_t *reg = vl_api_client_index_to_registration (ci);
      vl_api_scanguard_audit_t *mp;

      if (!reg || !vl_api_can_send_msg (reg))
	continue;
      mp = vl_msg_api_alloc (sizeof (*mp));
      clib_memset (mp, 0, sizeof (*mp));
      mp->_vl_msg_id = htons (VL_API_SCANGUARD_AUDIT + sm->msg_id_base);
      mp->client_index = ci;
      mp->ts_ms = clib_host_to_net_u64 (r->ts_ms);
      mp->op = r->op;
      mp->sw_if_index = htonl (r->sw_if_index);
      mp->attack = r->attack;
      clib_memcpy (mp->reason, r->reason, sizeof (mp->reason));
      vl_api_send_msg (reg, (u8 *) mp);
    }
}

/* P-8：记录一条成功的写操作（环形，超过保留条数时丢弃最旧的）。 */
static void
sg_audit_add (u8 op, u32 sw, u8 attack, const char *reason)
{
  scanguard_main_t *sm = &scanguard_main;
  u32 retain = sg_audit_retain_now (), idx;
  sg_audit_t *r;

  if (!retain)
    return;
  while (sm->audit_n >= retain)
    {
      sm->audit_head = (sm->audit_head + 1) % SG_AUDIT_MAX;
      sm->audit_n--;
    }
  idx = (sm->audit_head + sm->audit_n) % SG_AUDIT_MAX;
  r = &sm->audit[idx];
  clib_memset (r, 0, sizeof (*r));
  r->ts_ms = (u64) (vlib_time_now (vlib_get_main ()) * 1000.0);
  r->op = op;
  r->sw_if_index = sw;
  r->attack = attack;
  strncpy (r->reason, reason, SG_REASON_MAX);
  sm->audit_n++;
  sg_audit_push_event (r);
}

static void
vl_api_scanguard_caps_get_t_handler (vl_api_scanguard_caps_get_t *mp)
{
  vl_api_scanguard_caps_get_reply_t *rmp;
  int rv = 0;

  sg_resolve_sgcore ();
  REPLY_MACRO2 (VL_API_SCANGUARD_CAPS_GET_REPLY, ({
		  rmp->version = htonl (1);
		  rmp->attack_mask = htonl (3);
		  rmp->workers = htonl (vlib_get_n_threads () - 1);
		  rmp->sgcore_available = __atomic_load_n (
		    &scanguard_main.sgcore_ok, __ATOMIC_ACQUIRE);
		  rmp->alert_rate_per_s = htonl (scanguard_main.alert_rate_per_s);
		  rmp->features = htonl (SG_FEAT_GLOBAL_GET | SG_FEAT_STATUS_FULL |
					 SG_FEAT_VERDICT_EVENTS);
		  rmp->max_ifs = htonl (SG_IF_MAX);
		  rmp->alert_ring = htonl (SG_ALERT_RING);
		  rmp->audit_retain = htonl (sg_audit_retain_now ());
		}));
}

static void
vl_api_scanguard_global_get_t_handler (vl_api_scanguard_global_get_t *mp)
{
  vl_api_scanguard_global_get_reply_t *rmp;
  int rv = 0;

  REPLY_MACRO2 (VL_API_SCANGUARD_GLOBAL_GET_REPLY, ({
		  rmp->alert_rate_per_s = htonl (scanguard_main.alert_rate_per_s);
		}));
}

static void
vl_api_scanguard_global_set_t_handler (vl_api_scanguard_global_set_t *mp)
{
  vl_api_scanguard_global_set_reply_t *rmp;
  char reason[SG_REASON_MAX + 1];
  u32 rate = ntohl (mp->alert_rate_per_s);
  int rv;

  sg_api_reason (mp->reason, reason);
  rv = sg_reason_ok (reason);
  if (!rv && (rate < 1 || rate > SG_ALERT_RATE_MAX))
    rv = -EINVAL;
  if (!rv)
    {
      scanguard_main.alert_rate_per_s = rate;
      sg_audit_add (SG_AUDIT_GLOBAL_SET, 0, 0xff, reason);
    }
  REPLY_MACRO (VL_API_SCANGUARD_GLOBAL_SET_REPLY);
}

static void
vl_api_scanguard_attack_set_t_handler (vl_api_scanguard_attack_set_t *mp)
{
  vl_api_scanguard_attack_set_reply_t *rmp;
  char reason[SG_REASON_MAX + 1];
  sg_attack_cfg_t in;
  u32 sw = ntohl (mp->sw_if_index);
  int rv;

  sg_api_reason (mp->reason, reason);
  rv = sg_reason_ok (reason);
  if (!rv && !vnet_sw_interface_is_api_valid (vnet_get_main (), sw))
    rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
  if (!rv)
    {
      clib_memset (&in, 0, sizeof (in));
      in.enabled = mp->enabled;
      in.actions = mp->actions;
      in.max_rate = ntohl (mp->max_rate);
      in.window_ms = ntohl (mp->window_ms);
      in.block_time_min = ntohl (mp->block_time_min);
      rv = sg_attack_set (sw, mp->attack, &in);
      if (!rv)
	sg_audit_add (SG_AUDIT_ATTACK_SET, sw, mp->attack, reason);
    }
  REPLY_MACRO (VL_API_SCANGUARD_ATTACK_SET_REPLY);
}

static void
vl_api_scanguard_if_clear_t_handler (vl_api_scanguard_if_clear_t *mp)
{
  vl_api_scanguard_if_clear_reply_t *rmp;
  char reason[SG_REASON_MAX + 1];
  u32 sw = ntohl (mp->sw_if_index);
  int rv;

  sg_api_reason (mp->reason, reason);
  rv = sg_reason_ok (reason);
  if (!rv && !vnet_sw_interface_is_api_valid (vnet_get_main (), sw))
    rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
  if (!rv)
    {
      rv = sg_if_clear (sw);
      if (!rv)
	sg_audit_add (SG_AUDIT_IF_CLEAR, sw, 0xff, reason);
    }
  REPLY_MACRO (VL_API_SCANGUARD_IF_CLEAR_REPLY);
}

static void
vl_api_scanguard_verdict_clear_t_handler (vl_api_scanguard_verdict_clear_t *mp)
{
  vl_api_scanguard_verdict_clear_reply_t *rmp;
  char reason[SG_REASON_MAX + 1];
  u32 src = 0;
  int rv;

  sg_api_reason (mp->reason, reason);
  clib_memcpy (&src, mp->src, 4);
  rv = sg_reason_ok (reason);
  if (!rv && !__atomic_load_n (&scanguard_main.sgcore_ok, __ATOMIC_ACQUIRE))
    rv = -ENOSYS;
  if (!rv)
    rv = scanguard_main.sgc_verdict_clear (mp->clear_all, ntohl (mp->sw_if_index),
					   mp->attack, src, reason);
  REPLY_MACRO (VL_API_SCANGUARD_VERDICT_CLEAR_REPLY);
}

static void
sg_send_attack_details (vl_api_registration_t *reg, u32 context, u32 sw, u8 a)
{
  scanguard_main_t *sm = &scanguard_main;
  sg_attack_cfg_t *c = &sm->cfg[sw][a];
  vl_api_scanguard_attack_details_t *d;
  u8 bs = 0, reason = SG_SUSP_NONE;

  d = vl_msg_api_alloc (sizeof (*d));
  clib_memset (d, 0, sizeof (*d));
  d->_vl_msg_id = htons (VL_API_SCANGUARD_ATTACK_DETAILS + sm->msg_id_base);
  d->context = context;
  d->sw_if_index = htonl (sw);
  d->attack = a;
  d->enabled = c->enabled;
  d->actions = c->actions;
  d->effective_actions = sg_status_effective (sw, c->actions, &bs, &reason);
  d->block_suspended = bs;
  d->block_suspend_reason = reason;
  d->degraded_since_ms = clib_host_to_net_u64 (
    reason == SG_SUSP_SGCORE_UNAVAILABLE ? sm->degraded_since_ms : 0);
  d->last_trigger_ms = clib_host_to_net_u64 (sm->last_trig_ms[sw][a]);
  d->max_rate = htonl (c->max_rate);
  d->window_ms = htonl (c->window_ms);
  d->block_time_min = htonl (c->block_time_min);
  vl_api_send_msg (reg, (u8 *) d);
}

static void
vl_api_scanguard_attack_dump_t_handler (vl_api_scanguard_attack_dump_t *mp)
{
  vl_api_registration_t *reg;
  u32 sw_lo = 0, sw_hi = SG_IF_MAX, sw, a;
  u32 want = ntohl (mp->sw_if_index);
  u32 start = ntohl (mp->start), max = ntohl (mp->max), idx = 0, sent = 0;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  if (want != ~0u)
    {
      if (want >= SG_IF_MAX)
	return;
      sw_lo = want;
      sw_hi = want + 1;
    }
  /* P-2：序号为已配置行的顺序（接口、类）；返回 [start, start+max) 的行。 */
  for (sw = sw_lo; sw < sw_hi; sw++)
    for (a = 0; a < SG_CLS_MAX; a++)
      if (scanguard_main.cfg[sw][a].configured)
	{
	  if (idx >= start && sent < max)
	    {
	      sg_send_attack_details (reg, mp->context, sw, a);
	      sent++;
	    }
	  idx++;
	}
}

/* P-8：审计查询（分页，最旧在前）。 */
static void
vl_api_scanguard_audit_dump_t_handler (vl_api_scanguard_audit_dump_t *mp)
{
  scanguard_main_t *sm = &scanguard_main;
  vl_api_registration_t *reg;
  u32 start = ntohl (mp->start), max = ntohl (mp->max), i;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  for (i = start; i < sm->audit_n && i - start < max; i++)
    {
      const sg_audit_t *r = &sm->audit[(sm->audit_head + i) % SG_AUDIT_MAX];
      vl_api_scanguard_audit_details_t *d;

      d = vl_msg_api_alloc (sizeof (*d));
      clib_memset (d, 0, sizeof (*d));
      d->_vl_msg_id = htons (VL_API_SCANGUARD_AUDIT_DETAILS + sm->msg_id_base);
      d->context = mp->context;
      d->ts_ms = clib_host_to_net_u64 (r->ts_ms);
      d->op = r->op;
      d->sw_if_index = htonl (r->sw_if_index);
      d->attack = r->attack;
      clib_memcpy (d->reason, r->reason, sizeof (d->reason));
      vl_api_send_msg (reg, (u8 *) d);
    }
}

static void
vl_api_scanguard_stats_get_t_handler (vl_api_scanguard_stats_get_t *mp)
{
  vl_api_scanguard_stats_get_reply_t *rmp;
  u32 sw = ntohl (mp->sw_if_index);
  sg_cnt_t sum;
  int rv = 0;

  clib_memset (&sum, 0, sizeof (sum));
  if (sw >= SG_IF_MAX || mp->attack >= SG_CLS_MAX)
    rv = -EINVAL;
  else
    sg_sum_cnt (sw, mp->attack, &sum);
  REPLY_MACRO2 (VL_API_SCANGUARD_STATS_GET_REPLY, ({
		  rmp->triggered = clib_host_to_net_u64 (sum.triggered);
		  rmp->matched = clib_host_to_net_u64 (sum.matched);
		  rmp->dropped = clib_host_to_net_u64 (sum.dropped);
		  rmp->copied = clib_host_to_net_u64 (sum.copied);
		  rmp->alerted = clib_host_to_net_u64 (sum.alerted);
		  rmp->alert_dropped = clib_host_to_net_u64 (sum.alert_dropped);
		  rmp->block_requested = clib_host_to_net_u64 (sum.block_requested);
		  rmp->block_denied = clib_host_to_net_u64 (sum.block_denied);
		  rmp->table_full = clib_host_to_net_u64 (sum.table_full);
		  rmp->skipped_allow = clib_host_to_net_u64 (sum.skipped_allow);
		  rmp->skipped_detected = clib_host_to_net_u64 (sum.skipped_detected);
		}));
}

static void
vl_api_scanguard_want_alerts_t_handler (vl_api_scanguard_want_alerts_t *mp)
{
  vl_api_scanguard_want_alerts_reply_t *rmp;
  scanguard_main_t *sm = &scanguard_main;
  u32 pos = vec_search (sm->alert_clients, mp->client_index);
  int rv = 0;

  if (mp->enable && pos == ~0)
    vec_add1 (sm->alert_clients, mp->client_index);
  else if (!mp->enable && pos != ~0)
    vec_del1 (sm->alert_clients, pos);
  REPLY_MACRO (VL_API_SCANGUARD_WANT_ALERTS_REPLY);
}

#include <scanguard/scanguard.api.c>

static clib_error_t *
scanguard_api_hookup (vlib_main_t *vm)
{
  REPLY_MSG_ID_BASE = setup_message_id_table ();
  return 0;
}

VLIB_API_INIT_FUNCTION (scanguard_api_hookup);
