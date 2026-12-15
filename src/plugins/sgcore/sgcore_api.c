/*
 * SPDX-License-Identifier: Apache-2.0
 * sgcore_api.c - binary API 处理函数（P1）。
 *
 * 顺序：#define REPLY_MSG_ID_BASE 必须在 api_helper_macros.h 之前；
 * 生成的 sgcore.api.c 在 handler 之后 include（与 laguard_api.c 相同）。
 */
#include <sgcore/sgcore.h>
#include <vnet/api_errno.h>
#include <vnet/interface.h>
#include <vlibmemory/api.h>
#include <sgcore/sgcore.api_enum.h>
#include <sgcore/sgcore.api_types.h>

#define REPLY_MSG_ID_BASE sgcore_main.msg_id_base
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

static void
vl_api_sgcore_caps_get_t_handler (vl_api_sgcore_caps_get_t *mp)
{
  vl_api_sgcore_caps_get_reply_t *rmp;
  int rv = 0;

  REPLY_MACRO2 (VL_API_SGCORE_CAPS_GET_REPLY, ({
		  rmp->version = htonl (SG_VERSION);
		  rmp->verdict_drop_cap_max = htonl (SG_VERDICT_CAP_MAX);
		  rmp->block_slots = htonl (SG_BLOCK_SLOTS);
		  rmp->verdict_slots = htonl (SG_VERDICT_SLOTS);
		  rmp->allow_max = htonl (SG_ALLOW_MAX);
		  rmp->protect_max = htonl (SG_PROTECT_MAX);
		  rmp->workers = htonl (vlib_get_n_threads () - 1);
		}));
}

static void
vl_api_sgcore_auto_mitigation_set_t_handler (
  vl_api_sgcore_auto_mitigation_set_t *mp)
{
  vl_api_sgcore_auto_mitigation_set_reply_t *rmp;
  char reason[SG_REASON_MAX + 1];
  int rv;

  sg_api_reason (mp->reason, reason);
  rv = sg_auto_mitigation_set (mp->enable, reason);
  REPLY_MACRO (VL_API_SGCORE_AUTO_MITIGATION_SET_REPLY);
}

static void
vl_api_sgcore_block_policy_set_t_handler (
  vl_api_sgcore_block_policy_set_t *mp)
{
  vl_api_sgcore_block_policy_set_reply_t *rmp;
  char reason[SG_REASON_MAX + 1];
  int rv;

  sg_api_reason (mp->reason, reason);
  rv = sg_block_policy_set (mp->auto_block, mp->gate_mask, reason);
  REPLY_MACRO (VL_API_SGCORE_BLOCK_POLICY_SET_REPLY);
}

static void
vl_api_sgcore_global_set_t_handler (vl_api_sgcore_global_set_t *mp)
{
  vl_api_sgcore_global_set_reply_t *rmp;
  char reason[SG_REASON_MAX + 1];
  int rv;

  sg_api_reason (mp->reason, reason);
  rv = sg_global_set (ntohl (mp->verdict_drop_cap), reason);
  REPLY_MACRO (VL_API_SGCORE_GLOBAL_SET_REPLY);
}

static void
vl_api_sgcore_allow_add_del_t_handler (vl_api_sgcore_allow_add_del_t *mp)
{
  vl_api_sgcore_allow_add_del_reply_t *rmp;
  char reason[SG_REASON_MAX + 1];
  u32 addr;
  int rv;

  sg_api_reason (mp->reason, reason);
  clib_memcpy (&addr, mp->address, 4);
  if (mp->is_add)
    rv = sg_allow_add (addr, mp->len, ntohl (mp->expire_min), reason);
  else
    rv = sg_allow_del (addr, mp->len, reason);
  REPLY_MACRO (VL_API_SGCORE_ALLOW_ADD_DEL_REPLY);
}

static void
vl_api_sgcore_protect_add_del_t_handler (vl_api_sgcore_protect_add_del_t *mp)
{
  vl_api_sgcore_protect_add_del_reply_t *rmp;
  char reason[SG_REASON_MAX + 1];
  u32 addr;
  int rv;

  sg_api_reason (mp->reason, reason);
  clib_memcpy (&addr, mp->address, 4);
  if (mp->is_add)
    rv = sg_protect_add (addr, mp->len, reason);
  else
    rv = sg_protect_del (addr, mp->len, reason);
  REPLY_MACRO (VL_API_SGCORE_PROTECT_ADD_DEL_REPLY);
}

static void
vl_api_sgcore_block_add_del_t_handler (vl_api_sgcore_block_add_del_t *mp)
{
  vl_api_sgcore_block_add_del_reply_t *rmp;
  char reason[SG_REASON_MAX + 1];
  u32 addr;
  int rv;

  sg_api_reason (mp->reason, reason);
  clib_memcpy (&addr, mp->address, 4);
  if (mp->is_add)
    rv = sg_block_add (addr, ntohl (mp->expire_min), reason);
  else
    rv = sg_block_del (addr, reason);
  REPLY_MACRO (VL_API_SGCORE_BLOCK_ADD_DEL_REPLY);
}

static void
vl_api_sgcore_verdict_clear_t_handler (vl_api_sgcore_verdict_clear_t *mp)
{
  vl_api_sgcore_verdict_clear_reply_t *rmp;
  char reason[SG_REASON_MAX + 1];
  u32 src = 0;
  int rv;

  sg_api_reason (mp->reason, reason);
  clib_memcpy (&src, mp->src, 4);
  rv = sg_verdict_clear_range (mp->clear_all, ntohl (mp->sw_if_index),
			       mp->attack, src, reason);
  REPLY_MACRO (VL_API_SGCORE_VERDICT_CLEAR_REPLY);
}

static void
vl_api_sgcore_interface_enable_disable_t_handler (
  vl_api_sgcore_interface_enable_disable_t *mp)
{
  vl_api_sgcore_interface_enable_disable_reply_t *rmp;
  u32 sw_if_index = ntohl (mp->sw_if_index);
  int rv = 0;

  if (!vnet_sw_interface_is_api_valid (vnet_get_main (), sw_if_index))
    rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
  else
    rv = vnet_feature_enable_disable ("ip4-unicast", "sgcore-policy-ip4",
				      sw_if_index, mp->enable, 0, 0);
  REPLY_MACRO (VL_API_SGCORE_INTERFACE_ENABLE_DISABLE_REPLY);
}

static void
vl_api_sgcore_retention_set_t_handler (vl_api_sgcore_retention_set_t *mp)
{
  vl_api_sgcore_retention_set_reply_t *rmp;
  char reason[SG_REASON_MAX + 1];
  int rv;

  sg_api_reason (mp->reason, reason);
  rv = sg_retention_set (ntohl (mp->audit_retain), ntohl (mp->verdict_hyst_pct), reason);
  REPLY_MACRO (VL_API_SGCORE_RETENTION_SET_REPLY);
}

static void
vl_api_sgcore_retention_get_t_handler (vl_api_sgcore_retention_get_t *mp)
{
  vl_api_sgcore_retention_get_reply_t *rmp;
  int rv = 0;

  REPLY_MACRO2 (VL_API_SGCORE_RETENTION_GET_REPLY, ({
		  rmp->audit_retain = htonl (sgcore_main.audit_retain);
		  rmp->verdict_hyst_pct = htonl (sgcore_main.verdict_hyst_pct);
		}));
}

static void
vl_api_sgcore_stats_get_t_handler (vl_api_sgcore_stats_get_t *mp)
{
  vl_api_sgcore_stats_get_reply_t *rmp;
  sgcore_main_t *sm = &sgcore_main;
  u32 n_allow = 0, n_protect = 0, i;
  int rv = 0;

  for (i = 0; i < SG_ALLOW_MAX; i++)
    n_allow += sm->allow[i].used;
  for (i = 0; i < SG_PROTECT_MAX; i++)
    n_protect += sm->protect[i].used;

  REPLY_MACRO2 (VL_API_SGCORE_STATS_GET_REPLY, ({
		  rmp->block_live = htonl (sm->block.live);
		  rmp->verdict_live = htonl (sm->verdict.live);
		  rmp->verdict_cap = htonl (sm->verdict_cap);
		  rmp->verdict_full = sm->verdict_full;
		  rmp->allow_count = htonl (n_allow);
		  rmp->protect_count = htonl (n_protect);
		  rmp->gate_denied = clib_host_to_net_u64 (sm->gate_denied);
		  rmp->urpf_denied = clib_host_to_net_u64 (sm->urpf_denied);
		  rmp->policy_skip = clib_host_to_net_u64 (sm->policy_skip);
		  rmp->table_full = clib_host_to_net_u64 (sm->table_full);
		  rmp->verdict_drop_rejected =
		    clib_host_to_net_u64 (sm->verdict_drop_rejected);
		  rmp->req_pushed = clib_host_to_net_u64 (sgcore_req_pushed ());
		  rmp->req_dropped = clib_host_to_net_u64 (sgcore_req_dropped ());
		  rmp->txn_reentry = clib_host_to_net_u64 (sm->txn_reentry);
		  rmp->allow_hits = clib_host_to_net_u64 (sg_node_error_sum (SGCORE_ERROR_ALLOW));
		  rmp->block_hits = clib_host_to_net_u64 (sg_node_error_sum (SGCORE_ERROR_BLOCKED));
		  rmp->block_denied = clib_host_to_net_u64 (sm->gate_denied + sm->urpf_denied +
							    sm->policy_skip);
		}));
}

/* ---------------- dump ---------------- */

static void
vl_api_sgcore_allow_dump_t_handler (vl_api_sgcore_allow_dump_t *mp)
{
  vl_api_registration_t *reg;
  u32 i;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  for (i = 0; i < SG_ALLOW_MAX; i++)
    {
      sg_pfx_t *e = &sgcore_main.allow[i];
      vl_api_sgcore_allow_details_t *d;
      u32 a;

      if (!e->used)
	continue;
      d = vl_msg_api_alloc (sizeof (*d));
      clib_memset (d, 0, sizeof (*d));
      d->_vl_msg_id = htons (VL_API_SGCORE_ALLOW_DETAILS + sgcore_main.msg_id_base);
      d->context = mp->context;
      a = clib_host_to_net_u32 (e->addr);
      clib_memcpy (d->address, &a, 4);
      d->len = e->len;
      d->expire_s = htonl (e->expire_s);
      clib_memcpy (d->reason, e->reason, SG_REASON_MAX);
      d->permanent = e->expire_s == 0;
      d->remaining_s = htonl (e->expire_s > sgcore_main.now_s ?
			      e->expire_s - sgcore_main.now_s : 0);
      vl_api_send_msg (reg, (u8 *) d);
    }
}

static void
vl_api_sgcore_protect_dump_t_handler (vl_api_sgcore_protect_dump_t *mp)
{
  vl_api_registration_t *reg;
  u32 i;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  for (i = 0; i < SG_PROTECT_MAX; i++)
    {
      sg_pfx_t *e = &sgcore_main.protect[i];
      vl_api_sgcore_protect_details_t *d;
      u32 a;

      if (!e->used)
	continue;
      d = vl_msg_api_alloc (sizeof (*d));
      clib_memset (d, 0, sizeof (*d));
      d->_vl_msg_id = htons (VL_API_SGCORE_PROTECT_DETAILS + sgcore_main.msg_id_base);
      d->context = mp->context;
      a = clib_host_to_net_u32 (e->addr);
      clib_memcpy (d->address, &a, 4);
      d->len = e->len;
      clib_memcpy (d->reason, e->reason, SG_REASON_MAX);
      vl_api_send_msg (reg, (u8 *) d);
    }
}

static void
vl_api_sgcore_block_dump_t_handler (vl_api_sgcore_block_dump_t *mp)
{
  vl_api_registration_t *reg;
  sg_blk_arr_t *a;
  u32 i;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  a = atomic_load_explicit (&sgcore_main.block.arr, memory_order_relaxed);
  for (i = 0; i < a->cap; i++)
    {
      uint64_t w = atomic_load_explicit (&a->slot[i], memory_order_relaxed);
      vl_api_sgcore_block_details_t *d;
      u32 addr;

      if (SG_BLK_STATE (w) != SG_BLK_VALID)
	continue;
      d = vl_msg_api_alloc (sizeof (*d));
      clib_memset (d, 0, sizeof (*d));
      d->_vl_msg_id = htons (VL_API_SGCORE_BLOCK_DETAILS + sgcore_main.msg_id_base);
      d->context = mp->context;
      addr = SG_BLK_ADDR (w);
      clib_memcpy (d->address, &addr, 4);
      d->expire_s = htonl (SG_BLK_EXP (w));
      d->permanent = SG_BLK_EXP (w) == 0;
      d->remaining_s = htonl (SG_BLK_EXP (w) > sgcore_main.now_s ?
			      SG_BLK_EXP (w) - sgcore_main.now_s : 0);
      {
	sg_bmeta_t *m = NULL;
	u32 j;

	for (j = 0; j < ARRAY_LEN (sgcore_main.bmeta); j++)
	  if (sgcore_main.bmeta[j].used && sgcore_main.bmeta[j].addr == addr)
	    {
	      m = &sgcore_main.bmeta[j];
	      break;
	    }
	if (m)
	  {
	    d->origin = m->origin;
	    d->owner = m->owner;
	    d->attack = m->attack;
	    d->reason_count = htonl (m->count);
	    clib_memcpy (d->reason, m->reason, SG_REASON_MAX);
	  }
	else
	  d->attack = SG_ATTACK_ANY;
      }
      vl_api_send_msg (reg, (u8 *) d);
    }
}

static void
vl_api_sgcore_verdict_dump_t_handler (vl_api_sgcore_verdict_dump_t *mp)
{
  vl_api_registration_t *reg;
  sg_varr_t *a;
  u32 i;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  a = atomic_load_explicit (&sgcore_main.verdict.arr, memory_order_relaxed);
  for (i = 0; i < a->cap; i++)
    {
      sg_vrec_t *p = atomic_load_explicit (&a->slot[i], memory_order_relaxed);
      vl_api_sgcore_verdict_details_t *d;

      if (!p || p == SG_VTOMB)
	continue;
      d = vl_msg_api_alloc (sizeof (*d));
      clib_memset (d, 0, sizeof (*d));
      d->_vl_msg_id = htons (VL_API_SGCORE_VERDICT_DETAILS + sgcore_main.msg_id_base);
      d->context = mp->context;
      d->sw_if_index = htonl (p->ifx);
      d->attack = p->cls;
      clib_memcpy (d->src, &p->src, 4);
      clib_memcpy (d->dst, &p->dst, 4);
      d->since_ms = clib_host_to_net_u64 (p->since_ms);
      d->hits = clib_host_to_net_u64 (
	atomic_load_explicit (&p->hits, memory_order_relaxed));
      vl_api_send_msg (reg, (u8 *) d);
    }
}

static void
vl_api_sgcore_allow_clear_t_handler (vl_api_sgcore_allow_clear_t *mp)
{
  vl_api_sgcore_allow_clear_reply_t *rmp;
  char reason[SG_REASON_MAX + 1];
  int rv;

  sg_api_reason (mp->reason, reason);
  rv = sg_allow_clear (reason);
  REPLY_MACRO (VL_API_SGCORE_ALLOW_CLEAR_REPLY);
}

static void
vl_api_sgcore_protect_clear_t_handler (vl_api_sgcore_protect_clear_t *mp)
{
  vl_api_sgcore_protect_clear_reply_t *rmp;
  char reason[SG_REASON_MAX + 1];
  int rv;

  sg_api_reason (mp->reason, reason);
  rv = sg_protect_clear (reason);
  REPLY_MACRO (VL_API_SGCORE_PROTECT_CLEAR_REPLY);
}

static void
vl_api_sgcore_block_clear_t_handler (vl_api_sgcore_block_clear_t *mp)
{
  vl_api_sgcore_block_clear_reply_t *rmp;
  char reason[SG_REASON_MAX + 1];
  int rv;

  sg_api_reason (mp->reason, reason);
  rv = sg_block_clear (mp->scope, reason);
  REPLY_MACRO (VL_API_SGCORE_BLOCK_CLEAR_REPLY);
}

static void
vl_api_sgcore_global_get_t_handler (vl_api_sgcore_global_get_t *mp)
{
  vl_api_sgcore_global_get_reply_t *rmp;
  int rv = 0;

  REPLY_MACRO2 (VL_API_SGCORE_GLOBAL_GET_REPLY, ({
		  rmp->verdict_drop_cap = htonl (sgcore_main.verdict_cap);
		}));
}

static void
vl_api_sgcore_auto_mitigation_get_t_handler (vl_api_sgcore_auto_mitigation_get_t *mp)
{
  vl_api_sgcore_auto_mitigation_get_reply_t *rmp;
  int rv = 0;

  REPLY_MACRO2 (VL_API_SGCORE_AUTO_MITIGATION_GET_REPLY, ({
		  rmp->enable = !!(sg_cfg_get () & SG_CFG_AUTO_MITIGATION);
		}));
}

static void
vl_api_sgcore_block_policy_get_t_handler (vl_api_sgcore_block_policy_get_t *mp)
{
  vl_api_sgcore_block_policy_get_reply_t *rmp;
  u64 cfg = sg_cfg_get ();
  int rv = 0;

  REPLY_MACRO2 (VL_API_SGCORE_BLOCK_POLICY_GET_REPLY, ({
		  rmp->auto_block = !!(cfg & SG_CFG_AUTO_BLOCK);
		  rmp->gate_mask = (cfg & SG_CFG_GATE_URPF_STRICT) ? 0x02 : 0;
		}));
}

static void
vl_api_sgcore_verdict_usage_get_t_handler (vl_api_sgcore_verdict_usage_get_t *mp)
{
  vl_api_sgcore_verdict_usage_get_reply_t *rmp;
  int rv = 0;

  REPLY_MACRO2 (VL_API_SGCORE_VERDICT_USAGE_GET_REPLY, ({
		  rmp->live = htonl (sgcore_main.verdict.live);
		  rmp->cap = htonl (sgcore_main.verdict_cap);
		  rmp->full = sgcore_main.verdict_full;
		  rmp->hyst_pct = htonl (sgcore_main.verdict_hyst_pct);
		  rmp->rejected = clib_host_to_net_u64 (sgcore_main.verdict_drop_rejected);
		}));
}

static void
vl_api_sgcore_sync_status_get_t_handler (vl_api_sgcore_sync_status_get_t *mp)
{
  vl_api_sgcore_sync_status_get_reply_t *rmp;
  vlib_main_t *vm = vlib_get_main ();
  f64 now = vlib_time_now (vm);
  f64 tick_age = now - sgcore_main.last_tick;
  f64 urpf_age = now - sgcore_main.urpf_poll_at;
  int rv = 0;

  REPLY_MACRO2 (VL_API_SGCORE_SYNC_STATUS_GET_REPLY, ({
		  rmp->proc_stalled = tick_age > 1.0;
		  rmp->last_tick_age_ms = clib_host_to_net_u64 ((u64) (tick_age * 1000.0));
		  rmp->urpf_ok_age_ms = clib_host_to_net_u64 ((u64) (urpf_age * 1000.0));
		  rmp->req_dropped = clib_host_to_net_u64 (sgcore_req_dropped ());
		}));
}

#include <sgcore/sgcore.api.c>

static clib_error_t *
sgcore_api_hookup (vlib_main_t *vm)
{
  REPLY_MSG_ID_BASE = setup_message_id_table ();
  return 0;
}

VLIB_API_INIT_FUNCTION (sgcore_api_hookup);
