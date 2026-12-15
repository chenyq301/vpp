/*
 * Copyright (c) 2026
 * SPDX-License-Identifier: Apache-2.0
 *
 * punt_policy_api.c - binary API handlers（global/reason/stat/alert）
 *
 * 顺序：先 #define REPLY_MSG_ID_BASE，再 include api_helper_macros.h；
 * 生成的 punt_policy.api.c 在 handler 之后 include。
 */
#include <vnet/vnet.h>
#include <vnet/interface.h>
#include <vnet/api_errno.h>
#include <vlibmemory/api.h>
#include <vnet/format_fns.h>

#include <punt-policy/punt_policy.h>

#define REPLY_MSG_ID_BASE punt_policy_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

/* ---------------- 全局配置 ---------------- */
static void
vl_api_punt_policy_global_set_t_handler (vl_api_punt_policy_global_set_t * mp)
{
  vl_api_punt_policy_global_set_reply_t *rmp;
  int rv;

  rv = punt_policy_cfg_global_set (mp->enabled, mp->alert_enable,
				   ntohl (mp->global_pps),
				   ntohl (mp->global_burst));
  REPLY_MACRO (VL_API_PUNT_POLICY_GLOBAL_SET_REPLY);
}

static void
vl_api_punt_policy_global_get_t_handler (vl_api_punt_policy_global_get_t * mp)
{
  vl_api_punt_policy_global_get_reply_t *rmp;
  vl_api_registration_t *reg;
  u8 enabled = 0, alert_enable = 0;
  u32 global_pps = 0, global_burst = 0;
  int rv;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  rv = punt_policy_cfg_global_get (&enabled, &alert_enable, &global_pps,
				   &global_burst);
  rmp = vl_msg_api_alloc (sizeof (*rmp));
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = htons (VL_API_PUNT_POLICY_GLOBAL_GET_REPLY +
			   punt_policy_main.msg_id_base);
  rmp->context = mp->context;
  rmp->retval = htonl (rv);
  rmp->enabled = enabled;
  rmp->alert_enable = alert_enable;
  rmp->global_pps = htonl (global_pps);
  rmp->global_burst = htonl (global_burst);
  vl_api_send_msg (reg, (u8 *) rmp);
}

/* ---------------- 每 reason 策略 ---------------- */
static void
vl_api_punt_policy_reason_set_t_handler (vl_api_punt_policy_reason_set_t * mp)
{
  vl_api_punt_policy_reason_set_reply_t *rmp;
  punt_policy_reason_cfg_t cfg;
  int rv;

  clib_memset (&cfg, 0, sizeof (cfg));
  cfg.pps = ntohl (mp->pps);
  cfg.burst = ntohl (mp->burst);
  cfg.color = mp->color;
  cfg.priority = mp->priority;
  cfg.over_limit = mp->over_limit;
  cfg.alert_enable = mp->alert_enable;
  cfg.color_enable = mp->color_enable;
  cfg.alert_pps = ntohl (mp->alert_pps);
  cfg.drop_pps = ntohl (mp->drop_pps);

  rv = punt_policy_cfg_reason_set (ntohs (mp->reason), ntohl (mp->mask), &cfg);
  REPLY_MACRO (VL_API_PUNT_POLICY_REASON_SET_REPLY);
}

static void
vl_api_punt_policy_reason_get_t_handler (vl_api_punt_policy_reason_get_t * mp)
{
  vl_api_punt_policy_reason_get_reply_t *rmp;
  vl_api_registration_t *reg;
  punt_policy_reason_cfg_t cfg;
  int rv;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  clib_memset (&cfg, 0, sizeof (cfg));
  rv = punt_policy_cfg_reason_get (ntohs (mp->reason), &cfg);

  rmp = vl_msg_api_alloc (sizeof (*rmp));
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = htons (VL_API_PUNT_POLICY_REASON_GET_REPLY +
			   punt_policy_main.msg_id_base);
  rmp->context = mp->context;
  rmp->retval = htonl (rv);
  if (rv == 0)
    {
      rmp->reason = mp->reason;
      rmp->color = cfg.color;
      rmp->priority = cfg.priority;
      rmp->over_limit = cfg.over_limit;
      rmp->alert_enable = cfg.alert_enable;
      rmp->color_enable = cfg.color_enable;
      rmp->pps = htonl (cfg.pps);
      rmp->burst = htonl (cfg.burst);
      rmp->alert_pps = htonl (cfg.alert_pps);
      rmp->drop_pps = htonl (cfg.drop_pps);
    }
  vl_api_send_msg (reg, (u8 *) rmp);
}

/* ---------------- 统计 dump ---------------- */
static void
vl_api_punt_policy_stat_dump_t_handler (vl_api_punt_policy_stat_dump_t * mp)
{
  vl_api_registration_t *reg;
  u32 sw_if_index = ntohl (mp->sw_if_index);
  u32 reason;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  for (reason = 0; reason < PUNT_POLICY_MAX_REASON; reason++)
    {
      vl_api_punt_policy_stat_details_t *d;
      punt_policy_reason_cfg_t cfg;
      u64 passed = 0, limited = 0, dropped = 0, alerted = 0, tok = 0;

      punt_policy_cfg_reason_get (reason, &cfg);
      punt_policy_stat_sum (reason, &passed, &limited, &dropped, &alerted,
			    &tok);

      d = vl_msg_api_alloc (sizeof (*d));
      clib_memset (d, 0, sizeof (*d));
      d->_vl_msg_id = htons (VL_API_PUNT_POLICY_STAT_DETAILS +
			     punt_policy_main.msg_id_base);
      d->context = mp->context;
      d->reason = htons ((u16) reason);
      d->color = cfg.color;
      d->priority = cfg.priority;
      d->sw_if_index = htonl (sw_if_index);
      d->pps = htonl (cfg.pps);
      d->burst = htonl (cfg.burst);
      d->passed = clib_host_to_net_u64 (passed);
      d->limited = clib_host_to_net_u64 (limited);
      d->dropped = clib_host_to_net_u64 (dropped);
      d->alerted = clib_host_to_net_u64 (alerted);
      d->tokens_x1000 = clib_host_to_net_u64 (tok);
      vl_api_send_msg (reg, (u8 *) d);
    }
}

/* ---------------- 告警订阅 ---------------- */
static void
vl_api_punt_policy_want_alert_t_handler (vl_api_punt_policy_want_alert_t * mp)
{
  vl_api_punt_policy_want_alert_reply_t *rmp;
  int rv = 0;

  punt_policy_main.want_alert = mp->enable;
  punt_policy_main.client_index_want = mp->enable ? mp->client_index : 0;
  REPLY_MACRO (VL_API_PUNT_POLICY_WANT_ALERT_REPLY);
}

#include <punt-policy/punt_policy.api.c>

static clib_error_t *
punt_policy_api_hookup (vlib_main_t * vm)
{
  vl_msg_api_msg_config_t c;

  REPLY_MSG_ID_BASE = setup_message_id_table ();

  /*
   * 事件 punt_policy_alert 只出现在 service 的 events 列表，vppapigen
   * 生成 punt_policy.api.c 时仅登记 name_crc，不生成 vl_msg_api_config，
   * 导致 am->msg_data 长度只到最后一个普通消息；vl_socket_api_send()
   * 发送事件时会因 msg_id >= vec_len(am->msg_data) 被丢弃。这里显式
   * 配置一条（无 handler，仅占位扩展 msg_data），使事件能正常上送。
   */
  clib_memset (&c, 0, sizeof (c));
  c.id = VL_API_PUNT_POLICY_ALERT + REPLY_MSG_ID_BASE;
  c.name = "punt_policy_alert";
  c.handler = 0;
  c.endian = vl_api_punt_policy_alert_t_endian;
  c.format_fn = vl_api_punt_policy_alert_t_format;
  c.traced = 0;
  c.replay = 0;
  c.tojson = vl_api_punt_policy_alert_t_tojson;
  c.fromjson = vl_api_punt_policy_alert_t_fromjson;
  c.calc_size = vl_api_punt_policy_alert_t_calc_size;
  c.is_autoendian = 0;
  vl_msg_api_config (&c);

  return 0;
}

VLIB_API_INIT_FUNCTION (punt_policy_api_hookup);
