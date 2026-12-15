/*
 * Copyright (c) 2026
 * SPDX-License-Identifier: Apache-2.0
 *
 * l2_punt_api.c - binary API 处理函数
 */

#include <vnet/vnet.h>
#include <vnet/interface.h>
#include <vnet/api_errno.h>
#include <vlibmemory/api.h>
#include <vnet/format_fns.h>
#include <vnet/interface.h>

#include <l2-punt/l2_punt.h>
#include <l2-punt/l2_punt.api_enum.h>
#include <l2-punt/l2_punt.api_types.h>

/*
 * 消息号基址。
 *
 * 本插件用 add_vpp_plugin(API_FILES) 生成 api.c，消息号运行期动态分配，
 * 所以引用时统一加 msg_id_base。
 */
#define REPLY_MSG_ID_BASE l2_punt_main.msg_id_base

#include <vlibapi/api_helper_macros.h>

/* 接口/全局动作设置。 */
static void
vl_api_l2_punt_itf_class_set_t_handler (vl_api_l2_punt_itf_class_set_t * mp)
{
  vl_api_l2_punt_itf_class_set_reply_t *rmp;
  int rv = 0;
  u32 sw_if_index = ntohl (mp->sw_if_index);

  if (mp->cls >= L2_PUNT_MAX_CLASS)
    rv = VNET_API_ERROR_INVALID_VALUE;
  else if (sw_if_index != (u32) ~ 0 &&
	   !vnet_sw_interface_is_api_valid (vnet_get_main (), sw_if_index))
    rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;

  if (rv == 0)
    {
      if (sw_if_index == (u32) ~ 0)
	l2_punt_global_class_set (mp->cls, mp->action, mp->enable);
      else
	l2_punt_itf_class_set (sw_if_index, mp->cls, mp->action, mp->enable);

      /*
       * 配置变更后必须刷新 feature：
       *   l2-input-nonip 弧是**按接口启用**的，只在 CLI 里刷新是不够的——
       *   正式配置走 binary API，若这里不刷新，报文根本进不了本节点
       *   （表现为"配置成功但收不到报文"）。
       */
      {
	vnet_main_t *vnm = vnet_get_main ();
	u32 sw;

	if (sw_if_index != (u32) ~ 0)
	  {
	    if (vnet_sw_interface_is_api_valid (vnm, sw_if_index))
	      l2_punt_update_itf_features (sw_if_index);
	  }
	else
	  {
	    for (sw = 0; sw < vec_len (vnm->interface_main.sw_interfaces);
		 sw++)
	      if (!pool_is_free_index (vnm->interface_main.sw_interfaces,
				       sw))
		l2_punt_update_itf_features (sw);
	  }
      }
    }

  REPLY_MACRO (VL_API_L2_PUNT_ITF_CLASS_SET_REPLY);
}

/*
 * per-port × reason 动作设置（l2_punt_itf_reason_set）。
 *
 * 说明：
 *   - reason_id 合法范围 0..320（L2_PUNT_REASON_MAX-1），其余返回 INVALID_VALUE；
 *   - action 合法值 FWD/DROP/COPY/REDIRECT/EXCEPTION/FORWARD_TO_CPU；
 *   - enable=false 清除该 (sw, reason) 规则（回退 class/全局）；
 *   - 变更后刷新 feature（l2-input-nonip + arp 弧）。
 */
static void
vl_api_l2_punt_itf_reason_set_t_handler (vl_api_l2_punt_itf_reason_set_t *
					 mp)
{
  vl_api_l2_punt_itf_reason_set_reply_t *rmp;
  int rv = 0;
  u32 sw_if_index = ntohl (mp->sw_if_index);
  u16 reason = ntohs (mp->reason_id);

  if (reason >= L2_PUNT_REASON_MAX)
    rv = VNET_API_ERROR_INVALID_VALUE;
  else if (mp->enable &&
	   mp->action > L2_PUNT_API_ACTION_FORWARD_TO_CPU)
    rv = VNET_API_ERROR_INVALID_VALUE;
  else if (!vnet_sw_interface_is_api_valid (vnet_get_main (), sw_if_index))
    rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;

  if (rv == 0)
    {
      l2_punt_itf_reason_set (sw_if_index, reason, mp->action, mp->enable);
      l2_punt_update_itf_features (sw_if_index);
    }

  REPLY_MACRO (VL_API_L2_PUNT_ITF_REASON_SET_REPLY);
}

/* dump：per-port × reason 配置。 */
static void
vl_api_l2_punt_itf_reason_dump_t_handler (vl_api_l2_punt_itf_reason_dump_t *
					  mp)
{
  vl_api_registration_t *reg;
  l2_punt_main_t *pm = &l2_punt_main;
  u32 sw_if_index = ntohl (mp->sw_if_index);
  u32 lo, hi;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  if (sw_if_index == (u32) ~ 0)
    {
      lo = 0;
      hi = pm->itf_reason_action ? vec_len (pm->itf_reason_action) : 0;
    }
  else
    {
      lo = sw_if_index;
      hi = sw_if_index + 1;
    }

  for (u32 sw = lo; sw < hi; sw++)
    {
      if (!pm->itf_reason_action || sw >= vec_len (pm->itf_reason_action) ||
	  !pm->itf_reason_action[sw])
	continue;
      for (u16 r = 0; r < L2_PUNT_REASON_MAX; r++)
	{
	  u8 a = pm->itf_reason_action[sw][r];
	  vl_api_l2_punt_itf_reason_details_t *rmp;

	  if (a == L2_PUNT_REASON_ACTION_UNSET)
	    continue;
	  rmp = vl_msg_api_alloc (sizeof (*rmp));
	  clib_memset (rmp, 0, sizeof (*rmp));
	  rmp->_vl_msg_id = htons (VL_API_L2_PUNT_ITF_REASON_DETAILS +
				   pm->msg_id_base);
	  rmp->context = mp->context;
	  rmp->sw_if_index = htonl (sw);
	  rmp->reason_id = htons (r);
	  rmp->action = a;
	  vl_api_send_msg (reg, (u8 *) rmp);
	}
    }
}

/* 自定义匹配规则（带 reason 绑定，reply 回填分配的 reason_id）。 */
static void
vl_api_l2_punt_class_dst_add_del_t_handler (
					    vl_api_l2_punt_class_dst_add_del_t *
					    mp)
{
  vl_api_l2_punt_class_dst_add_del_reply_t *rmp;
  u16 reason_out = 0;
  int rv;
  u16 req_reason = ntohs (mp->reason_id);

  if (mp->cls >= L2_PUNT_MAX_CLASS)
    rv = VNET_API_ERROR_INVALID_VALUE;
  else if (l2_punt_class_dst_add_del_ex (mp->cls, mp->is_add, mp->dst_mac,
					 mp->mac_mask, mp->mac_mask_valid,
					 ntohs (mp->ethertype),
					 ntohs (mp->vlan), req_reason,
					 &reason_out) < 0)
    rv = VNET_API_ERROR_NO_SUCH_ENTRY;
  else
    rv = 0;

  /*
   * 非 autoreply（reply 带 reason_id，字段与请求不同）：手工构造应答。
   */
  rmp = vl_msg_api_alloc (sizeof (*rmp));
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = htons (VL_API_L2_PUNT_CLASS_DST_ADD_DEL_REPLY +
			   l2_punt_main.msg_id_base);
  rmp->context = mp->context;
  rmp->retval = htonl (rv);
  rmp->reason_id = htons (rv == 0 && mp->is_add ? reason_out : 0);
  {
    vl_api_registration_t *reg =
      vl_api_client_index_to_registration (mp->client_index);
    if (reg)
      vl_api_send_msg (reg, (u8 *) rmp);
  }
}

/* 客户端 socket 注册（独占）。 */
static void
vl_api_l2_punt_socket_register_t_handler (
					  vl_api_l2_punt_socket_register_t *
					  mp)
{
  vl_api_l2_punt_socket_register_reply_t *rmp;
  l2_punt_main_t *pm = &l2_punt_main;
  int rv = 0;
  /*
   * 注意：pm->client_index 保存**网络序**（与 API 报文一致），
   * 因为 vl_api_client_index_to_registration() 内部会 ntohl。
   * 这样各处比较都不需要反复转换。
   */
  u32 client_index = mp->client_index;

  if (ntohl (mp->header_version) != L2_PUNT_PACKETDESC_VERSION)
    rv = VNET_API_ERROR_INVALID_VALUE;
  else if (pm->client_registered && pm->client_index != client_index &&
	   vl_api_client_index_to_registration (pm->client_index))
    {
      vlib_log_notice (l2_punt_logger,
		       "l2-punt: register rejected, holder=%u new=%u",
		       pm->client_index, client_index);
      /*
       * 独占语义：已有别的客户端且**仍然存活**时拒绝。
       *
       * 为什么先查 registration：客户端可能被 kill -9（没 deregister），
       * 此时旧 client_index 已失效，应允许新客户端接管，否则注册会
       * 永久卡住。这是"进程崩溃后自动恢复"的关键。
       */
      rv = VNET_API_ERROR_IF_ALREADY_EXISTS;
    }
  else
    {
      vlib_log_notice (l2_punt_logger,
		       "l2-punt: register accepted, old=%d new=%u reg=%d",
		       pm->client_registered, client_index,
		       pm->client_index);
      pm->client_index = client_index;
      pm->client_registered = 1;
      clib_memset (&pm->client_path, 0, sizeof (pm->client_path));
      pm->client_path.sun_family = AF_UNIX;
      strncpy (pm->client_path.sun_path, (char *) mp->pathname, 107);
    }

  REPLY_MACRO2 (VL_API_L2_PUNT_SOCKET_REGISTER_REPLY,
		({
		clib_memset (rmp->pathname, 0, sizeof (rmp->pathname));
		strncpy ((char *) rmp->pathname, pm->server_path,
			 sizeof (rmp->pathname) - 1);
		}));
}

static void
vl_api_l2_punt_socket_deregister_t_handler (
					    vl_api_l2_punt_socket_deregister_t *
					    mp)
{
  vl_api_l2_punt_socket_deregister_reply_t *rmp;
  l2_punt_main_t *pm = &l2_punt_main;
  int rv = 0;
  u32 client_index = mp->client_index;

  if (pm->client_registered && pm->client_index == client_index)
    {
      pm->client_registered = 0;
      pm->client_index = 0;
      clib_memset (&pm->client_path, 0, sizeof (pm->client_path));
    }

  REPLY_MACRO (VL_API_L2_PUNT_SOCKET_DEREGISTER_REPLY);
}

/* dump：接口分类配置。 */
static void
send_itf_class_details (vl_api_registration_t * reg, u32 context,
			u32 sw_if_index)
{
  vl_api_l2_punt_itf_class_details_t *rmp;
  int cls;

  for (cls = 0; cls < L2_PUNT_MAX_CLASS; cls++)
    {
      l2_punt_stats_t *st = l2_punt_stats_get (sw_if_index, cls);

      rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_L2_PUNT_ITF_CLASS_DETAILS +
			       l2_punt_main.msg_id_base);
      rmp->context = context;
      rmp->sw_if_index = htonl (sw_if_index);
      rmp->cls = cls;
      rmp->action = l2_punt_reason_action_get (sw_if_index, cls, cls);
      if (st)
	{
	  rmp->rx_packets = clib_host_to_net_u64 (st->rx_packets);
	  rmp->rx_bytes = clib_host_to_net_u64 (st->rx_bytes);
	  rmp->copy_packets = clib_host_to_net_u64 (st->copy_packets);
	  rmp->drop_packets = clib_host_to_net_u64 (st->drop_packets);
	  rmp->redirect_packets = clib_host_to_net_u64 (st->redirect_packets);
	}
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
vl_api_l2_punt_itf_class_dump_t_handler (vl_api_l2_punt_itf_class_dump_t *
					 mp)
{
  vl_api_registration_t *reg;
  u32 sw_if_index = ntohl (mp->sw_if_index);

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  if (sw_if_index == (u32) ~ 0)
    {
      u32 i;
      for (i = 0; i < vec_len (l2_punt_main.itf_action); i++)
	send_itf_class_details (reg, mp->context, i);
    }
  else
    send_itf_class_details (reg, mp->context, sw_if_index);
}

/* dump：自定义匹配规则。 */
static void
vl_api_l2_punt_class_dst_dump_t_handler (vl_api_l2_punt_class_dst_dump_t * mp)
{
  vl_api_registration_t *reg;
  int i;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  if (mp->cls >= L2_PUNT_MAX_CLASS)
    return;

  for (i = 0; i < L2_PUNT_MAX_DST; i++)
    {
      l2_punt_dst_t *d = &l2_punt_main.dst[mp->cls][i];
      vl_api_l2_punt_class_dst_details_t *rmp;

      if (!d->used)
	continue;
      rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_L2_PUNT_CLASS_DST_DETAILS +
			       l2_punt_main.msg_id_base);
      rmp->context = mp->context;
      rmp->cls = mp->cls;
      clib_memcpy (rmp->dst_mac, d->dst_mac, 6);
      clib_memcpy (rmp->mac_mask, d->mac_mask, 6);
      rmp->mac_mask_valid = d->mac_mask_valid;
      rmp->ethertype = htons (d->ethertype);
      rmp->vlan = htons (d->vlan);
      rmp->reason_id = htons (d->reason_id);
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

#include <l2-punt/l2_punt.api.c>

/* 消息号表注册。 */
static clib_error_t *
l2_punt_api_hookup (vlib_main_t * vm)
{
  REPLY_MSG_ID_BASE = setup_message_id_table ();
  return 0;
}

VLIB_API_INIT_FUNCTION (l2_punt_api_hookup);

/*
 * fd.io coding-style-patch-verification: ON
 *
 * Local Variables:
 * eval: (c-set-style "gnu")
 * End:
 */
