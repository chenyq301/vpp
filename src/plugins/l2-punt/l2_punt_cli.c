/*
 * Copyright (c) 2026
 * SPDX-License-Identifier: Apache-2.0
 *
 * l2_punt_cli.c - 调试 CLI
 */

#include <l2-punt/l2_punt.h>
#include <vlib/cli.h>
#include <vlibmemory/api.h>

static clib_error_t *
show_l2_punt_command_fn (vlib_main_t * vm, unformat_input_t * input,
			 vlib_cli_command_t * cmd)
{
  l2_punt_main_t *pm = &l2_punt_main;
  int cls;

  /* 顺手清理已失效的客户端注册（进程崩溃未 deregister 的情况）。 */
  if (pm->client_registered &&
      !vl_api_client_index_to_registration (pm->client_index))
    {
      pm->client_registered = 0;
      pm->client_index = 0;
      clib_memset (&pm->client_path, 0, sizeof (pm->client_path));
    }

  vlib_cli_output (vm, "l2-punt: client %s (index %u)",
		   pm->client_registered ? "registered" : "none",
		   pm->client_index);
  if (pm->client_registered)
    vlib_cli_output (vm, "  client path: %s", pm->client_path.sun_path);

  vlib_cli_output (vm, "%-6s %-6s %s", "class", "action", "dst mac");
  for (cls = 0; cls < L2_PUNT_MAX_CLASS; cls++)
    vlib_cli_output (vm, "%-6d %-6d %02x:%02x:%02x:%02x:%02x:%02x", cls,
		     pm->global_action[cls],
		     pm->class_dst_mac[cls][0], pm->class_dst_mac[cls][1],
		     pm->class_dst_mac[cls][2], pm->class_dst_mac[cls][3],
		     pm->class_dst_mac[cls][4], pm->class_dst_mac[cls][5]);

  /* per-port × reason 显式配置规则（未配置的不显示）。 */
  if (pm->itf_reason_action && vec_len (pm->itf_reason_action) > 0)
    {
      u32 sw;
      u16 r;
      int any = 0;

      for (sw = 0; sw < vec_len (pm->itf_reason_action); sw++)
	if (pm->itf_reason_action[sw])
	  for (r = 0; r < L2_PUNT_REASON_MAX; r++)
	    if (pm->itf_reason_action[sw][r] !=
		L2_PUNT_REASON_ACTION_UNSET)
	      {
		if (!any)
		  vlib_cli_output (vm, "%-10s %-6s %-6s", "sw_if_index",
				   "reason", "action");
		any = 1;
		vlib_cli_output (vm, "%-10u %-6u %-6u", sw, r,
				 pm->itf_reason_action[sw][r]);
	      }
    }

  return 0;
}

/*
 * l2-punt class <name> <action>
 *
 * 设置全局分类动作（调试用；正式配置走 binary API）。
 */
static clib_error_t *
l2_punt_class_command_fn (vlib_main_t * vm, unformat_input_t * input,
			  vlib_cli_command_t * cmd)
{
  unformat_input_t _line_input, *line_input = &_line_input;
  u8 cls = 0xff, action = 0xff;
  int have_cls = 0, have_action = 0;

  if (!unformat_user (input, unformat_line_input, line_input))
    return 0;

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (line_input, "bdpu") || unformat (line_input, "bpdu"))
	{
	  cls = L2_PUNT_API_CLASS_BPDU;
	  have_cls = 1;
	}
      else if (unformat (line_input, "lacp"))
	{
	  cls = L2_PUNT_API_CLASS_LACP;
	  have_cls = 1;
	}
      else if (unformat (line_input, "eapol"))
	{
	  cls = L2_PUNT_API_CLASS_EAPOL;
	  have_cls = 1;
	}
      else if (unformat (line_input, "lldp"))
	{
	  cls = L2_PUNT_API_CLASS_LLDP;
	  have_cls = 1;
	}
      else if (unformat (line_input, "arp"))
	{
	  cls = L2_PUNT_API_CLASS_ARP;
	  have_cls = 1;
	}
      else if (unformat (line_input, "other"))
	{
	  cls = L2_PUNT_API_CLASS_OTHER;
	  have_cls = 1;
	}
      else if (unformat (line_input, "ptp"))
	{
	  cls = L2_PUNT_API_CLASS_PTP;
	  have_cls = 1;
	}
      else if (unformat (line_input, "copy"))
	{
	  action = L2_PUNT_API_ACTION_COPY;
	  have_action = 1;
	}
      else if (unformat (line_input, "redirect"))
	{
	  action = L2_PUNT_API_ACTION_REDIRECT;
	  have_action = 1;
	}
      else if (unformat (line_input, "exception"))
	{
	  action = L2_PUNT_API_ACTION_EXCEPTION;
	  have_action = 1;
	}
      else if (unformat (line_input, "forward-to-cpu"))
	{
	  action = L2_PUNT_API_ACTION_FORWARD_TO_CPU;
	  have_action = 1;
	}
      else if (unformat (line_input, "fwd") || unformat (line_input, "off"))
	{
	  action = L2_PUNT_API_ACTION_FWD;
	  have_action = 1;
	}
      else if (unformat (line_input, "drop"))
	{
	  action = L2_PUNT_API_ACTION_DROP;
	  have_action = 1;
	}
      else
	{
	  unformat_free (line_input);
	  return clib_error_return (0, "unknown input");
	}
    }
  unformat_free (line_input);

  if (!have_cls || !have_action)
    return clib_error_return (0, "usage: l2-punt class <bpdu|lacp|eapol|lldp|ptp|arp|other>"
			      " <copy|redirect|exception|forward-to-cpu|drop|fwd>");

  l2_punt_global_class_set (cls, action, action != L2_PUNT_API_ACTION_FWD);

  /* 对所有已有接口刷新 feature 状态。 */
  {
    vnet_main_t *vnm = vnet_get_main ();
    u32 sw;

    for (sw = 0; sw < vec_len (vnm->interface_main.sw_interfaces); sw++) {
      if (!pool_is_free_index (vnm->interface_main.sw_interfaces, sw))
	l2_punt_update_itf_features (sw);
    }
  }

  vlib_cli_output (vm, "l2-punt: class %d -> action %d", cls, action);
  return 0;
}

VLIB_CLI_COMMAND (l2_punt_class_command, static) = {
  .path = "l2-punt class",
  .short_help = "l2-punt class <bpdu|lacp|eapol|lldp|ptp|arp|other> <copy|redirect|exception|forward-to-cpu|drop|fwd>",
  .function = l2_punt_class_command_fn,
};

/*
 * l2-punt itf <sw_if_index> reason <reason_id> <action>|unset
 *
 * 设置 per-port × reason 动作（调试用；正式配置走 binary API
 * l2_punt_itf_reason_set）。unset 等价 enable=false（清除该 reason 规则）。
 */
static clib_error_t *
l2_punt_itf_reason_command_fn (vlib_main_t * vm, unformat_input_t * input,
			       vlib_cli_command_t * cmd)
{
  unformat_input_t _line_input, *line_input = &_line_input;
  u32 sw = 0;
  u32 reason = 0;
  u8 action = 0xff;
  int have_sw = 0, have_reason = 0, have_action = 0;

  if (!unformat_user (input, unformat_line_input, line_input))
    return 0;

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (line_input, "itf"))
	;
      else if (unformat (line_input, "reason"))
	;
      else if (!have_sw && unformat (line_input, "%u", &sw))
	have_sw = 1;
      else if (have_sw && !have_reason && unformat (line_input, "%u", &reason))
	have_reason = 1;
      else if (unformat (line_input, "fwd"))
	{
	  action = L2_PUNT_API_ACTION_FWD;
	  have_action = 1;
	}
      else if (unformat (line_input, "drop"))
	{
	  action = L2_PUNT_API_ACTION_DROP;
	  have_action = 1;
	}
      else if (unformat (line_input, "copy"))
	{
	  action = L2_PUNT_API_ACTION_COPY;
	  have_action = 1;
	}
      else if (unformat (line_input, "redirect"))
	{
	  action = L2_PUNT_API_ACTION_REDIRECT;
	  have_action = 1;
	}
      else if (unformat (line_input, "exception"))
	{
	  action = L2_PUNT_API_ACTION_EXCEPTION;
	  have_action = 1;
	}
      else if (unformat (line_input, "forward-to-cpu"))
	{
	  action = L2_PUNT_API_ACTION_FORWARD_TO_CPU;
	  have_action = 1;
	}
      else if (unformat (line_input, "unset"))
	{
	  action = 0xff;
	  have_action = 1;
	}
      else
	{
	  unformat_free (line_input);
	  return clib_error_return (0, "unknown input");
	}
    }
  unformat_free (line_input);

  if (!have_sw || !have_reason || !have_action)
    return clib_error_return (0, "usage: l2-punt itf <sw_if_index> reason "
			      "<reason_id> <fwd|drop|copy|redirect|exception|"
			      "forward-to-cpu|unset>");
  if (reason >= L2_PUNT_REASON_MAX)
    return clib_error_return (0, "reason_id out of range (0..%u)",
			      L2_PUNT_REASON_MAX - 1);
  if (!vnet_sw_interface_is_api_valid (vnet_get_main (), sw))
    return clib_error_return (0, "invalid sw_if_index %u", sw);

  if (!have_action || action == 0xff)
    l2_punt_itf_reason_set (sw, (u16) reason, L2_PUNT_API_ACTION_FWD, 0);
  else
    l2_punt_itf_reason_set (sw, (u16) reason, action, 1);
  l2_punt_update_itf_features (sw);

  vlib_cli_output (vm, "l2-punt: itf %u reason %u -> %s", sw, reason,
		   have_action && action != 0xff ? "set" : "unset");
  return 0;
}

VLIB_CLI_COMMAND (l2_punt_itf_reason_command, static) = {
  .path = "l2-punt itf",
  .short_help = "l2-punt itf <sw_if_index> reason <reason_id> "
		"<fwd|drop|copy|redirect|exception|forward-to-cpu|unset>",
  .function = l2_punt_itf_reason_command_fn,
};

VLIB_CLI_COMMAND (show_l2_punt_command, static) = {
  .path = "show l2-punt",
  .short_help = "show l2-punt [configured classes]",
  .function = show_l2_punt_command_fn,
};

/*
 * fd.io coding-style-patch-verification: ON
 *
 * Local Variables:
 * eval: (c-set-style "gnu")
 * End:
 */
