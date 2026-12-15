/*
 * Copyright (c) 2026
 * SPDX-License-Identifier: Apache-2.0
 *
 * punt_policy_cli.c - 调试/运维 CLI（show punt-policy / punt-policy ...）
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vlib/cli.h>
#include <vnet/format_fns.h>

#include <punt-policy/punt_policy.h>

static int
parse_reason (unformat_input_t * input, u16 * out)
{
  u32 id;

  if (unformat (input, "bpdu"))
    {
      *out = 0;
      return 1;
    }
  if (unformat (input, "lacp"))
    {
      *out = 1;
      return 1;
    }
  if (unformat (input, "eapol"))
    {
      *out = 2;
      return 1;
    }
  if (unformat (input, "lldp"))
    {
      *out = 3;
      return 1;
    }
  if (unformat (input, "ptp"))
    {
      *out = 4;
      return 1;
    }
  if (unformat (input, "arp"))
    {
      *out = 5;
      return 1;
    }
  if (unformat (input, "other"))
    {
      *out = 6;
      return 1;
    }
  if (unformat (input, "fwd-cpu") || unformat (input, "fwd_cpu"))
    {
      *out = PUNT_POLICY_REASON_FWD_CPU;
      return 1;
    }
  if (unformat (input, "ip-exception") || unformat (input, "ip_exception"))
    {
      *out = PUNT_POLICY_REASON_IP_EXCEPTION;
      return 1;
    }
  if (unformat (input, "reserved"))
    {
      *out = PUNT_POLICY_REASON_NONE;
      return 1;
    }
  /* 自定义 reason：custom <65..320> 或直接数字 */
  if (unformat (input, "custom %u", &id) || unformat (input, "%u", &id))
    {
      if (id < PUNT_POLICY_MAX_REASON)
	{
	  *out = (u16) id;
	  return 1;
	}
    }
  return 0;
}

static u8 *
format_punt_policy_summary (u8 * s, va_list * args)
{
  punt_policy_snapshot_t *sn = punt_policy_snapshot_get ();
  u32 i, j;

  s = format (s, "punt-policy: %s alert=%s global_pps=%u global_burst=%u "
	      "threads=%u\n",
	      sn->enabled ? "enabled" : "disabled",
	      sn->alert_enable ? "enabled" : "disabled", sn->global_pps,
	      sn->global_burst, punt_policy_main.n_threads);
  s = format (s, "%-12s %-4s %-6s %-6s %-6s %-4s %-4s %-6s %-6s %-8s %-9s "
	      "%-8s %-8s %-8s %-8s %s\n",
	      "reason", "id", "pps", "burst", "color", "prio", "over",
	      "alert", "a-pps", "c-en", "passed", "limited", "dropped",
	      "alerted", "tokens", "tokens/1000");
  for (i = 0; i < PUNT_POLICY_MAX_REASON; i++)
    {
      punt_policy_reason_cfg_t *rc = &sn->reason[i];
      u64 passed = 0, limited = 0, dropped = 0, alerted = 0, tok = 0;

      punt_policy_stat_sum (i, &passed, &limited, &dropped, &alerted, &tok);
      /*
       * 自定义 reason（>8）默认全 0：只显示“已配置或有流量”的，
       * 避免 show 输出 300+ 行空行（0..8 始终显示，含 FWD_CPU/IP_EXCEPTION）。
       */
      if (i > 8 && rc->pps == 0 && rc->alert_enable == 0 &&
	  passed == 0 && limited == 0 && dropped == 0 && alerted == 0)
	continue;
      s = format (s, "%-12s %-4u %-6u %-6u %-6s %-4u %-4s %-6s %-6u %-8s "
		  "%-9lu %-8lu %-8lu %-8lu %-8lu %lu\n",
		  punt_policy_reason_name (i), i, rc->pps,
		  rc->burst ? rc->burst : rc->pps,
		  punt_policy_color_name_str (rc->color), rc->priority,
		  rc->over_limit == PUNT_POLICY_OVER_DROP ? "drop" : "fwd",
		  rc->alert_enable ? "on" : "off",
		  rc->alert_pps ? rc->alert_pps :
		  PUNT_POLICY_DEFAULT_ALERT_PPS,
		  rc->color_enable ? "yes" : "no", passed, limited, dropped,
		  alerted, tok, tok / 1000);
    }
  (void) j;
  return s;
}

static clib_error_t *
show_punt_policy_command_fn (vlib_main_t * vm, unformat_input_t * input,
			     vlib_cli_command_t * cmd)
{
  vlib_cli_output (vm, "%U", format_punt_policy_summary, 0);
  return 0;
}

VLIB_CLI_COMMAND (show_punt_policy_command, static) = {
  .path = "show punt-policy",
  .short_help = "show punt-policy [reason <name>]",
  .function = show_punt_policy_command_fn,
};

/* punt-policy enable / disable / alert enable / alert disable （独立子命令，
 * 避免与 punt-policy 分组节点冲突导致参数错误时被误路由）。 */
static clib_error_t *
punt_policy_set_state_command_fn (vlib_main_t * vm, unformat_input_t * input,
				  vlib_cli_command_t * cmd)
{
  punt_policy_snapshot_t *sn = punt_policy_snapshot_get ();
  u8 enabled = sn->enabled, alert = sn->alert_enable;
  const char *which = cmd->path;

  if (!strcmp (which, "punt-policy enable"))
    enabled = 1;
  else if (!strcmp (which, "punt-policy disable"))
    enabled = 0;
  else if (!strcmp (which, "punt-policy alert enable"))
    alert = 1;
  else if (!strcmp (which, "punt-policy alert disable"))
    alert = 0;

  punt_policy_cfg_global_set (enabled, alert, sn->global_pps,
			      sn->global_burst);
  vlib_cli_output (vm, "punt-policy: enabled=%s alert=%s",
		   enabled ? "yes" : "no", alert ? "yes" : "no");
  return 0;
}

VLIB_CLI_COMMAND (punt_policy_enable_command, static) = {
  .path = "punt-policy enable",
  .short_help = "punt-policy enable",
  .function = punt_policy_set_state_command_fn,
};
VLIB_CLI_COMMAND (punt_policy_disable_command, static) = {
  .path = "punt-policy disable",
  .short_help = "punt-policy disable",
  .function = punt_policy_set_state_command_fn,
};
VLIB_CLI_COMMAND (punt_policy_alert_enable_command, static) = {
  .path = "punt-policy alert enable",
  .short_help = "punt-policy alert enable",
  .function = punt_policy_set_state_command_fn,
};
VLIB_CLI_COMMAND (punt_policy_alert_disable_command, static) = {
  .path = "punt-policy alert disable",
  .short_help = "punt-policy alert disable",
  .function = punt_policy_set_state_command_fn,
};

/* punt-policy reason <name> [pps N] [burst N] [color C] [priority N] [alert on|off] [alert-pps N] [color-enable] [over drop] */
static clib_error_t *
punt_policy_reason_command_fn (vlib_main_t * vm, unformat_input_t * input,
				vlib_cli_command_t * cmd)
{
  u16 reason = 0;
  u32 mask = 0;
  punt_policy_reason_cfg_t cfg;
  u32 v;

  if (!parse_reason (input, &reason))
    return clib_error_return (0, "punt-policy: missing reason name");

  if (punt_policy_cfg_reason_get (reason, &cfg) != 0)
    return clib_error_return (0, "punt-policy: bad reason");

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "pps %u", &v))
	{
	  cfg.pps = v;
	  mask |= PUNT_POLICY_F_PPS;
	}
      else if (unformat (input, "burst %u", &v))
	{
	  cfg.burst = v;
	  mask |= PUNT_POLICY_F_BURST;
	}
      else if (unformat (input, "color red"))
	{
	  cfg.color = PUNT_POLICY_COLOR_RED;
	  mask |= PUNT_POLICY_F_COLOR;
	}
      else if (unformat (input, "color yellow"))
	{
	  cfg.color = PUNT_POLICY_COLOR_YELLOW;
	  mask |= PUNT_POLICY_F_COLOR;
	}
      else if (unformat (input, "color green"))
	{
	  cfg.color = PUNT_POLICY_COLOR_GREEN;
	  mask |= PUNT_POLICY_F_COLOR;
	}
      else if (unformat (input, "color none"))
	{
	  cfg.color = PUNT_POLICY_COLOR_NONE;
	  mask |= PUNT_POLICY_F_COLOR;
	}
      else if (unformat (input, "priority %u", &v))
	{
	  cfg.priority = (u8) v;
	  mask |= PUNT_POLICY_F_PRIORITY;
	}
      else if (unformat (input, "alert on"))
	{
	  cfg.alert_enable = 1;
	  mask |= PUNT_POLICY_F_ALERT;
	}
      else if (unformat (input, "alert off"))
	{
	  cfg.alert_enable = 0;
	  mask |= PUNT_POLICY_F_ALERT;
	}
      else if (unformat (input, "alert-pps %u", &v))
	{
	  cfg.alert_pps = v;
	  mask |= PUNT_POLICY_F_ALERT_PPS;
	}
      else if (unformat (input, "color-enable"))
	{
	  cfg.color_enable = 1;
	  mask |= PUNT_POLICY_F_COLOR_EN;
	}
      else if (unformat (input, "color-disable"))
	{
	  cfg.color_enable = 0;
	  mask |= PUNT_POLICY_F_COLOR_EN;
	}
      else if (unformat (input, "over drop"))
	{
	  cfg.over_limit = PUNT_POLICY_OVER_DROP;
	  mask |= PUNT_POLICY_F_OVER_LIMIT;
	}
      else
	break;
    }

  if (mask == 0)
    return clib_error_return (0, "punt-policy: nothing to set");
  if (punt_policy_cfg_reason_set (reason, mask, &cfg) != 0)
    return clib_error_return (0, "punt-policy: invalid parameter");
  vlib_cli_output (vm, "punt-policy: reason %s updated (mask=0x%x)",
		   punt_policy_reason_name (reason), mask);
  return 0;
}

VLIB_CLI_COMMAND (punt_policy_reason_command, static) = {
  .path = "punt-policy reason",
  .short_help = "punt-policy reason <name> [pps N] [burst N] [color C] "
		"[priority N] [alert on|off] [alert-pps N] [color-enable]",
  .function = punt_policy_reason_command_fn,
};

/* punt-policy global pps N [burst N] */
static clib_error_t *
punt_policy_global_command_fn (vlib_main_t * vm, unformat_input_t * input,
				vlib_cli_command_t * cmd)
{
  punt_policy_snapshot_t *sn = punt_policy_snapshot_get ();
  u32 pps = sn->global_pps, burst = sn->global_burst;

  if (!unformat (input, "pps %u", &pps))
    return clib_error_return (0, "punt-policy: usage: global pps N [burst N]");
  if (unformat (input, "burst %u", &burst))
    ;
  if (punt_policy_cfg_global_set (sn->enabled, sn->alert_enable, pps, burst)
      != 0)
    return clib_error_return (0, "punt-policy: invalid parameter");
  vlib_cli_output (vm, "punt-policy: global pps=%u burst=%u", pps, burst);
  return 0;
}

VLIB_CLI_COMMAND (punt_policy_global_command, static) = {
  .path = "punt-policy global",
  .short_help = "punt-policy global pps N [burst N]",
  .function = punt_policy_global_command_fn,
};

/* punt-policy reset-stat */
static clib_error_t *
punt_policy_reset_stat_command_fn (vlib_main_t * vm, unformat_input_t * input,
				   vlib_cli_command_t * cmd)
{
  punt_policy_stats_reset ();
  vlib_cli_output (vm, "punt-policy: stats reset");
  return 0;
}

VLIB_CLI_COMMAND (punt_policy_reset_stat_command, static) = {
  .path = "punt-policy reset-stat",
  .short_help = "punt-policy reset-stat",
  .function = punt_policy_reset_stat_command_fn,
};

/*
 * fd.io coding-style-patch-verification: ON
 *
 * Local Variables:
 * eval: (c-set-style "gnu")
 * End:
 */
