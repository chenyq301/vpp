/*
 * SPDX-License-Identifier: Apache-2.0
 * scanguard_cli.c - 只读调试命令（scanguard/08 CLI 的调试子集）。
 *
 *   show scanguard          全局状态与已配置的接口/攻击
 *   show scanguard stats    按接口与攻击的计数（所有线程求和）
 */
#include <scanguard/scanguard.h>

static char *
sg_attack_name (u8 a)
{
  return a == SG_CLS_PORT_SCAN ? "port-scan" : "ip-sweep";
}

static void
sg_actions_str (u8 a, char *buf, size_t n)
{
  buf[0] = '\0';
  if (a & SG_ACT_ALERT)
    strncat (buf, "alert ", n - strlen (buf) - 1);
  if (a & SG_ACT_DROP)
    strncat (buf, "drop ", n - strlen (buf) - 1);
  if (a & SG_ACT_BLOCK)
    strncat (buf, "block ", n - strlen (buf) - 1);
  if (a & SG_ACT_COPY)
    strncat (buf, "copy-count ", n - strlen (buf) - 1);
  if (!buf[0])
    strncat (buf, "none", n - 1);
}

static clib_error_t *
sg_show (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  scanguard_main_t *sm = &scanguard_main;
  u32 sw, a;
  int any = 0;

  (void) input;
  (void) cmd;
  vlib_cli_output (vm, "scanguard P1 (v3.4)");
  vlib_cli_output (vm, "  sgcore           : %s",
		   __atomic_load_n (&sm->sgcore_ok, __ATOMIC_ACQUIRE) ?
		     "available" : "unavailable");
  vlib_cli_output (vm, "  alert rate       : %u /s (threads %u)",
		   sm->alert_rate_per_s, sm->n_threads);
  for (sw = 0; sw < SG_IF_MAX; sw++)
    for (a = 0; a < SG_CLS_MAX; a++)
      {
	sg_attack_cfg_t *c = &sm->cfg[sw][a];
	char acts[64];
	u8 bs = 0, eff;

	if (!c->configured)
	  continue;
	if (!any)
	  vlib_cli_output (vm, "%-6s %-10s %-8s %-28s %-9s %-9s %s", "if",
			   "attack", "state", "actions", "max-rate", "window",
			   "block-time");
	any = 1;
	eff = sg_effective_actions (c->actions, &bs);
	sg_actions_str (eff, acts, sizeof (acts));
	vlib_cli_output (vm, "%-6u %-10s %-8s %-28s %-9u %-9u %u min%s", sw,
			 sg_attack_name (a),
			 __atomic_load_n (&c->enabled, __ATOMIC_ACQUIRE) ? "enabled" :
							   "disabled",
			 acts, c->max_rate, c->window_ms, c->block_time_min,
			 bs ? " (block suspended)" : "");
      }
  if (!any)
    vlib_cli_output (vm, "no interface configured");
  return 0;
}

static clib_error_t *
sg_show_stats (vlib_main_t *vm, unformat_input_t *input,
	       vlib_cli_command_t *cmd)
{
  scanguard_main_t *sm = &scanguard_main;
  u32 sw, a;

  (void) input;
  (void) cmd;
  vlib_cli_output (vm, "%-6s %-10s %-10s %-10s %-10s %-10s %-10s %-10s", "if",
		   "attack", "triggered", "matched", "dropped", "copied", "alerted",
		   "alert-drop");
  for (sw = 0; sw < SG_IF_MAX; sw++)
    for (a = 0; a < SG_CLS_MAX; a++)
      {
	sg_cnt_t s;

	if (!sm->cfg[sw][a].configured)
	  continue;
	sg_sum_cnt (sw, a, &s);
	vlib_cli_output (vm, "%-6u %-10s %-10llu %-10llu %-10llu %-10llu %-10llu %-10llu",
			 sw, sg_attack_name (a), (unsigned long long) s.triggered,
			 (unsigned long long) s.matched,
			 (unsigned long long) s.dropped,
			 (unsigned long long) s.copied,
			 (unsigned long long) s.alerted,
			 (unsigned long long) s.alert_dropped);
      }
  return 0;
}

VLIB_CLI_COMMAND (sg_show_command, static) = {
  .path = "show scanguard",
  .short_help = "show scanguard",
  .function = sg_show,
};

VLIB_CLI_COMMAND (sg_show_stats_command, static) = {
  .path = "show scanguard stats",
  .short_help = "show scanguard stats",
  .function = sg_show_stats,
};
