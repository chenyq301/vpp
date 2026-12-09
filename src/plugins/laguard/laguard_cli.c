/*
 * SPDX-License-Identifier: Apache-2.0
 * laguard_cli.c - 调试 CLI
 *
 * C5：release 包只开放 show / clear；写操作仅在
 * LAGUARD_ALLOW_CLI_SET=1 时注册（生产环境应走 binary API / SDK）。
 */
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/feature/feature.h>
#include <laguard/laguard.h>

extern void laguard_frag_flush (vlib_main_t *vm, u32 sw_if_index, u8 af);

static const char *
laguard_action_name (u16 a, u8 *buf, u32 len)
{
  int n = 0;
  u8 *s = buf;

  if (a == 0)
    return "none";
  *s = 0;
  if (a & LAGUARD_ACTION_DROP)
    n += snprintf ((char *) s + n, len - n, "drop");
  if (a & LAGUARD_ACTION_FORWARD_TO_CPU)
    n += snprintf ((char *) s + n, len - n, "%sforward-to-cpu",
		   n ? "+" : "");
  if (a & LAGUARD_ACTION_COPY_TO_CPU)
    n += snprintf ((char *) s + n, len - n, "%scopy-to-cpu", n ? "+" : "");
  if (a & LAGUARD_ACTION_ALERT)
    n += snprintf ((char *) s + n, len - n, "%salert", n ? "+" : "");
  return (const char *) buf;
}

/* ---------------- show laguard interface <if> ---------------- */

static clib_error_t *
laguard_show_interface (vlib_main_t *vm, unformat_input_t *input,
			vlib_cli_command_t *cmd)
{
  laguard_main_t *lm = &laguard_main;
  laguard_snapshot_t *s = __atomic_load_n (&lm->cur, __ATOMIC_ACQUIRE);
  u32 sw_if_index = ~0;
  u32 i;
  int en_only = 0;

  (void) cmd;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_vnet_sw_interface, vnet_get_main (),
		    &sw_if_index))
	;
      else if (unformat (input, "enabled"))
	en_only = 1;
      else if (unformat (input, "interface %U", unformat_vnet_sw_interface,
			 vnet_get_main (), &sw_if_index))
	;
      else
	break;
    }

  if (sw_if_index == ~0 || sw_if_index >= vec_len (s->ifcfg))
    return clib_error_return (0, "interface not configured");

  vlib_cli_output (vm, "interface %U", format_vnet_sw_if_index_name,
		   vnet_get_main (), sw_if_index);
  vlib_cli_output (vm, "  %-20s %-8s %s", "attack", "enabled", "actions");
  for (i = 0; i < LAGUARD_ATTACK_NONE; i++)
    {
      u8 abuf[64];
      if (en_only && !s->ifcfg[sw_if_index].cfg[i].enabled)
	continue;
      vlib_cli_output (vm, "  %-20s %-8s %s", laguard_attack_names[i],
		       s->ifcfg[sw_if_index].cfg[i].enabled ? "yes" : "no",
		       laguard_action_name (s->ifcfg[sw_if_index].cfg[i].actions,
					    abuf, sizeof (abuf)));
    }
  return 0;
}

VLIB_CLI_COMMAND (laguard_show_interface_command, static) = {
  .path = "show laguard interface",
  .short_help = "show laguard interface <if> [enabled]",
  .function = laguard_show_interface,
};

/* ---------------- show laguard stats ---------------- */

static clib_error_t *
laguard_show_stats (vlib_main_t *vm, unformat_input_t *input,
		    vlib_cli_command_t *cmd)
{
  laguard_main_t *lm = &laguard_main;
  u32 a;
  uword t;

  (void) input;
  (void) cmd;

  vlib_cli_output (vm, "%-24s %s", "attack", "packets");
  for (a = 0; a < LAGUARD_ATTACK_NONE; a++)
    {
      u64 packets = 0;
      vec_foreach_index (t, lm->per_thread)
	packets += lm->per_thread[t].attack_counters[a];
      vlib_cli_output (vm, "%-24s %llu", laguard_attack_names[a],
		       (unsigned long long) packets);
    }

  vlib_cli_output (vm, "");
  vlib_cli_output (vm, "%-24s %llu", "frag groups evicted",
		   (unsigned long long) lm->per_thread[0].groups_evicted);
  return 0;
}

VLIB_CLI_COMMAND (laguard_show_stats_command, static) = {
  .path = "show laguard stats",
  .short_help = "show laguard stats",
  .function = laguard_show_stats,
};

/* ---------------- show laguard punt ---------------- */

static clib_error_t *
laguard_show_punt (vlib_main_t *vm, unformat_input_t *input,
		   vlib_cli_command_t *cmd)
{
  laguard_main_t *lm = &laguard_main;
  static const char *names[4] = {
    "laguard-ip4-drop-punt", "laguard-ip4-copy",
    "laguard-ip6-drop-punt", "laguard-ip6-copy",
  };
  int i;

  (void) input;
  (void) cmd;

  vlib_cli_output (vm, "%-24s %s", "reason", "id");
  for (i = 0; i < 4; i++)
    vlib_cli_output (vm, "%-24s %u", names[i], lm->punt_reason[i / 2][i % 2]);
  vlib_cli_output (vm, "");
  vlib_cli_output (vm, "subscribe: punt socket register reason <name> socket <path>");
  return 0;
}

VLIB_CLI_COMMAND (laguard_show_punt_command, static) = {
  .path = "show laguard punt",
  .short_help = "show laguard punt",
  .function = laguard_show_punt,
};

/* ---------------- clear laguard groups ---------------- */

static clib_error_t *
laguard_clear_groups (vlib_main_t *vm, unformat_input_t *input,
		      vlib_cli_command_t *cmd)
{
  u8 af = 0xff;

  (void) input;
  (void) cmd;

  laguard_frag_flush (vm, ~0, af);
  vlib_cli_output (vm, "laguard: local thread groups flushed");
  return 0;
}

VLIB_CLI_COMMAND (laguard_clear_groups_command, static) = {
  .path = "clear laguard groups",
  .short_help = "clear laguard groups",
  .function = laguard_clear_groups,
};

/* ---------------- 写命令（仅 LAGUARD_ALLOW_CLI_SET=1） ---------------- */

/* 攻击名 -> 枚举（CLI 用） */
/*
 * 攻击名 -> 枚举。
 *
 * 注意：不能用 unformat (input, "%s", name) 逐个比较——%s 会消费并分配字符串，
 * 第一个不匹配的名字就会把输入吃掉。这里先取一个 token，再与名字表比较。
 */
static uword
unformat_laguard_attack (unformat_input_t *input, va_list *args)
{
  u32 *result = va_arg (*args, u32 *);
  u8 *tok = 0;
  u32 i;
  uword ok = 0;

  if (!unformat (input, "%s", &tok))
    return 0;

  for (i = 0; i < LAGUARD_ATTACK_NONE; i++)
    if (!strcmp ((char *) tok, laguard_attack_names[i]))
      {
	*result = i;
	ok = 1;
	break;
      }
  vec_free (tok);
  return ok;
}

/* 动作串：drop / forward-to-cpu / copy-to-cpu / alert，可叠加 */
static uword
unformat_laguard_actions (unformat_input_t *input, va_list *args)
{
  u32 *result = va_arg (*args, u32 *);
  u32 a = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "drop"))
	a |= LAGUARD_ACTION_DROP;
      else if (unformat (input, "forward-to-cpu"))
	a |= LAGUARD_ACTION_FORWARD_TO_CPU;
      else if (unformat (input, "copy-to-cpu"))
	a |= LAGUARD_ACTION_COPY_TO_CPU;
      else if (unformat (input, "alert"))
	a |= LAGUARD_ACTION_ALERT;
      else if (unformat (input, "none"))
	;
      else
	break;
      /* 允许 a+b 或 a,b */
      if (!unformat (input, "+") && !unformat (input, ","))
	break;
    }
  *result = a;
  return 1;
}

static clib_error_t *
laguard_set_attack (vlib_main_t *vm, unformat_input_t *input,
		    vlib_cli_command_t *cmd)
{
  u32 sw_if_index = ~0;
  uword attack = ~0;
  u32 actions = 0;
  int enable = -1, has_actions = 0;

  (void) cmd;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_vnet_sw_interface, vnet_get_main (),
		    &sw_if_index))
	;
      else if (unformat (input, "attack %U", unformat_laguard_attack,
			 &attack))
	;
      else if (unformat (input, "enable"))
	enable = 1;
      else if (unformat (input, "disable"))
	enable = 0;
      else if (unformat (input, "action %U", unformat_laguard_actions,
			 &actions))
	has_actions = 1;
      else
	return clib_error_return (0, "unknown input `%U'",
				  format_unformat_error, input);
    }

  if (sw_if_index == ~0 || attack == ~0)
    return clib_error_return (0, "interface and attack are required");

  if (has_actions && laguard_action_classify ((u16) actions) < 0)
    return clib_error_return (0, "invalid action mask 0x%x "
			      "(drop/forward-to-cpu/copy-to-cpu are mutually "
			      "exclusive)", actions);

  if (enable >= 0)
    {
      int rv = laguard_cfg_attack_enable_disable (&laguard_main, sw_if_index,
						  attack, enable);
      if (rv)
	return clib_error_return (0, "enable_disable failed (%d)", rv);
    }
  if (has_actions)
    {
      int rv = laguard_cfg_attack_set_action (&laguard_main, sw_if_index,
					      attack, (u16) actions);
      if (rv)
	return clib_error_return (0, "set_action failed (%d)", rv);
    }
  vlib_cli_output (vm, "ok");
  return 0;
}

VLIB_CLI_COMMAND (laguard_set_attack_command, static) = {
  .path = "set interface laguard attack",
  .short_help = "set interface laguard attack <if> attack <name> "
		"[enable|disable] [action drop+alert|forward-to-cpu|copy-to-cpu]",
  .function = laguard_set_attack,
};
