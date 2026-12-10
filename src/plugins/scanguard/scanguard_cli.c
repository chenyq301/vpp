/*
 * SPDX-License-Identifier: Apache-2.0
 * scanguard_cli.c - 调试 CLI：配置（set/clear，受环境变量门控）与查询（show）
 *
 * 约定（设计 §10.3 与 C4）：
 *   - 配置类命令只在环境变量 SCANGUARD_ALLOW_CLI_SET=1 时生效，否则报错；
 *   - 生产环境的配置由 FRR/vpp-sdk 通过 binary API 下发（P1 尚未实现 API，见研制总结）；
 *   - 所有配置变更在 worker barrier 内完成，保证数据面读到一致的快照。
 */
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/interface_funcs.h>
#include <vlib/cli.h>
#include <arpa/inet.h>
#include <scanguard/scanguard.h>

static clib_error_t *
sg_check_set (void)
{
  if (!scanguard_main.cli_allow_set)
    return clib_error_return (0, "scanguard CLI set disabled "
			      "(export SCANGUARD_ALLOW_CLI_SET=1)");
  return 0;
}

/* 读取一个单词（去掉前后空白）；返回 malloc 的 C 字符串，调用方 vec_free */
static char *
sg_word (unformat_input_t *input)
{
  u8 *w = 0;

  if (!unformat (input, "%s", &w))
    return 0;
  vec_add1 (w, 0);
  return (char *) w;
}

/* 动作位转字符串，如 "alert,drop" */
static u8 *
sg_actions_format (u8 *s, u8 a)
{
  int first = 1;

  if (a == 0)
    return format (s, "none");
  if (a & SG_ACTION_ALERT)
    {
      s = format (s, "alert");
      first = 0;
    }
  if (a & SG_ACTION_DROP)
    {
      s = format (s, "%sdrop", first ? "" : ",");
      first = 0;
    }
  if (a & SG_ACTION_BLOCK)
    {
      s = format (s, "%sblock", first ? "" : ",");
      first = 0;
    }
  if (a & SG_ACTION_LIMIT)
    {
      s = format (s, "%slimit", first ? "" : ",");
      first = 0;
    }
  if (a & SG_ACTION_COPY_TO_CPU)
    s = format (s, "%scopy", first ? "" : ",");
  return s;
}

/* 解析 "addr" 或 "addr/len"（IPv4/IPv6），输出到 scanguard_prefix_t */
static int
sg_parse_prefix (const char *str, scanguard_prefix_t *p)
{
  char buf[80];
  char *slash;
  int len = -1;

  if (strlen (str) >= sizeof (buf))
    return -1;
  strcpy (buf, str);
  slash = strchr (buf, '/');
  if (slash)
    {
      *slash = 0;
      len = atoi (slash + 1);
    }
  clib_memset (p, 0, sizeof (*p));
  if (inet_pton (AF_INET, buf, p->addr) == 1)
    {
      p->af = 4;
      p->len = len < 0 ? 32 : len;
      if (p->len > 32)
	return -1;
      return 0;
    }
  clib_memset (p->addr, 0, 16);
  if (inet_pton (AF_INET6, buf, p->addr) == 1)
    {
      p->af = 6;
      p->len = len < 0 ? 128 : len;
      if (p->len > 128)
	return -1;
      return 0;
    }
  return -1;
}

static int
sg_kind_from_name (const char *s, scanguard_kind_t *k)
{
  if (!strcmp (s, "whitelist-src"))
    *k = SG_KIND_WHITELIST_SRC;
  else if (!strcmp (s, "protected"))
    *k = SG_KIND_PROTECTED;
  else if (!strcmp (s, "exclude-dst"))
    *k = SG_KIND_EXCLUDE_DST;
  else if (!strcmp (s, "service-src"))
    *k = SG_KIND_SERVICE_SRC;
  else
    return -1;
  return 0;
}

/* 增加或删除一条前缀（调用方在 barrier 内） */
static void
sg_prefix_change (scanguard_kind_t k, const scanguard_prefix_t *np, int add)
{
  scanguard_main_t *sm = &scanguard_main;
  scanguard_prefix_t *p;
  u32 i;

  vec_foreach_index (i, sm->prefixes[k])
  {
    p = &sm->prefixes[k][i];
    if (p->af == np->af && p->len == np->len &&
	!clib_memcmp (p->addr, np->addr, 16))
      {
	if (!add)
	  vec_delete (sm->prefixes[k], 1, i);
	return;
      }
  }
  if (add)
    vec_add1 (sm->prefixes[k], *np);
}

/* 解析接口参数并确保接口计数/配置向量已分配（返回 sw_if_index 或 ~0） */
static u32
sg_parse_iface (unformat_input_t *input)
{
  u32 sw = ~0;

  if (!unformat (input, "%U", unformat_vnet_sw_interface, vnet_get_main (),
		 &sw))
    return ~0;
  return sw;
}

/* ---------------- set scanguard ... ---------------- */

static clib_error_t *
sg_cmd_set (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  scanguard_main_t *sm = &scanguard_main;
  clib_error_t *err;
  char *w;
  u32 sw;
  u32 attack;
  u32 n = 0, win = 0, bt = 0;
  u8 act = 0;
  scanguard_prefix_t pfx;
  scanguard_kind_t kind;
  int rv = 0;

  (void) cmd;
  err = sg_check_set ();
  if (err)
    return err;

  w = sg_word (input);
  if (!w)
    return clib_error_return (0, "usage: set scanguard <subcommand>");
  if (!strcmp (w, "interface"))
    {
      sw = sg_parse_iface (input);
      if (sw == ~0)
	return clib_error_return (0, "unknown interface");
      char *sub = sg_word (input);
      if (!sub)
	return clib_error_return (0, "interface <if> attack|block-allowed ...");
      if (!strcmp (sub, "block-allowed"))
	{
	  /* block-allowed on|off：权威校验在 VPP 侧（设计 §6.2 N2） */
	  char *on = sg_word (input);
	  int rc;
	  if (!on || (strcmp (on, "on") && strcmp (on, "off")))
	    return clib_error_return (0, "block-allowed on|off");
	  rc = scanguard_cfg_if_block_allowed (vm, sw, !strcmp (on, "on"));
	  if (rc == SG_RV_NOT_PERMITTED)
	    return clib_error_return (0, "block-allowed refused: "
				      "uRPF strict not enabled on ip4 rx");
	  if (rc)
	    return clib_error_return (0, "block-allowed failed: %d", rc);
	  return 0;
	}
      if (strcmp (sub, "attack"))
	return clib_error_return (0, "expected 'attack' or 'block-allowed'");
      {
	char *aname = sg_word (input);
	char *verb = sg_word (input);
	if (!aname || !verb)
	  return clib_error_return (0, "attack <name> <verb>");
	if (scanguard_attack_from_name (aname, &attack))
	  return clib_error_return (0, "unknown attack '%s'", aname);
	if (!sg_attack_implemented (attack))
	  return clib_error_return (0, "attack %s not implemented in P1",
				    scanguard_attack_name (attack));
	scanguard_attack_cfg_t nc;
	int rc;

	if (scanguard_cfg_attack_get (sw, attack, &nc))
	  return clib_error_return (0, "interface not valid");
	if (!strcmp (verb, "enable"))
	  {
	    /* 默认值与 CLI 历史行为一致：阈值 1、窗口 10 s、block-time 300 s */
	    if (nc.threshold == 0)
	      nc.threshold = 1;
	    if (nc.window_ms == 0)
	      nc.window_ms = 10000;
	    if (nc.block_time_s == 0)
	      nc.block_time_s = 300;
	    nc.enabled = 1;
	  }
	else if (!strcmp (verb, "disable"))
	  nc.enabled = 0;
	else if (!strcmp (verb, "action"))
	  {
	    char *al = sg_word (input);
	    u8 a = 0;
	    if (!al || scanguard_actions_parse (al, &a))
	      return clib_error_return (0, "invalid action list");
	    nc.actions = a;
	  }
	else if (!strcmp (verb, "threshold"))
	  {
	    if (!unformat (input, "%d window %d", &n, &win) || n == 0)
	      return clib_error_return (0, "threshold <n> window <ms> | block-time <s>");
	    nc.threshold = n;
	    nc.window_ms = win;
	  }
	else if (!strcmp (verb, "block-time"))
	  {
	    if (!unformat (input, "%d", &bt))
	      return clib_error_return (0, "threshold <n> window <ms> | block-time <s>");
	    nc.block_time_s = bt;
	  }
	else
	  return clib_error_return (0, "unknown attack verb '%s'", verb);

	rc = scanguard_cfg_attack_set (vm, sw, attack, &nc);
	(void) act;
	if (rc == 0)
	  return 0;
	if (rc == SG_RV_NOT_PERMITTED)
	  return clib_error_return (0, "block needs block-allowed on this interface");
	if (rc == VNET_API_ERROR_INVALID_VALUE)
	  return clib_error_return (0, "action not allowed for this attack");
	return clib_error_return (0, "attack set failed: %d", rc);
      }
    }
  else if (!strcmp ((char *) w, "global"))
    {
      char *k = sg_word (input);
      if (!k)
	return clib_error_return (0, "global <enforce|limit-pps|alert-rate|max-blocks>");
      if (!strcmp (k, "enforce"))
	{
	  char *v = sg_word (input);
	  u8 e;
	  if (!v)
	    return clib_error_return (0, "enforce off|manual|full");
	  if (!strcmp (v, "off"))
	    e = SG_ENFORCE_OFF;
	  else if (!strcmp (v, "manual"))
	    e = SG_ENFORCE_MANUAL;
	  else if (!strcmp (v, "full"))
	    e = SG_ENFORCE_FULL;
	  else
	    return clib_error_return (0, "enforce off|manual|full");
	  scanguard_cfg_barrier_begin (vm);
	  sm->enforce = e;
	  scanguard_cfg_arc_sync_all (vm);
	  scanguard_cfg_barrier_end (vm);
	}
      else if (!strcmp (k, "limit-pps"))
	{
	  if (!unformat (input, "%d", &n) || n == 0)
	    return clib_error_return (0, "limit-pps <n>");
	  scanguard_cfg_barrier_begin (vm);
	  sm->limit_pps = n;
	  scanguard_cfg_barrier_end (vm);
	}
      else if (!strcmp (k, "alert-rate"))
	{
	  if (!unformat (input, "%d", &n))
	    return clib_error_return (0, "alert-rate <n>");
	  scanguard_cfg_barrier_begin (vm);
	  sm->alert_rate_per_s = n;
	  scanguard_cfg_barrier_end (vm);
	}
      else if (!strcmp (k, "max-blocks"))
	{
	  if (!unformat (input, "%d", &n))
	    return clib_error_return (0, "max-blocks <n>");
	  scanguard_cfg_barrier_begin (vm);
	  sm->max_blocks = n;
	  scanguard_cfg_barrier_end (vm);
	}
      else
	return clib_error_return (0, "unknown global key '%s'", k);
      return 0;
    }
  else if (!strcmp ((char *) w, "prefix"))
    {
      char *op = sg_word (input);
      char *kn = sg_word (input);
      char *ps = sg_word (input);
      int add;

      if (!op || !kn || !ps)
	return clib_error_return (0, "prefix add|del <kind> <prefix>");
      add = !strcmp (op, "add");
      if (!add && strcmp (op, "del"))
	return clib_error_return (0, "prefix add|del");
      if (sg_kind_from_name (kn, &kind))
	return clib_error_return (0, "kind whitelist-src|protected|exclude-dst|service-src");
      if (sg_parse_prefix (ps, &pfx))
	return clib_error_return (0, "bad prefix '%s'", ps);
      scanguard_cfg_barrier_begin (vm);
      sg_prefix_change (kind, &pfx, add);
      scanguard_cfg_barrier_end (vm);
      return 0;
    }
  else if (!strcmp ((char *) w, "block"))
    {
      char *op = sg_word (input);
      char *as = op ? sg_word (input) : 0;
      scanguard_prefix_t pfx;
      u32 timeout = 3600;
      u8 permanent = 0;
      int add;

      if (!op || !as)
	return clib_error_return (0, "block add|del <addr> [timeout <s>] [permanent]");
      add = !strcmp (op, "add");
      if (!add && strcmp (op, "del"))
	return clib_error_return (0, "block add|del");
      if (sg_parse_prefix (as, &pfx) || (pfx.af == 4 ? pfx.len != 32 : pfx.len != 128))
	return clib_error_return (0, "block address must be a host address");
      if (add)
	{
	  char *t;
	  while ((t = sg_word (input)))
	    {
	      if (!strcmp (t, "timeout"))
		{
		  if (!unformat (input, "%d", &timeout))
		    return clib_error_return (0, "timeout <s>");
		}
	      else if (!strcmp (t, "permanent"))
		permanent = 1;
	      else
		return clib_error_return (0, "unknown block option '%s'", t);
	    }
	}
      scanguard_cfg_barrier_begin (vm);
      if (add)
	scanguard_block_add_manual (pfx.af, pfx.addr, timeout, permanent,
				    vlib_time_now (vm));
      else
	rv = scanguard_block_del (pfx.af, pfx.addr);
      scanguard_cfg_arc_sync_all (vm);
      scanguard_cfg_barrier_end (vm);
      if (!add && rv)
	return clib_error_return (0, "block entry not found");
      return 0;
    }
  return clib_error_return (0, "unknown set scanguard subcommand '%s'", w);
  /* 注意：w 在上面各分支中都会被用到，这里保留 vec 的释放由进程退出处理（CLI 单次调用） */
}

VLIB_CLI_COMMAND (sg_set_command, static) = {
  .path = "set scanguard",
  .short_help = "set scanguard interface <if> attack <name> enable|disable|action <list>|"
		"threshold <n> window <ms>|block-time <s> | interface <if> block-allowed on|off | "
		"global enforce off|manual|full|limit-pps <n>|alert-rate <n>|max-blocks <n> | "
		"prefix add|del <whitelist-src|protected|exclude-dst|service-src> <prefix> | "
		"block add|del <addr> [timeout <s>] [permanent]",
  .function = sg_cmd_set,
};

/* ---------------- clear scanguard block ---------------- */

static clib_error_t *
sg_cmd_clear (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  char *w;
  clib_error_t *err;

  (void) cmd;
  err = sg_check_set ();
  if (err)
    return err;
  w = sg_word (input);
  if (!w || strcmp (w, "block"))
    return clib_error_return (0, "clear scanguard block");
  scanguard_cfg_barrier_begin (vm);
  scanguard_block_clear ();
  scanguard_cfg_arc_sync_all (vm);
  scanguard_cfg_barrier_end (vm);
  return 0;
}

VLIB_CLI_COMMAND (sg_clear_command, static) = {
  .path = "clear scanguard",
  .short_help = "clear scanguard block",
  .function = sg_cmd_clear,
};

/* ---------------- show ---------------- */

static clib_error_t *
sg_show_alert (vlib_main_t *vm, unformat_input_t *input,
	       vlib_cli_command_t *cmd)
{
  scanguard_main_t *sm = &scanguard_main;
  u32 pending = (sm->alert_ring_head + SG_ALERT_RING - sm->alert_ring_tail) %
    SG_ALERT_RING;

  (void) input;
  (void) cmd;
  vlib_cli_output (vm, "subscribers       : %u", vec_len (sm->alert_clients));
  vlib_cli_output (vm, "ring pending      : %u / %u", pending, SG_ALERT_RING - 1);
  vlib_cli_output (vm, "ring full         : %llu",
		   (unsigned long long) sm->alert_ring_full);
  vlib_cli_output (vm, "delivered         : %llu",
		   (unsigned long long) sm->alert_delivered);
  vlib_cli_output (vm, "no subscriber    : %llu",
		   (unsigned long long) sm->alert_no_subscriber);
  return 0;
}

VLIB_CLI_COMMAND (sg_show_alert_command, static) = {
  .path = "show scanguard alert",
  .short_help = "show scanguard alert",
  .function = sg_show_alert,
};

static clib_error_t *
sg_show_global (vlib_main_t *vm, unformat_input_t *input,
		vlib_cli_command_t *cmd)
{
  scanguard_main_t *sm = &scanguard_main;

  (void) input;
  (void) cmd;
  vlib_cli_output (vm, "enforce           : %s",
		   sm->enforce == SG_ENFORCE_OFF	  ? "off"
		   : sm->enforce == SG_ENFORCE_MANUAL ? "manual"
						      : "full");
  vlib_cli_output (vm, "limit-pps         : %u", sm->limit_pps);
  vlib_cli_output (vm, "alert-rate        : %u /s", sm->alert_rate_per_s);
  vlib_cli_output (vm, "max-blocks        : %u", sm->max_blocks);
  vlib_cli_output (vm, "auto blocks       : %u", sm->n_blocks_auto);
  vlib_cli_output (vm, "src entries       : %u", pool_elts (sm->srcs));
  vlib_cli_output (vm, "src table full    : %llu",
		   (unsigned long long) sm->src_table_full);
  vlib_cli_output (vm, "pair overflow     : %llu",
		   (unsigned long long) sm->pair_overflow);
  vlib_cli_output (vm, "block table full  : %llu",
		   (unsigned long long) sm->block_table_full);
  vlib_cli_output (vm, "alert ring full   : %llu",
		   (unsigned long long) sm->alert_ring_full);
  vlib_cli_output (vm, "cli set allowed   : %s",
		   sm->cli_allow_set ? "yes" : "no");
  return 0;
}

VLIB_CLI_COMMAND (sg_show_global_command, static) = {
  .path = "show scanguard global",
  .short_help = "show scanguard global",
  .function = sg_show_global,
};

static clib_error_t *
sg_show_interface (vlib_main_t *vm, unformat_input_t *input,
		   vlib_cli_command_t *cmd)
{
  scanguard_main_t *sm = &scanguard_main;
  u32 sw;
  int a;

  (void) cmd;
  if (!unformat (input, "%U", unformat_vnet_sw_interface, vnet_get_main (), &sw))
    return clib_error_return (0, "show scanguard interface <if>");
  if (sw >= vec_len (sm->ifcfg))
    {
      vlib_cli_output (vm, "no scanguard config on this interface");
      return 0;
    }
  vlib_cli_output (vm, "block-allowed: %s   arc: %s",
		   sm->ifcfg[sw].block_allowed ? "yes" : "no",
		   sm->ifcfg[sw].arc_on ? "on" : "off");
  for (a = 0; a < SG_ATTACK_N; a++)
    {
      scanguard_attack_cfg_t *c = &sm->ifcfg[sw].cfg[a];
      u8 *s = 0;
      if (!c->enabled && !c->actions)
	continue;
      s = sg_actions_format (s, c->actions);
      vlib_cli_output (vm, "  %-14s %-3s thr %-6u win %-8u bt %-6u act %v",
		       scanguard_attack_name (a),
		       c->enabled ? "on" : "off", c->threshold,
		       c->window_ms, c->block_time_s, s);
      vec_free (s);
    }
  return 0;
}

VLIB_CLI_COMMAND (sg_show_interface_command, static) = {
  .path = "show scanguard interface",
  .short_help = "show scanguard interface <if>",
  .function = sg_show_interface,
};

static clib_error_t *
sg_show_stats (vlib_main_t *vm, unformat_input_t *input,
	       vlib_cli_command_t *cmd)
{
  scanguard_main_t *sm = &scanguard_main;
  u32 sw, a;
  u32 want_sw = ~0;

  (void) cmd;
  if (unformat (input, "interface %U", unformat_vnet_sw_interface,
		vnet_get_main (), &want_sw))
    ;
  vlib_cli_output (vm, "%-6s %-14s %8s %8s %8s %8s %8s %8s %8s", "sw", "attack",
		   "hits", "blocked", "dropped", "limited", "copied", "alerted",
		   "alrt-drop");
  for (sw = 0; sw < vec_len (sm->ifcfg); sw++)
    {
      if (want_sw != ~0 && sw != want_sw)
	continue;
      for (a = 0; a <= SG_CTR_MANUAL; a++)
	{
	  scanguard_counters_t *c = &sm->ctrs[sw * SG_CTR_STRIDE + a];
	  if (!c->hits && !c->blocked && !c->dropped && !c->limited &&
	      !c->copied && !c->alerted && !c->alert_dropped)
	    continue;
	  vlib_cli_output (vm, "%-6u %-14s %8llu %8llu %8llu %8llu %8llu %8llu %8llu",
			   sw,
			   a == SG_CTR_MANUAL ? "manual" : scanguard_attack_name (a),
			   (unsigned long long) c->hits,
			   (unsigned long long) c->blocked,
			   (unsigned long long) c->dropped,
			   (unsigned long long) c->limited,
			   (unsigned long long) c->copied,
			   (unsigned long long) c->alerted,
			   (unsigned long long) c->alert_dropped);
	}
    }
  return 0;
}

VLIB_CLI_COMMAND (sg_show_stats_command, static) = {
  .path = "show scanguard stats",
  .short_help = "show scanguard stats [interface <if>]",
  .function = sg_show_stats,
};

static clib_error_t *
sg_show_block (vlib_main_t *vm, unformat_input_t *input,
	       vlib_cli_command_t *cmd)
{
  scanguard_main_t *sm = &scanguard_main;
  scanguard_block_t *b;
  f64 now = vlib_time_now (vm);
  char abuf[INET6_ADDRSTRLEN];

  (void) input;
  (void) cmd;
  clib_spinlock_lock (&sm->lock);
  pool_foreach (b, sm->blocks)
  {
    if (b->key.af == 4)
      inet_ntop (AF_INET, b->key.addr, abuf, sizeof (abuf));
    else
      inet_ntop (AF_INET6, b->key.addr, abuf, sizeof (abuf));
    if (b->manual)
      vlib_cli_output (vm, "%-40s manual  %s blocked %llu", abuf,
		       b->expire == 0 ? "permanent"
				      : "timed",
		       (unsigned long long) b->blocked);
    else
      vlib_cli_output (vm, "%-40s %-10s remain %.1fs blocked %llu", abuf,
		       scanguard_attack_name (b->attack),
		       b->expire > now ? b->expire - now : 0.0,
		       (unsigned long long) b->blocked);
  }
  clib_spinlock_unlock (&sm->lock);
  return 0;
}

VLIB_CLI_COMMAND (sg_show_block_command, static) = {
  .path = "show scanguard block",
  .short_help = "show scanguard block",
  .function = sg_show_block,
};

static clib_error_t *
sg_show_prefix (vlib_main_t *vm, unformat_input_t *input,
		vlib_cli_command_t *cmd)
{
  scanguard_main_t *sm = &scanguard_main;
  int k;
  char abuf[INET6_ADDRSTRLEN];
  scanguard_prefix_t *p;

  (void) input;
  (void) cmd;
  for (k = 0; k < SG_KIND_N; k++)
    vec_foreach (p, sm->prefixes[k])
    {
      if (p->af == 4)
	inet_ntop (AF_INET, p->addr, abuf, sizeof (abuf));
      else
	inet_ntop (AF_INET6, p->addr, abuf, sizeof (abuf));
      vlib_cli_output (vm, "%-14s %s/%u",
		       k == SG_KIND_WHITELIST_SRC ? "whitelist-src"
		       : k == SG_KIND_PROTECTED	  ? "protected"
		       : k == SG_KIND_EXCLUDE_DST ? "exclude-dst"
						  : "service-src",
		       abuf, p->len);
    }
  return 0;
}

VLIB_CLI_COMMAND (sg_show_prefix_command, static) = {
  .path = "show scanguard prefix",
  .short_help = "show scanguard prefix",
  .function = sg_show_prefix,
};
