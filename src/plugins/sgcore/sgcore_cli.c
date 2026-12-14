/*
 * SPDX-License-Identifier: Apache-2.0
 * sgcore_cli.c - 只读调试命令（sgcore/01 §11、G-8）。
 *
 *   show sgcore                 状态、表用量、计数
 *   show sgcore allow           allow 前缀
 *   show sgcore protect         protect 前缀
 *   show sgcore block           block 主机（含剩余老化时间）
 *   show sgcore verdict         持久 DROP 裁决
 *   show sgcore sync            请求环（按线程）与 uRPF 状态
 *
 * 全部在主线程执行，不修改状态。
 */
#include <sgcore/sgcore.h>
#include <vnet/ip/ip4.h>
#include <vnet/ip/format.h>

static u32
sg_now (void)
{
  return sgcore_main.now_s;
}

static clib_error_t *
sg_show_status (vlib_main_t *vm, unformat_input_t *input,
		vlib_cli_command_t *cmd)
{
  sgcore_main_t *sm = &sgcore_main;
  u64 cfg = sg_cfg_get ();
  u32 n_allow = 0, n_protect = 0, i;

  (void) input;
  (void) cmd;
  for (i = 0; i < SG_ALLOW_MAX; i++)
    n_allow += sm->allow[i].used;
  for (i = 0; i < SG_PROTECT_MAX; i++)
    n_protect += sm->protect[i].used;

  vlib_cli_output (vm, "sgcore version %u", SG_VERSION);
  vlib_cli_output (vm, "  auto-mitigation : %s",
		   (cfg & SG_CFG_AUTO_MITIGATION) ? "on" : "off");
  vlib_cli_output (vm, "  auto-block      : %s",
		   (cfg & SG_CFG_AUTO_BLOCK) ? "on" : "off");
  vlib_cli_output (vm, "  gate            : %s",
		   (cfg & SG_CFG_GATE_URPF_STRICT) ? "urpf-strict" : "none");
  vlib_cli_output (vm, "  allow %u/%u  protect %u/%u", n_allow, SG_ALLOW_MAX,
		   n_protect, SG_PROTECT_MAX);
  vlib_cli_output (vm, "  block %u/%u  verdict %u/%u%s", sm->block.live,
		   sm->block.max_live, sm->verdict.live, sm->verdict_cap,
		   sm->verdict_full ? " (FULL)" : "");
  vlib_cli_output (vm, "  gate-denied %llu  urpf-denied %llu  policy-skip %llu",
		   (unsigned long long) sm->gate_denied,
		   (unsigned long long) sm->urpf_denied,
		   (unsigned long long) sm->policy_skip);
  vlib_cli_output (vm, "  table-full %llu  verdict-rejected %llu  txn-reentry %llu",
		   (unsigned long long) sm->table_full,
		   (unsigned long long) sm->verdict_drop_rejected,
		   (unsigned long long) sm->txn_reentry);
  return 0;
}

static clib_error_t *
sg_show_allow (vlib_main_t *vm, unformat_input_t *input,
	       vlib_cli_command_t *cmd)
{
  u32 i;

  (void) input;
  (void) cmd;
  vlib_cli_output (vm, "%-20s %-12s %s", "prefix", "expire", "reason");
  for (i = 0; i < SG_ALLOW_MAX; i++)
    {
      sg_pfx_t *e = &sgcore_main.allow[i];
      ip4_address_t a;

      if (!e->used)
	continue;
      a.as_u32 = clib_host_to_net_u32 (e->addr);
      if (e->expire_s)
	vlib_cli_output (vm, "%U/%-2u         %-12u %s", format_ip4_address, &a,
			 e->len,
			 e->expire_s > sg_now () ? e->expire_s - sg_now () : 0,
			 e->reason);
      else
	vlib_cli_output (vm, "%U/%-2u         %-12s %s", format_ip4_address, &a,
			 e->len, "permanent", e->reason);
    }
  return 0;
}

static clib_error_t *
sg_show_protect (vlib_main_t *vm, unformat_input_t *input,
		 vlib_cli_command_t *cmd)
{
  u32 i;

  (void) input;
  (void) cmd;
  vlib_cli_output (vm, "%-20s %s", "prefix", "reason");
  for (i = 0; i < SG_PROTECT_MAX; i++)
    {
      sg_pfx_t *e = &sgcore_main.protect[i];
      ip4_address_t a;

      if (!e->used)
	continue;
      a.as_u32 = clib_host_to_net_u32 (e->addr);
      vlib_cli_output (vm, "%U/%-2u %s", format_ip4_address, &a, e->len,
		       e->reason);
    }
  return 0;
}

static clib_error_t *
sg_show_block (vlib_main_t *vm, unformat_input_t *input,
	       vlib_cli_command_t *cmd)
{
  sg_blk_arr_t *a =
    atomic_load_explicit (&sgcore_main.block.arr, memory_order_relaxed);
  u32 i;

  (void) input;
  (void) cmd;
  vlib_cli_output (vm, "%-18s %s", "address", "expire");
  for (i = 0; i < a->cap; i++)
    {
      uint64_t w = atomic_load_explicit (&a->slot[i], memory_order_relaxed);
      ip4_address_t ad;
      u32 exp;

      if (SG_BLK_STATE (w) != SG_BLK_VALID)
	continue;
      ad.as_u32 = SG_BLK_ADDR (w);
      exp = SG_BLK_EXP (w);
      if (exp)
	vlib_cli_output (vm, "%-18U %u s left", format_ip4_address, &ad,
			 exp > sg_now () ? exp - sg_now () : 0);
      else
	vlib_cli_output (vm, "%-18U permanent", format_ip4_address, &ad);
    }
  return 0;
}

static clib_error_t *
sg_show_verdict (vlib_main_t *vm, unformat_input_t *input,
		 vlib_cli_command_t *cmd)
{
  sg_varr_t *a =
    atomic_load_explicit (&sgcore_main.verdict.arr, memory_order_relaxed);
  u32 i;

  (void) input;
  (void) cmd;
  vlib_cli_output (vm, "%-6s %-10s %-18s %-18s %-10s %s", "if", "attack", "src",
		   "dst", "hits", "since(ms)");
  for (i = 0; i < a->cap; i++)
    {
      sg_vrec_t *p = atomic_load_explicit (&a->slot[i], memory_order_relaxed);
      ip4_address_t s, d;

      if (!p || p == SG_VTOMB)
	continue;
      s.as_u32 = p->src;
      d.as_u32 = p->dst;
      vlib_cli_output (vm, "%-6u %-10s %-18U %-18U %-10llu %llu", p->ifx,
		       p->cls ? "port-scan" : "ip-sweep", format_ip4_address, &s,
		       format_ip4_address, &d,
		       (unsigned long long) atomic_load (&p->hits),
		       (unsigned long long) p->since_ms);
    }
  return 0;
}

static clib_error_t *
sg_show_sync (vlib_main_t *vm, unformat_input_t *input,
	      vlib_cli_command_t *cmd)
{
  u32 t, i, n_strict = 0;

  (void) input;
  (void) cmd;
  for (t = 0; t < vec_len (sgcore_main.rings); t++)
    vlib_cli_output (vm, "thread %u  pushed %llu  dropped %llu  pending %u", t,
		     (unsigned long long) sgcore_main.rings[t].pushed,
		     (unsigned long long) sgcore_main.rings[t].dropped,
		     sgcore_main.rings[t].head - sgcore_main.rings[t].tail);
  for (i = 0; i < ARRAY_LEN (sgcore_main.urpf_ok); i++)
    n_strict += sgcore_main.urpf_ok[i];
  vlib_cli_output (vm, "urpf strict interfaces: %u  (urpf plugin %s)", n_strict,
		   sgcore_main.urpf_get_mode_fn ? "present" : "absent");
  return 0;
}

VLIB_CLI_COMMAND (sg_show_status_command, static) = {
  .path = "show sgcore",
  .short_help = "show sgcore",
  .function = sg_show_status,
};

VLIB_CLI_COMMAND (sg_show_allow_command, static) = {
  .path = "show sgcore allow",
  .short_help = "show sgcore allow",
  .function = sg_show_allow,
};

VLIB_CLI_COMMAND (sg_show_protect_command, static) = {
  .path = "show sgcore protect",
  .short_help = "show sgcore protect",
  .function = sg_show_protect,
};

VLIB_CLI_COMMAND (sg_show_block_command, static) = {
  .path = "show sgcore block",
  .short_help = "show sgcore block",
  .function = sg_show_block,
};

VLIB_CLI_COMMAND (sg_show_verdict_command, static) = {
  .path = "show sgcore verdict",
  .short_help = "show sgcore verdict",
  .function = sg_show_verdict,
};

VLIB_CLI_COMMAND (sg_show_sync_command, static) = {
  .path = "show sgcore sync",
  .short_help = "show sgcore sync",
  .function = sg_show_sync,
};
