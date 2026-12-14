/* SPDX-License-Identifier: Apache-2.0
 * ddosguard_cli.c - show / clear 命令（release 默认只读）
 *
 * 整改版：所有 worker 计数通过 ddosguard_stat_sum() 聚合，
 * 不再有诊断字段或只读第 0 个线程的数据。
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vlib/cli.h>
#include <ddosguard/ddosguard.h>

static u8 *
format_ddosguard_summary (u8 *s, va_list *args)
{
  ddosguard_main_t *dm = &ddosguard_main;
  ddosguard_snapshot_t *sn = __atomic_load_n (&dm->cur, __ATOMIC_ACQUIRE);
  u32 i;

  s = format (s, "ddosguard: enforce=%u gen=%u victims=%u rules=%u "
	      "blocks=%u\n", sn->enforce, sn->gen,
	      pool_elts (dm->victim_pool), pool_elts (dm->rule_pool),
	      pool_elts (dm->block_pool));
  s = format (s, "  installed-rules=%lu rule-full=%lu block-full=%lu "
	      "alert-dropped=%lu sketch-saturated=%lu\n",
	      dm->rule_installed, dm->rule_full, dm->block_full,
	      dm->alert_dropped,
	      ddosguard_stat_sum (DDOSGUARD_STAT_SAT, 0));
  for (i = 0; i < DDOSGUARD_N_ATTACKS; i++)
    s = format (s, "  %-24U enabled=%u pps=%u action=0x%02x hits=%lu "
		"drop=%lu limit=%lu block=%lu alert=%lu\n",
		format_ddosguard_attack, i, sn->cfg[i].enabled,
		sn->cfg[i].threshold_pps, sn->cfg[i].actions,
		ddosguard_stat_sum (DDOSGUARD_STAT_HITS, i),
		ddosguard_stat_sum (DDOSGUARD_STAT_DROPPED, i),
		ddosguard_stat_sum (DDOSGUARD_STAT_LIMITED, i),
		ddosguard_stat_sum (DDOSGUARD_STAT_BLOCKED, i),
		ddosguard_stat_sum (DDOSGUARD_STAT_ALERTED, i));
  return s;
}

static clib_error_t *
show_ddosguard_summary (vlib_main_t *vm, unformat_input_t *input,
			vlib_cli_command_t *cmd)
{
  vlib_cli_output (vm, "%U", format_ddosguard_summary, 0);
  return 0;
}

VLIB_CLI_COMMAND (show_ddosguard_summary_command, static) = {
  .path = "show ddosguard summary",
  .short_help = "show ddosguard summary",
  .function = show_ddosguard_summary,
};

static clib_error_t *
show_ddosguard_block (vlib_main_t *vm, unformat_input_t *input,
		      vlib_cli_command_t *cmd)
{
  ddosguard_main_t *dm = &ddosguard_main;
  ddosguard_block_t *b;

  vlib_cli_output (vm, "  key                       attack  manual expire  blocked");
  pool_foreach (b, dm->block_pool)
    vlib_cli_output (vm, "  %U  %u      %u      %u      %lu",
		     format_ddosguard_key, &b->key, b->attack_id, b->manual,
		     b->expire_s, b->blocked);
  return 0;
}

VLIB_CLI_COMMAND (show_ddosguard_block_command, static) = {
  .path = "show ddosguard block",
  .short_help = "show ddosguard block",
  .function = show_ddosguard_block,
};

static clib_error_t *
show_ddosguard_victim (vlib_main_t *vm, unformat_input_t *input,
		       vlib_cli_command_t *cmd)
{
  ddosguard_main_t *dm = &ddosguard_main;
  ddosguard_victim_t *v;

  vlib_cli_output (vm, "  victim                    af  plen");
  pool_foreach (v, dm->victim_pool)
    vlib_cli_output (vm, "  %U  %u   %u",
		     format_ddosguard_key, &v->key, v->key.af, v->key.plen);
  return 0;
}

VLIB_CLI_COMMAND (show_ddosguard_victim_command, static) = {
  .path = "show ddosguard victim",
  .short_help = "show ddosguard victim",
  .function = show_ddosguard_victim,
};

static clib_error_t *
clear_ddosguard_block (vlib_main_t *vm, unformat_input_t *input,
		       vlib_cli_command_t *cmd)
{
  ddosguard_main_t *dm = &ddosguard_main;
  clib_bihash_kv_24_8_t kv;
  ddosguard_block_t *b;
  u32 idx;

  for (idx = 0; idx < pool_len (dm->block_pool); idx++)
    {
      if (pool_is_free_index (dm->block_pool, idx))
	continue;
      b = pool_elt_at_index (dm->block_pool, idx);
      clib_memset (&kv, 0, sizeof (kv));
      clib_memcpy_fast (kv.key, &b->key, sizeof (b->key));
      clib_bihash_add_del_24_8 (&dm->block_by_key, &kv, 0);
      pool_put (dm->block_pool, b);
    }
  return 0;
}

VLIB_CLI_COMMAND (clear_ddosguard_block_command, static) = {
  .path = "clear ddosguard block",
  .short_help = "clear ddosguard block",
  .function = clear_ddosguard_block,
};

void
ddosguard_cli_init (vlib_main_t *vm)
{
  /* 预留：如需注册 set 类命令，在此按 DDOSGUARD_ALLOW_CLI_SET 判断 */
}
