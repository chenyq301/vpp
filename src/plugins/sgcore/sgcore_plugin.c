/*
 * SPDX-License-Identifier: Apache-2.0
 * sgcore_plugin.c - 插件注册、特征弧、主线程周期进程 sgcore-proc（P1）。
 *
 * 周期（01 §9.2）：
 *   每 1 ms：更新 now_s、排空请求环、更新满表状态；
 *   每 1 s ：过期清理（allow、block）、uRPF 轮询。
 */
#include <sgcore/sgcore.h>
#include <vlib/unix/plugin.h>

/* 特征弧：ip4-unicast 首位（01 §5.3）。runs_before 仅列出本插件可保证存在的节点。 */
VNET_FEATURE_INIT (sgcore_ip4_feature, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "sgcore-policy-ip4",
  .runs_before = VNET_FEATURES ("ip4-lookup"),
};

static uword
sgcore_proc_fn (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  u32 tick = 0;

  (void) rt;
  (void) f;
  while (1)
    {
      vlib_process_wait_for_event_or_clock (vm, 0.001);
      vlib_process_get_events (vm, NULL);

      sgcore_main.now_s = (u32) vlib_time_now (vm) + sgcore_main.clock_offset_s;
      sgcore_main.last_tick = vlib_time_now (vm);
      sg_drain_rings (vm);

      if (++tick % 1000 == 0)
	{
	  (void) sg_expire_sweep (sgcore_main.now_s);
	  sg_urpf_poll ();
	  sgcore_main.urpf_poll_at = vlib_time_now (vm);
	}
    }
  return 0;
}

VLIB_REGISTER_NODE (sgcore_proc_node) = {
  .function = sgcore_proc_fn,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "sgcore-proc",
};

static clib_error_t *
sgcore_init (vlib_main_t *vm)
{
  int rv = sg_policy_init (vm);

  if (rv)
    return clib_error_return (0, "sgcore init failed: %d", rv);
  return 0;
}

VLIB_INIT_FUNCTION (sgcore_init);

/* worker 启动后分配请求环（见 sg_rings_alloc）。 */
static clib_error_t *
sgcore_main_loop_enter (vlib_main_t *vm)
{
  (void) vm;
  return sg_rings_alloc () ? clib_error_return (0, "sgcore rings") : 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (sgcore_main_loop_enter) = {
  .runs_after = VLIB_INITS ("start_workers"),
};

/*
 * 导出给 scanguard 的裁决查询（01 §8.4）。无锁，可在任意 worker 调用。
 * 返回 1 表示命中持久 DROP 裁决（命中时计数 hits）。
 */
__clib_export int
sgcore_verdict_hit (u32 sw_if_index, u8 attack, u32 src, u32 dst)
{
  return sg_vt_lookup (&sgcore_main.verdict, sw_if_index, attack, src, dst) !=
	 NULL;
}

VLIB_PLUGIN_REGISTER () = {
  .version = "26.10.0",
  .description = "sgcore - unified source policy plugin (P1)",
};
