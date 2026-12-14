/*
 * SPDX-License-Identifier: Apache-2.0
 * scanguard_plugin.c - 插件注册、特征弧、线程初始化、周期进程（P1）。
 *
 * 初始化顺序：
 *   - VLIB_INIT_FUNCTION：默认参数（告警速率 100/s）；
 *   - VLIB_WORKER_INIT_FUNCTION：每个 worker 在自己线程内初始化检测状态（VPP 线程内存规则）；
 *   - VLIB_MAIN_LOOP_ENTER_FUNCTION（runs_after start_workers）：线程数、主线程检测状态。
 * 周期进程 scanguard-proc（10 ms）：解析 sgcore 符号（未就绪时每次重试）、排空告警环。
 */
#include <scanguard/scanguard.h>
#include <vlibmemory/api.h>
#include <vnet/plugin/plugin.h>
#include <scanguard/scanguard.api_enum.h>
#include <scanguard/scanguard.api_types.h>

/* 特征弧：ip4-unicast，位于 sgcore-policy-ip4 之后（scanguard/01 §9；sgcore/01 §5.3）。 */
VNET_FEATURE_INIT (scanguard_ip4_feature, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "scanguard-ip4",
  .runs_after = VNET_FEATURES ("sgcore-policy-ip4"),
  .runs_before = VNET_FEATURES ("ip4-lookup"),
};

static clib_error_t *
scanguard_init (vlib_main_t *vm)
{
  (void) vm;
  scanguard_main.alert_rate_per_s = SG_ALERT_RATE_DEFAULT;
  return 0;
}

VLIB_INIT_FUNCTION (scanguard_init);

static clib_error_t *
scanguard_worker_init (vlib_main_t *vm)
{
  (void) vm;
  return sg_det_thread_init (vlib_get_thread_index ()) ?
	   clib_error_return (0, "scanguard: thread state init failed") : 0;
}

VLIB_WORKER_INIT_FUNCTION (scanguard_worker_init);

static clib_error_t *
scanguard_main_loop_enter (vlib_main_t *vm)
{
  u32 n = vlib_get_n_threads ();

  (void) vm;
  if (n > SG_MAX_THREADS)
    return clib_error_return (0, "scanguard: %u threads > %u supported", n,
			      SG_MAX_THREADS);
  scanguard_main.n_threads = n;	/* 线程总数（含主线程，索引 0..n-1） */
  /* 主线程本身（无 worker 或线程 0）也需要检测状态 */
  if (sg_det_thread_init (0))
    return clib_error_return (0, "scanguard: main thread state init failed");
  if (sg_det_thread_init (SG_AGG_IDX))
    return clib_error_return (0, "scanguard: aggregator state init failed");
  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (scanguard_main_loop_enter) = {
  .runs_after = VLIB_INITS ("start_workers"),
};

/* 告警分发：订阅者逐个发送事件（不持有 worker 状态）。 */
void
sg_alert_drain (vlib_main_t *vm)
{
  scanguard_main_t *sm = &scanguard_main;
  u32 ti;

  (void) vm;
  for (ti = 0; ti <= SG_AGG_IDX; ti++)
    {
      sg_thread_t *t = &sm->th[ti];
      u32 tail = t->ring_tail;
      u32 head = __atomic_load_n (&t->ring_head, __ATOMIC_ACQUIRE);

      while (tail != head)
	{
	  sg_alert_t *a = &t->ring[tail % SG_ALERT_RING];
	  u32 i;

	  for (i = 0; i < vec_len (sm->alert_clients); i++)
	    {
	      u32 ci = sm->alert_clients[i];
	      vl_api_registration_t *reg = vl_api_client_index_to_registration (ci);
	      vl_api_scanguard_alert_t *mp;

	      if (!reg || !vl_api_can_send_msg (reg))
		continue;
	      mp = vl_msg_api_alloc (sizeof (*mp));
	      clib_memset (mp, 0, sizeof (*mp));
	      mp->_vl_msg_id = htons (VL_API_SCANGUARD_ALERT + sm->msg_id_base);
	      mp->client_index = ci;
	      mp->kind = a->kind;
	      mp->sw_if_index = htonl (a->ifx);
	      mp->attack = a->cls;
	      mp->action = a->action;
	      clib_memcpy (mp->src, &a->src, 4);
	      clib_memcpy (mp->dst, &a->dst, 4);
	      mp->dst_port = htons (a->dport);
	      mp->count = htonl (a->count);
	      mp->ts_ms = clib_host_to_net_u64 ((u64) (a->ts * 1000.0));
	      mp->cap = htonl (a->cap);
	      mp->hyst_pct = htonl (a->hyst);
	      vl_api_send_msg (reg, (u8 *) mp);
	    }
	  tail++;
	  __atomic_store_n (&t->ring_tail, tail, __ATOMIC_RELEASE);
	}
    }
}

/*
 * P-7：裁决表满状态变化时入告警环（kind 1 VERDICT_FULL，2 VERDICT_RECOVERED）。
 * 状态由 sgcore 维护（满表与迟滞，C-21）；这里只观察并转发边沿，主线程调用。
 */
static void
sg_verdict_poll (vlib_main_t *vm)
{
  scanguard_main_t *sm = &scanguard_main;
  sg_thread_t *t = &sm->th[SG_AGG_IDX];
  u32 live = 0, cap = 0, hyst = 0, head, tail;
  u8 full = 0;
  sg_alert_t *a;

  if (!__atomic_load_n (&sm->sgcore_ok, __ATOMIC_ACQUIRE))
    return;
  sm->sgc_verdict_usage (&live, &cap, &full, &hyst);
  if (full == sm->verdict_full_seen)
    return;
  sm->verdict_full_seen = full;
  head = __atomic_load_n (&t->ring_head, __ATOMIC_RELAXED);
  tail = __atomic_load_n (&t->ring_tail, __ATOMIC_ACQUIRE);
  if (head - tail >= SG_ALERT_RING)
    return;
  a = &t->ring[head % SG_ALERT_RING];
  clib_memset (a, 0, sizeof (*a));
  a->kind = full ? 1 : 2;
  a->cls = 0xff;
  a->count = live;
  a->cap = cap;
  a->hyst = hyst;
  a->ts = vlib_time_now (vm);
  __atomic_store_n (&t->ring_head, head + 1, __ATOMIC_RELEASE);
}

static uword
scanguard_proc_fn (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  u32 tick = 0;

  (void) rt;
  (void) f;
  while (1)
    {
      vlib_process_wait_for_event_or_clock (vm, 0.01);
      vlib_process_get_events (vm, NULL);
      if ((tick++ % 100) == 0)
	sg_resolve_sgcore ();
      sg_agg_run (vlib_time_now (vm));
      sg_verdict_poll (vm);
      sg_alert_drain (vm);
    }
  return 0;
}

VLIB_REGISTER_NODE (scanguard_proc_node) = {
  .function = scanguard_proc_fn,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "scanguard-proc",
};

VLIB_PLUGIN_REGISTER () = {
  .version = "26.10.0",
  .description = "scanguard - scan/probe detection plugin (v3.4 P1)",
};
