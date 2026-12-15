/*
 * Copyright (c) 2026
 * SPDX-License-Identifier: Apache-2.0
 *
 * punt_policy_plugin.c - 插件初始化、ops 注册、告警 process 节点
 *
 * 数据面路径（l2_punt_node.c 调用 punt_policy_admit()）：
 *   1) 读快照（原子 ACQUIRE）；
 *   2) 按 reason 选桶（color_enable 时按配置颜色分子桶，额度 green=pps、
 *      yellow=pps/2、red=max(pps/10,1)）；
 *   3) 令牌桶通过 -> PASS；不通过 -> DROP（超限报文丢掉）+ 置 pending 标记；
 *   4) 告警不在数据面发送：process 节点 1s 周期检查 pending，按 alert_pps
 *      限频发送 punt_policy_alert 事件（携带 alert_reason + reason_name），
 *      并写 vlib 日志。
 */
#include <vlib/vlib.h>
#include <vlib/unix/plugin.h>
#include <vnet/vnet.h>
#include <vnet/format_fns.h>
#include <vlibmemory/api.h>
#include <vpp/app/version.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <vppinfra/clib.h>
#include <punt-policy/punt_policy.h>

punt_policy_main_t punt_policy_main;

void punt_policy_snapshot_free_old (void);

/*
 * l2-punt 导出的注册函数（弱引用：l2-punt 未加载时不阻断本插件）。
 *   l2_punt_policy_register(ops) : policy 加载时把自己的 ops 写给 l2-punt；
 *   l2_punt_policy_get()         : l2-punt 晚加载时向已加载的 policy 取 ops。
 */
extern void l2_punt_policy_register (void *ops) __attribute__ ((weak));
extern void *punt_policy_l2_ops_get (void);

/* 插件日志便捷宏（init 前 logger 可能为 0，需判空）。 */
#define PP_LOG_ERR(...)                                                       \
  do                                                                          \
    {                                                                         \
      if (punt_policy_main.logger)                                            \
	vlib_log_err (punt_policy_main.logger, __VA_ARGS__);                  \
    }                                                                         \
  while (0)
#define PP_LOG_NOTICE(...)                                                    \
  do                                                                          \
    {                                                                         \
      if (punt_policy_main.logger)                                            \
	vlib_log_notice (punt_policy_main.logger, __VA_ARGS__);               \
    }                                                                         \
  while (0)

/* ---------------- ops 表（交给 l2-punt 调用） ---------------- */
typedef struct
{
  int (*admit) (u32 sw_if_index, u16 reason, u8 action_in, u8 * verdict);
} punt_policy_l2_ops_t;

static punt_policy_l2_ops_t l2_ops = {
  .admit = punt_policy_admit,
};

/* 跨插件导出（VPP 插件默认 -fvisibility=hidden，需显式 default）。 */
__attribute__ ((visibility ("default"))) void *
punt_policy_l2_ops_get (void)
{
  return &l2_ops;
}

/* ---------------- 判决 ---------------- */

/* 取当前 worker 的线程下标（超界时夹到 0，保守）。 */
static inline u32
pp_thread_idx (void)
{
  u32 t = vlib_get_thread_index ();

  if (t >= punt_policy_main.n_threads)
    return 0;
  return t;
}

/*
 * 核心判决：l2-punt 对 COPY/REDIRECT 报文调用。
 *   - enabled==0 时直接 PASS；
 *   - 令牌桶不通过 -> DROP（需求：超过 pps 的 l2-punt 报文 drop）；
 *   - 同时做全局总出口检查（global_pps>0 时）。
 */
int
punt_policy_admit (u32 sw_if_index, u16 reason, u8 action_in, u8 * verdict)
{
  punt_policy_main_t *pm = &punt_policy_main;
  punt_policy_snapshot_t *s;
  const punt_policy_reason_cfg_t *rc;
  punt_policy_bucket_t *b;
  punt_policy_stat_t *st;
  u32 t, pps, burst;
  f64 now;
  int allow;

  if (!verdict)
    return -EINVAL;
  *verdict = PUNT_POLICY_VERDICT_PASS;

  if (reason >= PUNT_POLICY_MAX_REASON)
    return -EINVAL;
  s = __atomic_load_n (&pm->cur, __ATOMIC_ACQUIRE);
  if (!s || !s->enabled)
    return -EINVAL;

  t = pp_thread_idx ();
  st = &pm->stats[t][reason];
  rc = &s->reason[reason];

  if (rc->pps == 0)
    {
      st->passed++;
      pm->pending[reason].observed_pkts++;
      return 0;			/* 不限速 */
    }

  now = vlib_time_now (pm->vlib_main);

  /* 颜色分子桶：color_enable=1 时按配置颜色分额度。 */
  pps = rc->pps;
  burst = rc->burst ? rc->burst : rc->pps;
  if (rc->color_enable)
    {
      switch (rc->color)
	{
	case PUNT_POLICY_COLOR_GREEN:
	  break;
	case PUNT_POLICY_COLOR_YELLOW:
	  pps = rc->pps / 2 ? rc->pps / 2 : 1;
	  burst = burst / 2;
	  if (burst == 0)
	    burst = 1;
	  break;
	case PUNT_POLICY_COLOR_RED:
	  pps = rc->pps / 10 ? rc->pps / 10 : 1;
	  burst = burst / 10;
	  if (burst == 0)
	    burst = 1;
	  break;
	default:
	  break;
	}
    }

  /* 多 worker：速率均分，避免多核叠加超速。 */
  if (pm->n_threads > 1)
    {
      pps = (pps + pm->n_threads - 1) / pm->n_threads;
      if (pps == 0)
	pps = 1;
      burst = (burst + pm->n_threads - 1) / pm->n_threads;
      if (burst == 0)
	burst = 1;
    }

  b = &pm->buckets[t][reason * PUNT_POLICY_COLOR_MAX +
			(rc->color_enable ? rc->color : 0)];

  allow = punt_policy_rate_allow (b, pps, burst, now);

  /* 全局总出口兜底（默认关闭，global_pps==0）。 */
  if (allow && s->global_pps > 0)
    {
      u32 gp = s->global_pps;
      u32 gb = s->global_burst ? s->global_burst : s->global_pps;

      if (pm->n_threads > 1)
	{
	  gp = (gp + pm->n_threads - 1) / pm->n_threads;
	  gb = (gb + pm->n_threads - 1) / pm->n_threads;
	  if (gp == 0)
	    gp = 1;
	  if (gb == 0)
	    gb = 1;
	}
      allow = punt_policy_rate_allow (&pm->global_buckets[t][0], gp, gb, now);
    }

  pm->pending[reason].observed_pkts++;

  if (allow)
    {
      st->passed++;
      return 0;
    }

  /* 超限：drop + 置 pending 标记（告警由 process 节点限频发送）。 */
  st->limited++;
  st->dropped++;
  *verdict = PUNT_POLICY_VERDICT_DROP;

  {
    punt_policy_pending_t *pd = &pm->pending[reason];

    pd->pending = 1;
    pd->last_sw_if_index = sw_if_index;
    pd->last_color = rc->color;
    pd->last_priority = rc->priority;
    pd->dropped_pkts++;
    if (pd->first_exceed_time == 0.0)
      pd->first_exceed_time = now;
    pd->last_exceed_time = now;
  }

  (void) action_in;
  return 0;
}

/* ---------------- 告警发送（process 节点/控制面调用） ---------------- */

void
punt_policy_alert_send (u16 reason, u8 alert_reason, u32 sw_if_index, u8 color,
			u8 priority, u32 cfg_pps, u32 observed_pps,
			u32 dropped, u32 duration_ms)
{
  punt_policy_main_t *pm = &punt_policy_main;
  vl_api_punt_policy_alert_t *mp;
  vl_api_registration_t *rp;

  if (reason >= PUNT_POLICY_MAX_REASON)
    return;

  PP_LOG_NOTICE
    ("punt-policy alert: reason=%s(%u) err=%s(%u) if=%u color=%s prio=%u "
     "cfg_pps=%u obs_pps=%u dropped=%u dur=%ums",
     punt_policy_reason_name (reason), reason,
     punt_policy_alert_reason_name_str (alert_reason), alert_reason,
     sw_if_index, punt_policy_color_name_str (color), priority, cfg_pps,
     observed_pps, dropped, duration_ms);

  if (!pm->want_alert || !pm->client_index_want)
    {
      return;
    }
  rp = vl_api_client_index_to_registration (pm->client_index_want);
  if (!rp)
    {
      /* 订阅者已断连：清订阅，等新客户端重新 want_alert。 */
      pm->want_alert = 0;
      pm->client_index_want = 0;
      return;
    }
  if (rp->registration_type <= REGISTRATION_TYPE_SHMEM)
    return;			/* 非 socket 注册（异常值）防误走 shmem 路径 */

  mp = vl_msg_api_alloc (sizeof (*mp));
  clib_memset (mp, 0, sizeof (*mp));
  mp->_vl_msg_id = htons (VL_API_PUNT_POLICY_ALERT + pm->msg_id_base);
  mp->client_index = pm->client_index_want;
  mp->reason = htons (reason);
  mp->alert_reason = alert_reason;
  mp->color = color;
  mp->priority = priority;
  snprintf ((char *) mp->reason_name, sizeof (mp->reason_name), "%s",
	    punt_policy_reason_name (reason));
  mp->sw_if_index = htonl (sw_if_index);
  mp->cfg_pps = htonl (cfg_pps);
  mp->observed_pps = htonl (observed_pps);
  mp->dropped = htonl (dropped);
  mp->duration_ms = htonl (duration_ms);
  mp->ts_ms = clib_host_to_net_u64 ((u64) (unix_time_now () * 1000));
  vl_api_send_msg (rp, (u8 *) mp);
}

/* ---------------- process 节点：1s 周期检查 pending、限频告警、回收快照 ---------------- */

static uword
punt_policy_process (vlib_main_t * vm, vlib_node_runtime_t * rt,
		     vlib_frame_t * f)
{
  punt_policy_main_t *pm = &punt_policy_main;

  while (1)
    {
      punt_policy_snapshot_t *s;
      f64 now = vlib_time_now (pm->vlib_main);
      u32 reason;

      /* 1s 周期。 */
      vlib_process_wait_for_event_or_clock (vm, 1.0);
      vlib_process_get_events (vm, 0);

      s = __atomic_load_n (&pm->cur, __ATOMIC_ACQUIRE);

      for (reason = 0; reason < PUNT_POLICY_MAX_REASON; reason++)
	{
	  punt_policy_pending_t *pd = &pm->pending[reason];
	  const punt_policy_reason_cfg_t *rc = &s->reason[reason];
	  u32 alert_pps;
	  u32 obs_pps, drop_cnt;
	  u32 dur_ms;

	  if (!pd->pending)
	    continue;
	  pd->pending = 0;

	  /* 本周期观测/丢弃速率（1s 窗口，近似 pps）。 */
	  obs_pps = (u32) pd->observed_pkts;
	  drop_cnt = (u32) pd->dropped_pkts;
	  pd->observed_pkts = 0;
	  pd->dropped_pkts = 0;

	  if (!rc->alert_enable || !s->alert_enable)
	    {
	      pd->first_exceed_time = 0.0;
	      continue;
	    }

	  /* 告警限频令牌桶（每秒补充 alert_pps，上限 alert_pps）。 */
	  alert_pps = rc->alert_pps ? rc->alert_pps :
	    PUNT_POLICY_DEFAULT_ALERT_PPS;
	  if (pd->last_alert_time == 0.0)
	    {
	      pd->alert_tokens = (f64) alert_pps;
	      pd->last_alert_time = now;
	    }
	  else
	    {
	      pd->alert_tokens += (now - pd->last_alert_time) *
		(f64) alert_pps;
	      if (pd->alert_tokens > (f64) alert_pps)
		pd->alert_tokens = (f64) alert_pps;
	      pd->last_alert_time = now;
	    }
	  if (pd->alert_tokens < 1.0)
	    continue;		/* 限频：本周期不发告警 */
	  pd->alert_tokens -= 1.0;

	  dur_ms = (pd->last_exceed_time > pd->first_exceed_time) ?
	    (u32) ((pd->last_exceed_time - pd->first_exceed_time) * 1000.0)
	    : 0;

	  punt_policy_alert_send (reason, PUNT_POLICY_ALERT_RATE_EXCEEDED,
				  pd->last_sw_if_index, (u8) pd->last_color,
				  (u8) pd->last_priority, rc->pps, obs_pps,
				  drop_cnt, dur_ms);
	  pd->alerts_sent++;
	  pm->stats[0][reason].alerted++;

	  /* 连续超限间隔超过 2 个周期：重置持续时间。 */
	  if (now - pd->last_exceed_time > 2.0)
	    pd->first_exceed_time = 0.0;
	}

      /* 回收旧配置快照（在 process 节点上下文，不在 worker 数据面并发访问）。 */
      punt_policy_snapshot_free_old ();
    }
  return 0;
}

VLIB_REGISTER_NODE (punt_policy_process_node) = {
  .function = punt_policy_process,
  .name = "punt-policy-process",
  .type = VLIB_NODE_TYPE_PROCESS,
  .vector_size = sizeof (u32),
};

/* ---------------- 统计辅助 ---------------- */

void
punt_policy_stats_reset (void)
{
  punt_policy_main_t *pm = &punt_policy_main;
  u32 t, r;

  for (t = 0; t < pm->n_threads; t++)
    {
      for (r = 0; r < PUNT_POLICY_MAX_REASON; r++)
	clib_memset (&pm->stats[t][r], 0, sizeof (pm->stats[t][r]));
      for (r = 0; r < PUNT_POLICY_MAX_REASON * PUNT_POLICY_COLOR_MAX; r++)
	{
	  pm->buckets[t][r].passed = 0;
	  pm->buckets[t][r].dropped = 0;
	  pm->buckets[t][r].alerted = 0;
	}
      pm->global_buckets[t][0].passed = 0;
      pm->global_buckets[t][0].dropped = 0;
    }
  for (r = 0; r < PUNT_POLICY_MAX_REASON; r++)
    {
      pm->pending[r].observed_pkts = 0;
      pm->pending[r].dropped_pkts = 0;
      pm->pending[r].alerts_sent = 0;
    }
}

void
punt_policy_stat_sum (u16 reason, u64 * passed, u64 * limited, u64 * dropped,
		      u64 * alerted, u64 * tokens_x1000)
{
  punt_policy_main_t *pm = &punt_policy_main;
  u64 p = 0, l = 0, d = 0, a = 0;
  u64 tok = 0;
  u32 t, c;

  if (reason >= PUNT_POLICY_MAX_REASON)
    return;
  for (t = 0; t < pm->n_threads; t++)
    {
      p += pm->stats[t][reason].passed;
      l += pm->stats[t][reason].limited;
      d += pm->stats[t][reason].dropped;
      a += pm->stats[t][reason].alerted;
      for (c = 0; c < PUNT_POLICY_COLOR_MAX; c++)
	tok += (u64) (pm->buckets[t][reason * PUNT_POLICY_COLOR_MAX + c].
		      tokens * 1000.0);
    }
  if (passed)
    *passed = p;
  if (limited)
    *limited = l;
  if (dropped)
    *dropped = d;
  if (alerted)
    *alerted = a;
  if (tokens_x1000)
    *tokens_x1000 = tok;
}

/* ---------------- 初始化 ---------------- */

static clib_error_t *
punt_policy_init (vlib_main_t * vm)
{
  punt_policy_main_t *pm = &punt_policy_main;
  punt_policy_snapshot_t *s;
  u32 t;

  pm->vlib_main = vm;
  pm->vnet_main = vnet_get_main ();
  pm->logger = vlib_log_register_class ("punt-policy", 0);
  clib_spinlock_init (&pm->cfg_lock);

  pm->n_threads = vlib_get_n_threads ();
  if (pm->n_threads == 0)
    pm->n_threads = 1;
  if (pm->n_threads > PUNT_POLICY_N_THREADS_MAX)
    pm->n_threads = PUNT_POLICY_N_THREADS_MAX;

  s = clib_mem_alloc (sizeof (*s));
  punt_policy_defaults (s);
  s->gen = 1;
  __atomic_store_n (&pm->cur, s, __ATOMIC_RELEASE);
  pm->gen = 1;

  for (t = 0; t < pm->n_threads; t++)
    {
      pm->buckets[t] = clib_mem_alloc_aligned (sizeof (punt_policy_bucket_t) *
					       PUNT_POLICY_MAX_REASON *
					       PUNT_POLICY_COLOR_MAX,
					       CLIB_CACHE_LINE_BYTES);
      clib_memset (pm->buckets[t], 0,
		   sizeof (punt_policy_bucket_t) *
		   PUNT_POLICY_MAX_REASON * PUNT_POLICY_COLOR_MAX);
      pm->stats[t] = clib_mem_alloc_aligned (sizeof (punt_policy_stat_t) *
					     PUNT_POLICY_MAX_REASON,
					     CLIB_CACHE_LINE_BYTES);
      clib_memset (pm->stats[t], 0,
		   sizeof (punt_policy_stat_t) * PUNT_POLICY_MAX_REASON);
      pm->global_buckets[t] =
	clib_mem_alloc_aligned (sizeof (punt_policy_bucket_t),
				CLIB_CACHE_LINE_BYTES);
      clib_memset (pm->global_buckets[t], 0, sizeof (punt_policy_bucket_t));
    }

  /*
   * 向 l2-punt 注册 ops：
   *   - l2-punt 已加载：直接调用其 l2_punt_policy_register()；
   *   - l2-punt 后加载：它在 init 里通过 vlib_get_plugin_symbol 反查
   *     punt_policy_l2_ops_get() 回填（见 l2_punt_plugin.c）。
   */
  if (l2_punt_policy_register)
    {
      l2_punt_policy_register (punt_policy_l2_ops_get ());
      PP_LOG_NOTICE ("l2-punt policy ops registered");
    }
  else
    PP_LOG_NOTICE ("l2-punt not loaded yet, ops will be pulled by l2-punt");

  PP_LOG_NOTICE ("punt-policy plugin loaded (threads=%u)", pm->n_threads);
  return 0;
}

VLIB_INIT_FUNCTION (punt_policy_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "punt-policy - CPU protocol stack protection (punt policer)",
};
