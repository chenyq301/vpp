/*
 * SPDX-License-Identifier: Apache-2.0
 * scanguard_agg.c - 跨 worker 聚合（scanguard/01 §4.3，P2）。
 *
 * 数据流：
 *   worker 在分组内首次看到某元素时上报 DISTINCT 事件（sg_dist_push）；
 *   主线程周期进程调用 sg_agg_run：排空各 worker 的事件环，用聚合器状态（SG_AGG_IDX）
 *   做全局 distinct 计数（同一分组内同一元素只计一次）；
 *   全局达到阈值（max_rate）时：
 *     - 写入全局触发表（sg_gtrig_set），worker 据此对该分组的后续报文执行动作；
 *     - 首次跳变时：ALERT 入告警环；DROP 请求 sgcore 持久裁决；BLOCK 请求 sgcore 黑名单。
 *
 * 全局触发表：固定大小、线性探测；writer 为主线程，reader 为 worker（seqlock 保护）。
 * 说明：P2 的聚合器运行在主线程周期进程中（设计 03 的 sg-sync 线程留待需要时再拆出）。
 */
#include <scanguard/scanguard.h>

static inline u32
sg_gslot_hash (u64 k0, u64 k1)
{
  u64 h = k0 * 0x9E3779B97F4A7C15ULL ^ ((k1 + 0x632BE59BD9B4E019ULL) * 0xC2B2AE3D27D4EB4FULL);

  h ^= h >> 31;
  return (u32) h;
}

/* writer（主线程）：写入或刷新全局触发，过期为 until_us。 */
static void
sg_gtrig_set (u64 k0, u64 k1, u64 until_us, u64 now_us)
{
  u32 i = sg_gslot_hash (k0, k1) & (SG_GTRIG_SLOTS - 1), n;
  sg_gslot_t *best = 0;

  for (n = 0; n < SG_GTRIG_PROBE; n++, i = (i + 1) & (SG_GTRIG_SLOTS - 1))
    {
      sg_gslot_t *s = &scanguard_main.gtrig[i];
      u64 uu = __atomic_load_n (&s->until_us, __ATOMIC_RELAXED);

      if (uu != 0 && s->k0 == k0 && s->k1 == k1)
	{
	  best = s;
	  break;
	}
      if (!best && (uu == 0 || uu <= now_us))
	best = s;
    }
  if (!best)
    return; /* 探测链满：不记录（计数由聚合器触发事件体现） */
  __atomic_store_n (&best->seq, best->seq + 1, __ATOMIC_RELEASE); /* 奇数：写中 */
  best->k0 = k0;
  best->k1 = k1;
  __atomic_store_n (&best->until_us, until_us, __ATOMIC_RELAXED);
  __atomic_store_n (&best->seq, best->seq + 1, __ATOMIC_RELEASE); /* 偶数：完成 */
}

/* reader（worker）：查询未过期的全局触发。 */
u8
sg_gtrig_hit (u64 k0, u64 k1, u64 now_us)
{
  u32 i = sg_gslot_hash (k0, k1) & (SG_GTRIG_SLOTS - 1), n;

  for (n = 0; n < SG_GTRIG_PROBE; n++, i = (i + 1) & (SG_GTRIG_SLOTS - 1))
    {
      sg_gslot_t *s = &scanguard_main.gtrig[i];
      u32 s1, s2;
      u64 a, b, uu;

      for (;;)
	{
	  s1 = __atomic_load_n (&s->seq, __ATOMIC_ACQUIRE);
	  if (s1 & 1)
	    continue;
	  a = s->k0;
	  b = s->k1;
	  uu = __atomic_load_n (&s->until_us, __ATOMIC_RELAXED);
	  __atomic_thread_fence (__ATOMIC_ACQUIRE);
	  s2 = __atomic_load_n (&s->seq, __ATOMIC_RELAXED);
	  if (s1 == s2)
	    break;
	}
      if (uu == 0)
	return 0;
      if (a == k0 && b == k1)
	return uu > now_us;
    }
  return 0;
}

/* 聚合器：全局分组的动作（首次跳变）。 */
static void
sg_agg_transition (sg_thread_t *agg, u32 ifx, u8 cls, u32 src, u32 gdst,
		   u32 elem, f64 now)
{
  const sg_attack_cfg_t *c = &scanguard_main.cfg[ifx][cls];
  u8 bs = 0, eff = sg_effective_actions (c->actions, &bs);
  sg_cnt_t *cnt = &agg->cnt[ifx][cls];

  __atomic_store_n (&scanguard_main.last_trig_ms[ifx][cls],
		    (u64) (now * 1000.0), __ATOMIC_RELAXED);

  if (eff & SG_ACT_ALERT)
    sg_alert_emit (agg, ifx, cls, eff, src, cls == SG_CLS_PORT_SCAN ? gdst : 0,
		   cls == SG_CLS_PORT_SCAN ? (u16) elem : 0, c->max_rate, now);
  if (bs && (c->actions & SG_ACT_BLOCK))
    cnt->block_denied++;
  if ((eff & SG_ACT_DROP) && scanguard_main.sgcore_ok)
    scanguard_main.sgc_request_verdict (ifx, cls, src,
					cls == SG_CLS_PORT_SCAN ? gdst : 0);
  if ((eff & SG_ACT_BLOCK) && scanguard_main.sgcore_ok)
    {
      scanguard_main.sgc_request_block (ifx, src, c->block_time_min);
      cnt->block_requested++;
    }
}

/* 周期（主线程）：排空 DISTINCT 事件，做全局计数与触发。 */
void
sg_agg_run (f64 now)
{
  sg_thread_t *agg = &scanguard_main.th[SG_AGG_IDX];
  u32 ti;

  for (ti = 0; ti < SG_MAX_THREADS; ti++)
    {
      sg_thread_t *t = &scanguard_main.th[ti];
      u32 tail = t->ev_tail;
      u32 head = __atomic_load_n (&t->ev_head, __ATOMIC_ACQUIRE);

      while (tail != head)
	{
	  sg_dist_t *e = &t->ev[tail % SG_EV_RING];
	  const sg_attack_cfg_t *c = &scanguard_main.cfg[e->ifx][e->cls];

	  if (__atomic_load_n (&c->enabled, __ATOMIC_ACQUIRE) && agg->inited)
	    {
	      u8 tr = 0, m;
	      u64 k0, k1;

	      m = sg_detect (agg, e->ifx, e->cls, c, e->src, e->gdst, e->elem, e->ts,
			     &tr);
	      if (m)
		{
		  sg_gkeys (&k0, &k1, e->ifx, e->src, e->gdst, e->cls);
		  sg_gtrig_set (k0, k1, (u64) ((e->ts + c->window_ms / 1000.0) * 1e6),
				(u64) (now * 1e6));
		}
	      if (tr)
		sg_agg_transition (agg, e->ifx, e->cls, e->src, e->gdst, e->elem,
				   e->ts);
	    }
	  tail++;
	  __atomic_store_n (&t->ev_tail, tail, __ATOMIC_RELEASE);
	}
    }
  if (agg->inited && now - agg->last_sweep >= 1.0)
    {
      sg_det_sweep (agg, now);
      agg->last_sweep = now;
    }
}

/* 统计：worker 线程 0..n-1 与聚合器求和。 */
void
sg_sum_cnt (u32 ifx, u8 cls, sg_cnt_t *sum)
{
  u32 ti;

  clib_memset (sum, 0, sizeof (*sum));
  for (ti = 0; ti <= SG_AGG_IDX; ti++)
    {
      sg_cnt_t *c = &scanguard_main.th[ti].cnt[ifx][cls];

      if (ti < SG_AGG_IDX && ti >= scanguard_main.n_threads)
	continue;
      if (ti == SG_AGG_IDX)
	{
	  /* 聚合器只贡献全局动作的计数（告警、请求）；触发与报文计数归 worker */
	  sum->alerted += c->alerted;
	  sum->alert_dropped += c->alert_dropped;
	  sum->block_requested += c->block_requested;
	  sum->block_denied += c->block_denied;
	  continue;
	}
      sum->triggered += c->triggered;
      sum->matched += c->matched;
      sum->dropped += c->dropped;
      sum->copied += c->copied;
      sum->alerted += c->alerted;
      sum->alert_dropped += c->alert_dropped;
      sum->block_requested += c->block_requested;
      sum->block_denied += c->block_denied;
      sum->table_full += c->table_full;
      sum->skipped_allow += c->skipped_allow;
      sum->skipped_detected += c->skipped_detected;
      sum->dist_dropped += c->dist_dropped;
    }
}
