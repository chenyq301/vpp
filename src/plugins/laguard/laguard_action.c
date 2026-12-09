/*
 * SPDX-License-Identifier: Apache-2.0
 * laguard_action.c - 动作执行引擎
 *
 * 对应 01-方案设计-v4.3.md §4.1.3：
 *   - N5：计数在"检测命中"处做，actions=NONE 也要计数；
 *   - N4：copy_to_cpu 必须 clone n=2；
 *   - R1：punt_reason 与 current_config_index 共用 union，
 *         继续留在 feature arc 上的副本必须显式恢复游标，禁止写 punt_reason；
 *   - R2：clone 会换索引，必须改写调用方的 *bi，之后重取 b。
 */
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/feature/feature.h>
#include <laguard/laguard.h>

#define LAGUARD_INPUT_NEXT_NORMAL 0
#define LAGUARD_INPUT_NEXT_DROP	  1
#define LAGUARD_INPUT_NEXT_PUNT	  2

/* 把 buffer 送到 punt-dispatch（VPP 统一 punt 入口）。 */
always_inline void
laguard_enqueue_to_punt (vlib_main_t *vm, u32 bi)
{
  vlib_node_t *n = vlib_get_node_by_name (vm, (u8 *) "punt-dispatch");
  vlib_main_t *vm_thread = vlib_get_main ();

  if (!n)
    return;
  vlib_frame_t *f = vlib_get_frame_to_node (vm_thread, n->index);
  u32 *to_next = vlib_frame_vector_args (f);
  to_next[0] = bi;
  f->n_vectors = 1;
  vlib_put_frame_to_node (vm_thread, n->index, f);
}

/* 记录告警条目（数据面只入队，不阻塞）。 */
void
laguard_alert_add (vlib_main_t *vm, laguard_per_thread_t *pt,
		   laguard_attack_t attack, laguard_pkt_ctx_t *c, u32 pkt_len)
{
  laguard_alert_t a;
  laguard_snapshot_t *s;
  u32 max;

  s = __atomic_load_n (&laguard_main.cur, __ATOMIC_ACQUIRE);
  max = 256;			/* 每 worker 告警队列上限 */
  if (clib_fifo_len (pt->alerts) >= max)
    {
      clib_fifo_sub1 (pt->alerts, a);
      pt->error_counters[LAGUARD_ERROR_ALERT_QUEUE_FULL]++;
    }

  clib_memset (&a, 0, sizeof (a));
  a.sw_if_index = c->sw_if_index;
  a.attack = (u8) attack;
  a.af = c->af;
  a.proto = c->proto;
  a.src_port = c->l4_src;
  a.dst_port = c->l4_dst;
  a.pkt_len = pkt_len;
  a.ts = vlib_time_now (vm);
  /* 地址由节点在解析 IP 头时填入 pkt_ctx（has_addr 标记有效性）。
   * 此前这里漏拷贝，导致告警地址恒为 0.0.0.0。 */
  if (c->has_addr)
    {
      clib_memcpy (a.src, c->src, sizeof (a.src));
      clib_memcpy (a.dst, c->dst, sizeof (a.dst));
    }
  clib_fifo_add1 (pt->alerts, a);
  (void) s;
}

/*
 * 命中处理：
 *   - 计数（含 NONE）；
 *   - 按 actions 执行：ALERT / DROP / FORWARD_TO_CPU / COPY_TO_CPU。
 *
 * 返回值：节点 next 索引（NORMAL / DROP / PUNT）。
 * 入参 bi 是"当前 buffer 索引"的指针：COPY_TO_CPU 会改写它（R2）。
 */
u32
laguard_attack_hit (vlib_main_t *vm, vlib_node_runtime_t *node, u32 *bi,
		    laguard_pkt_ctx_t *c, laguard_attack_t attack, u16 actions)
{
  laguard_per_thread_t *pt = &laguard_main.per_thread[vm->thread_index];
  vlib_buffer_t *b = vlib_get_buffer (vm, *bi);

  /* N5：先计数，与动作无关 */
  pt->attack_counters[attack]++;

  if (actions & LAGUARD_ACTION_ALERT)
    laguard_alert_add (vm, pt, attack, c, b->current_length);

  if (actions == LAGUARD_ACTION_NONE)
    return LAGUARD_INPUT_NEXT_NORMAL;

  if (actions & LAGUARD_ACTION_DROP)
    return LAGUARD_INPUT_NEXT_DROP;

  if (actions & LAGUARD_ACTION_FORWARD_TO_CPU)
    {
      /* 原包进 punt（丢掉语义由 punt 端决定：外部不接则 punt-dispatch 丢弃） */
      b->punt_reason = laguard_main.punt_reason[c->af][LAGUARD_PUNT_KIND_DROP_PUNT];
      return LAGUARD_INPUT_NEXT_PUNT;
    }

  if (actions & LAGUARD_ACTION_COPY_TO_CPU)
    {
      u32 saved_cfg_index = b->current_config_index;
      u32 cbuf[2];
      u16 n;

      n = vlib_buffer_clone (vm, *bi, cbuf, 2, 2 * CLIB_CACHE_LINE_BYTES);
      if (PREDICT_FALSE (n != 2))
	{
	  pt->error_counters[LAGUARD_ERROR_CLONE_FAIL]++;
	  return LAGUARD_INPUT_NEXT_NORMAL;
	}
      ASSERT (cbuf[0] != cbuf[1]);

      /* 转发副本：恢复 feature arc 游标（R1）；不要写 punt_reason */
      {
	vlib_buffer_t *fwd = vlib_get_buffer (vm, cbuf[0]);
	fwd->current_config_index = saved_cfg_index;
      }

      /* punt 副本：脱离 arc，写 punt_reason 合法 */
      {
	vlib_buffer_t *cp = vlib_get_buffer (vm, cbuf[1]);
	cp->punt_reason = laguard_main.punt_reason[c->af][LAGUARD_PUNT_KIND_COPY];
	laguard_enqueue_to_punt (vm, cbuf[1]);
      }

      /* R2：把调用方的 bi 切到转发副本 */
      *bi = cbuf[0];
      return LAGUARD_INPUT_NEXT_NORMAL;
    }

  return LAGUARD_INPUT_NEXT_NORMAL;
}
