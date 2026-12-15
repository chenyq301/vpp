/*
 * Copyright (c) 2026
 * SPDX-License-Identifier: Apache-2.0
 *
 * l2_punt_cpu.c - IP 路由 CPU nexthop（FWD_CPU / IP_EXCEPTION）上送 CPU
 *
 * FIB path type "CPU"（FIB_API_PATH_TYPE_CPU）解析为 DPO_CPU_PUNT，其节点
 * 名为 "ip4-cpu-punt"（本文件注册）。ip4-lookup 命中该路由后：
 *   vnet_buffer(b)->ip.adj_index[VLIB_TX] = dpoi_index = CPU nexthop id
 *     （1 = FWD_CPU，2 = IP_EXCEPTION，见 vnet/dpo/cpu_punt_dpo.h）
 * 本节点：
 *   1) 读 nexthop id -> 确定 reason（punt-policy reason 7=FWD_CPU、8=IP_EXCEPTION）；
 *   2) 若 punt-policy 已加载，调 ops->admit(sw_if_index, reason, ...) 做限速/告警
 *      （超限 verdict=DROP -> 丢包，不送 CPU）；
 *   3) 按 reason 分配到的 vlib_punt_reason_t 写 b->punt_reason，送 punt-dispatch；
 *   4) punt-dispatch 按 reason 分发到 "l2-punt-cpu-tx"（本文件注册，
 *      l2_punt_init 里 vlib_punt_register 注册）；
 *   5) l2-punt-cpu-tx 通过 l2_punt_send_to_client_ext() 把报文送到 vpp-sdk
 *      客户端 socket，desc.action = L2_PUNT_API_ACTION_FWD_CPU(6) /
 *      L2_PUNT_API_ACTION_IP_EXCEPTION(7)（vpp-sdk 据此区分 reason）。
 */

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ethernet/ethernet.h>
#include <vlib/punt.h>
#include <vlib/log.h>
#include <l2-punt/l2_punt.h>

/* CPU nexthop id（与 vnet/dpo/cpu_punt_dpo.h 一致）。 */
#define L2_PUNT_CPU_NH_FWD_CPU      1
#define L2_PUNT_CPU_NH_IP_EXCEPTION 2

/* punt-policy reason（与 punt_policy.h 的 PUNT_POLICY_REASON_* 一致）。 */
#define L2_PUNT_CPU_REASON_FWD_CPU      7
#define L2_PUNT_CPU_REASON_IP_EXCEPTION 8

/* verdict（与 punt_policy.h 的 PUNT_POLICY_VERDICT_* 一致）。 */
#define L2_PUNT_CPU_VERDICT_PASS 0
#define L2_PUNT_CPU_VERDICT_DROP 1

typedef enum
{
  L2_PUNT_CPU_NEXT_DROP,
  L2_PUNT_CPU_NEXT_PUNT,
  L2_PUNT_CPU_N_NEXT,
} l2_punt_cpu_next_t;

/* punt_policy_admit 的最小签名（l2_punt_policy_ops_t::admit）。 */
typedef struct
{
  int (*admit) (u32 sw_if_index, u16 reason, u8 action_in, u8 * verdict);
} l2_punt_cpu_policy_ops_t;

static char *l2_punt_cpu_error_strings[] = {
  "cpu nexthop invalid",
  "cpu punt dropped by policy",
  "punt-dispatch node not found",
};

typedef enum
{
  L2_PUNT_CPU_ERROR_NH_INVALID,
  L2_PUNT_CPU_ERROR_POLICY_DROP,
  L2_PUNT_CPU_ERROR_NO_PUNT_DISPATCH,
  L2_PUNT_CPU_N_ERROR,
} l2_punt_cpu_error_t;

typedef struct
{
  u32 nexthop_id;
  u16 reason;
  u8 verdict;
} l2_punt_cpu_trace_t;

static u8 *
format_l2_punt_cpu_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  l2_punt_cpu_trace_t *t = va_arg (*args, l2_punt_cpu_trace_t *);

  s = format (s, "cpu-punt nexthop=%u reason=%u verdict=%u",
              t->nexthop_id, t->reason, t->verdict);
  return s;
}

/*
 * ip4-cpu-punt：IP 路由命中 CPU nexthop 后进入本节点，设置 punt_reason 并
 * 送 punt-dispatch（VPP 统一 punt 入口，按 reason 分发到已注册节点）。
 */
VLIB_NODE_FN (l2_punt_cpu_input_node) (vlib_main_t *vm,
                                        vlib_node_runtime_t *node,
                                        vlib_frame_t *frame)
{
  l2_punt_main_t *pm = &l2_punt_main;
  l2_punt_cpu_policy_ops_t *ops = (l2_punt_cpu_policy_ops_t *) pm->policy_ops;
  u32 n_left_from, *from, *to_next;
  u32 next_index = node->cached_next_index;
  u32 punt_dispatch_index = ~0;
  vlib_node_t *pd =
    vlib_get_node_by_name (vm, (u8 *) "punt-dispatch");

  if (pd)
    punt_dispatch_index = pd->index;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;

  while (n_left_from > 0)
    {
      u32 n_left_to_next;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      while (n_left_from > 0 && n_left_to_next > 0)
        {
          u32 bi0 = from[0];
          vlib_buffer_t *b0 = vlib_get_buffer (vm, bi0);
          u32 sw_if_index0 = vnet_buffer (b0)->sw_if_index[VLIB_RX];
          u32 nh0 = vnet_buffer (b0)->ip.adj_index[VLIB_TX];
          u16 reason0;
          u32 next0;
          u8 verdict = L2_PUNT_CPU_VERDICT_PASS;

          if (nh0 == L2_PUNT_CPU_NH_FWD_CPU)
            reason0 = L2_PUNT_CPU_REASON_FWD_CPU;
          else if (nh0 == L2_PUNT_CPU_NH_IP_EXCEPTION)
            reason0 = L2_PUNT_CPU_REASON_IP_EXCEPTION;
          else
            {
              /* 非法 nexthop id：丢弃 */
              b0->error = node->errors[L2_PUNT_CPU_ERROR_NH_INVALID];
              next0 = L2_PUNT_CPU_NEXT_DROP;
              goto enqueue;
            }

          if (ops && ops->admit)
            (void) ops->admit (sw_if_index0, reason0,
                               L2_PUNT_API_ACTION_REDIRECT, &verdict);
          if (verdict == L2_PUNT_CPU_VERDICT_DROP)
            {
              b0->error =
                node->errors[L2_PUNT_CPU_ERROR_POLICY_DROP];
              next0 = L2_PUNT_CPU_NEXT_DROP;
              goto enqueue;
            }

          if (punt_dispatch_index == ~0)
            {
              b0->error =
                node->errors[L2_PUNT_CPU_ERROR_NO_PUNT_DISPATCH];
              next0 = L2_PUNT_CPU_NEXT_DROP;
              goto enqueue;
            }

          b0->punt_reason = (u16) (reason0 == L2_PUNT_CPU_REASON_FWD_CPU ?
                                   pm->cpu_punt_reason_fwd_cpu :
                                   pm->cpu_punt_reason_ip_exception);
          next0 = L2_PUNT_CPU_NEXT_PUNT;

        enqueue:
          if (PREDICT_FALSE (b0->flags & VLIB_BUFFER_IS_TRACED))
            {
              l2_punt_cpu_trace_t *t =
                vlib_add_trace (vm, node, b0, sizeof (*t));
              t->nexthop_id = nh0;
              t->reason = reason0;
              t->verdict = verdict;
            }

          to_next[0] = bi0;
          to_next += 1;
          n_left_to_next -= 1;
          from += 1;
          n_left_from -= 1;

          vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
                                           n_left_to_next, bi0, next0);
        }

      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  return frame->n_vectors;
}

VLIB_REGISTER_NODE (l2_punt_cpu_input_node) = {
  .name = "ip4-cpu-punt",
  .vector_size = sizeof (u32),
  .format_trace = format_l2_punt_cpu_trace,
  .n_errors = L2_PUNT_CPU_N_ERROR,
  .error_strings = l2_punt_cpu_error_strings,
  .n_next_nodes = L2_PUNT_CPU_N_NEXT,
  .next_nodes = {
    [L2_PUNT_CPU_NEXT_DROP] = "error-drop",
    [L2_PUNT_CPU_NEXT_PUNT] = "punt-dispatch",
  },
};

static char *l2_punt_cpu_tx_error_strings[] = { "sendto failed" };

/*
 * l2-punt-cpu-tx：punt-dispatch 按 reason 分发到这里；把报文送到 vpp-sdk
 * 客户端 socket（与 l2-punt-tx 同一 socket/描述符），desc.action：
 *   L2_PUNT_API_ACTION_FWD_CPU(6)      -> hsai/hsl: FWD_CPU
 *   L2_PUNT_API_ACTION_IP_EXCEPTION(7) -> hsai/hsl: IP_EXCEPTION
 */
VLIB_NODE_FN (l2_punt_cpu_tx_node) (vlib_main_t *vm,
                                    vlib_node_runtime_t *node,
                                    vlib_frame_t *frame)
{
  u32 n_left_from, *from;
  u32 n_sent = 0;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;

  while (n_left_from > 0)
    {
      u32 bi0 = from[0];
      vlib_buffer_t *b0 = vlib_get_buffer (vm, bi0);
      u32 sw_if_index0 = vnet_buffer (b0)->sw_if_index[VLIB_RX];
      u32 action0;

      /*
       * l2-punt-cpu-tx 收到的 IP 报文：current 指向 IP 头（l2_hdr_offset
       * 之后 14 字节）。恢复到以太网头，vpp-sdk 收包需要完整以太帧。
       */
      if (b0->current_data >= vnet_buffer (b0)->l2_hdr_offset &&
          b0->current_data - vnet_buffer (b0)->l2_hdr_offset ==
            sizeof (ethernet_header_t))
        {
          vlib_buffer_advance (b0, -(int) sizeof (ethernet_header_t));
        }

      action0 = (b0->punt_reason ==
                 l2_punt_main.cpu_punt_reason_fwd_cpu) ?
                  L2_PUNT_API_ACTION_FWD_CPU :
                  L2_PUNT_API_ACTION_IP_EXCEPTION;

      if (l2_punt_send_to_client_ext (vm, b0, sw_if_index0, action0) == 0)
        n_sent++;
      else
        vlib_node_increment_counter (vm, node->node_index, 0, 1);

      vlib_buffer_free_one (vm, bi0);

      from += 1;
      n_left_from -= 1;
    }

  return frame->n_vectors;
}

VLIB_REGISTER_NODE (l2_punt_cpu_tx_node) = {
  .name = "l2-punt-cpu-tx",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = 1,
  .error_strings = l2_punt_cpu_tx_error_strings,
  .n_next_nodes = 1,
  .next_nodes = {
    [0] = "error-drop",
  },
};
