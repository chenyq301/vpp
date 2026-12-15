/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * cpu_punt_dpo.c - CPU nexthop DPO (FIB path "CPU" -> punt to CPU)
 *
 * DPO index = CPU nexthop id（CPU_PUNT_NH_FWD_CPU=1 / CPU_PUNT_NH_IP_EXCEPTION=2）。
 * 数据面节点：
 *   ip4-cpu-punt（l2-punt 插件）：读 vnet_buffer(b)->ip.adj_index[VLIB_TX]
 *   （即本 DPO 的 index = nexthop id），设置 b->punt_reason（punt_policy 的
 *   reason 7=FWD_CPU / 8=IP_EXCEPTION）并送 punt-dispatch -> l2-punt-cpu-tx
 *   -> vpp-sdk 客户端 socket。
 * 注意：节点名由 dpo_default_get_next_node() 在运行期按名字解析，因此
 * l2-punt 插件（提供该节点）必须加载。
 */

#include <vnet/dpo/cpu_punt_dpo.h>
#include <vnet/fib/fib_node.h>

#ifndef CLIB_MARCH_VARIANT

static u8 *
format_cpu_punt_dpo (u8 *s, va_list *ap)
{
  index_t index = va_arg (*ap, index_t);
  CLIB_UNUSED (u32 indent) = va_arg (*ap, u32);

  return format (s, "cpu-punt-nh:%u%s", (u32) index,
                 index == CPU_PUNT_NH_FWD_CPU        ? " (FWD_CPU)" :
                 index == CPU_PUNT_NH_IP_EXCEPTION   ? " (IP_EXCEPTION)" : "");
}

static void
cpu_punt_dpo_lock (dpo_id_t *dpo)
{
  /* 固定的两个实例（1/2），不计引用计数 */
  (void) dpo;
}

static void
cpu_punt_dpo_unlock (dpo_id_t *dpo)
{
  (void) dpo;
}

const static dpo_vft_t cpu_punt_dpo_vft = {
  .dv_lock = cpu_punt_dpo_lock,
  .dv_unlock = cpu_punt_dpo_unlock,
  .dv_format = format_cpu_punt_dpo,
};

const static char *const cpu_punt_ip4_nodes[] = {
  "ip4-cpu-punt",
  NULL,
};

const static char *const *const cpu_punt_nodes[DPO_PROTO_NUM] = {
  [DPO_PROTO_IP4] = cpu_punt_ip4_nodes,
};

void
cpu_punt_dpo_add_or_lock (dpo_proto_t dproto, u32 nexthop_id, dpo_id_t *dpo)
{
  ASSERT (nexthop_id == CPU_PUNT_NH_FWD_CPU ||
          nexthop_id == CPU_PUNT_NH_IP_EXCEPTION);
  dpo_set (dpo, DPO_CPU_PUNT, dproto, nexthop_id);
}

void
cpu_punt_dpo_module_init (void)
{
  dpo_register (DPO_CPU_PUNT, &cpu_punt_dpo_vft, cpu_punt_nodes);
}

#endif /* CLIB_MARCH_VARIANT */
