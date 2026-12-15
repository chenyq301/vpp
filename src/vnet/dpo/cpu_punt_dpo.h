/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * cpu_punt_dpo.h - CPU nexthop DPO (FIB path "CPU" -> punt to CPU)
 *
 * 用于"IP 路由下一跳是 CPU"（FIB_API_PATH_TYPE_CPU）：
 *   - nexthop id 1 = FWD_CPU（/32 本机路由：报文目的为本机，送 CPU 交内核）
 *   - nexthop id 2 = IP_EXCEPTION（网段路由：ARP miss 上 CPU 触发 ARP request）
 * DPO 的 index 直接就是 CPU nexthop id（1 或 2），数据面节点为
 * "ip4-cpu-punt"（由 l2-punt 插件提供：设置 punt_reason 并经 punt-dispatch
 * 上送 vpp-sdk 客户端 socket）。
 */

#ifndef __included_cpu_punt_dpo_h__
#define __included_cpu_punt_dpo_h__

#include <vnet/dpo/dpo.h>
#include <vnet/fib/fib_types.h>

/** CPU nexthop id（与 vpp-sdk/HSAI/HSL 的 nexthop id 一致）。 */
#define CPU_PUNT_NH_FWD_CPU       1
#define CPU_PUNT_NH_IP_EXCEPTION  2

/**
 * 取/构造 CPU nexthop DPO 并加锁（dpoi_index = nexthop id）。
 */
extern void cpu_punt_dpo_add_or_lock(dpo_proto_t dproto,
                                     u32 nexthop_id,
                                     dpo_id_t *dpo);

extern void cpu_punt_dpo_module_init(void);

#endif /* __included_cpu_punt_dpo_h__ */
