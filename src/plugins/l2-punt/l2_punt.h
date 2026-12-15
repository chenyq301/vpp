/*
 * Copyright (c) 2026
 * SPDX-License-Identifier: Apache-2.0
 *
 * l2_punt.h - L2 控制报文上送插件内部定义
 */

#ifndef __included_l2_punt_h__
#define __included_l2_punt_h__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ethernet/ethernet.h>
#include <vppinfra/hash.h>
#include <vppinfra/error.h>
#include <sys/un.h>

#include <l2-punt/l2_punt.api_enum.h>
#include <l2-punt/l2_punt.api_types.h>

/* 节点错误。 */
#define foreach_l2_punt_error                                                 \
  _ (NO_CLIENT, "no client registered")                                       \
  _ (SEND_ERROR, "sendto failed")                                             \
  _ (COPY_FAIL, "buffer copy failed")                                         \
  _ (SMALL, "packet too small")                                               \
  _ (RATE_LIMIT, "rate limit exceeded")                                       \
  _ (DROP, "dropped by action")

/* 单条报文最多上送的字节数（与 HSL_PACKET_MAX_FRAME 对齐）。 */
#define L2_PUNT_MAX_FRAME 2048

/* 支持的最大分类数与每类最大自定义规则数。 */
#define L2_PUNT_MAX_CLASS 7
#define L2_PUNT_MAX_DST 64

/*
 * reason（限速/统计/告警维度），u16：
 *   0..7   知名协议（与 l2_punt_class 对齐，7 预留）
 *   8..64  预留（未来知名协议扩展）
 *   65..320 自定义 reason（绑定到 OTHER 自定义匹配规则，由规则分配/回收）
 * 320 之后为 PUNT_POLICY_MAX_REASON 预留（见 punt-policy）。
 */
#define L2_PUNT_REASON_CUSTOM_BASE 65
#define L2_PUNT_REASON_CUSTOM_COUNT 256
#define L2_PUNT_REASON_MAX 321	/* 合法 reason 0..320 */
#define L2_PUNT_REASON_ANON_OTHER 6

/* punt 报文描述符版本（与 core punt 保持一致）。 */
#define L2_PUNT_PACKETDESC_VERSION 1

/*
 * punt 报文描述符（8 字节，packed）。
 *
 * 与 core 的 punt_packetdesc_t 布局一致，但 action 字段语义是
 * 本插件私有的"为什么上送"：
 *   2 = COPY，3 = REDIRECT（FWD/DROP 不会上送）。
 */
typedef struct __attribute__ ((packed))
{
  u32 sw_if_index;
  u32 action;
} l2_punt_packetdesc_t;

/* 一条自定义匹配规则。 */
typedef struct
{
  u8 dst_mac[6];
  u8 mac_mask[6];
  u8 mac_mask_valid;
  u16 ethertype;		/* 0xFFFF 表示任意 */
  u16 vlan;			/* 0xFFFF 表示任意 */
  u16 reason_id;		/* 0=未绑定（用 reason 6）；65..320=绑定的自定义 reason */
  u8 used;
} l2_punt_dst_t;

/* 每接口 × 每分类的统计。 */
typedef struct
{
  u64 rx_packets;
  u64 rx_bytes;
  u64 copy_packets;
  u64 drop_packets;
  u64 redirect_packets;
  u64 rate_limit_packets;	/* 被 punt-policy 限速 drop 的包 */
} l2_punt_stats_t;

/* per-port × reason 表中"未配置"的标记（回退到接口 class 规则/全局默认）。 */
#define L2_PUNT_REASON_ACTION_UNSET 0xFF

/* 插件主结构。 */
typedef struct
{
  /* 每接口 × 每分类的动作表：itf_action[sw_if_index][cls] */
  u8 **itf_action;
  /* 每接口 × 每 reason 的动作表：itf_reason_action[sw_if_index][reason]
   * （长度 L2_PUNT_REASON_MAX，值 L2_PUNT_REASON_ACTION_UNSET=未配置）。
   * 查找优先级：reason 表 > class 表 > 全局默认。 */
  u8 **itf_reason_action;
  /* 全局默认动作：global_action[cls] */
  u8 global_action[L2_PUNT_MAX_CLASS];

  /* 每接口 × 每分类的统计。 */
  l2_punt_stats_t **itf_stats;

  /* 内置分类的目标 MAC（index 与 l2_punt_class 对应）。 */
  u8 class_dst_mac[L2_PUNT_MAX_CLASS][6];
  /* 自定义规则。 */
  l2_punt_dst_t dst[L2_PUNT_MAX_CLASS][L2_PUNT_MAX_DST];

  /* 自定义 reason 位图（相对 CUSTOM_BASE 的 256 位）：1=已分配。 */
  u64 custom_reason_bitmap[4];

  /* 客户端注册（独占）。 */
  u32 client_index;
  u32 client_pid;
  struct sockaddr_un client_path;
  u8 client_registered;
  /* 服务端 socket。 */
  int server_fd;
  char server_path[108];
  u32 cli_pid;

  /* 数据面节点索引。 */
  u32 input_node_index;
  u32 tx_node_index;
  /* TX 节点在 input 节点 next 向量里的索引（运行期追加）。 */
  u32 tx_next_index;

  /* malloc 堆。 */
  void *punt_heap;

  /* 便捷访问。 */
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;

  /* API 消息号基址。 */
  u16 msg_id_base;

  /* punt-policy 钩子（NULL 表示未加载，无保护全量上送）。 */
  void *policy_ops;

  /* IP 路由 CPU nexthop 上送的 punt reason（punt-policy 7/8，
   * vlib_punt_reason_t：由 ip4-cpu-punt 节点设置 b->punt_reason，
   * punt-dispatch 按 reason 分发到 l2-punt-cpu-tx 节点）。 */
  u32 cpu_punt_reason_fwd_cpu;
  u32 cpu_punt_reason_ip_exception;
  u32 cpu_punt_tx_node_index;
} l2_punt_main_t;

/* 向 vpp-sdk 客户端 socket 发送一帧（扩展：desc.action 可指定 reason 动作码）。
 * l2_punt_tx.c 提供，供 l2-punt-tx（COPY）与 l2-punt-cpu-tx 复用。 */
int l2_punt_send_to_client_ext (vlib_main_t * vm, vlib_buffer_t * b,
				u32 sw_if_index, u32 action);

extern l2_punt_main_t l2_punt_main;

/* 错误。 */
extern vlib_log_class_t l2_punt_logger;

/* 默认配置：把内置分类的 MAC 初始化好。 */
void l2_punt_setup_defaults (l2_punt_main_t * pm);

/* 配置变更后刷新 feature 状态（per-interface 的弧启用/停用）。 */
void l2_punt_update_itf_features (u32 sw_if_index);

/*
 * 分类判定：返回分类索引（cls 0..6），-1 表示不匹配（兼容旧接口）。
 * 注意：结果只给 cls（OTHER 为 6）；若需规则绑定的 reason，用
 * l2_punt_classify_ex()。
 */
int l2_punt_classify (const u8 * dst_mac, u16 ethertype_or_llc, u16 vlan);

/*
 * 分类判定（扩展）：输出 cls（0..6，供动作表/统计）与 reason（u16，供
 * punt-policy 限速/统计/告警）：
 *   - 内置分类：cls=0..5，reason=cls；
 *   - 命中 OTHER 自定义规则：cls=6，reason=规则的 reason_id（未绑定=6）；
 *   - 不匹配：返回 -1。
 */
int l2_punt_classify_ex (const u8 * dst_mac, u16 ethertype_or_llc, u16 vlan,
			 u8 * cls_out, u16 * reason_out);

/* 自定义 reason 分配/释放（65..320，位图）。返回 0 成功；-1 已满/非法。 */
int l2_punt_reason_alloc (u16 * reason_out);
void l2_punt_reason_free (u16 reason);

/* 取生效动作（兼容旧接口：按 cls 查，不看 reason 表）。 */
u8 l2_punt_action_get (u32 sw_if_index, u8 cls);

/*
 * 取生效动作（per-port × reason）：
 *   1) itf_reason_action[sw][reason] 已配置（!= UNSET）→ 用它；
 *   2) itf_action[sw][cls] != FWD → 用它（旧 per-class 规则）；
 *   3) global_action[cls]。
 */
u8 l2_punt_reason_action_get (u32 sw_if_index, u16 reason, u8 cls);

/* 设置接口级 / 全局动作。 */
void l2_punt_itf_class_set (u32 sw_if_index, u8 cls, u8 action, u8 enable);
void l2_punt_global_class_set (u8 cls, u8 action, u8 enable);

/* per-port × reason 动作设置：enable=false 清除该 (port, reason) 规则。 */
void l2_punt_itf_reason_set (u32 sw_if_index, u16 reason, u8 action,
			     u8 enable);
/* 查询某接口某 reason 的显式配置值；返回 L2_PUNT_REASON_ACTION_UNSET 表示未配置。 */
u8 l2_punt_itf_reason_get (u32 sw_if_index, u16 reason);

/* 某接口是否配置了任意 per-port reason 规则（供 feature 刷新判断）。 */
int l2_punt_itf_has_reason_rules (u32 sw_if_index);

/* 取某接口某分类的统计。 */
l2_punt_stats_t *l2_punt_stats_get (u32 sw_if_index, u8 cls);

/*
 * 添加/删除自定义匹配规则。
 *   is_add=1: reason_id=0 时自动分配（65..320）并写回 *out_reason_id；
 *             reason_id 非 65..320（且非 0）→ -1 非法；
 *             匹配键已存在：绑定已有 reason（若带新 reason 则改绑，旧 reason 释放）。
 *   is_add=0: 按 (dst_mac, ethertype, vlan, reason_id) 删除：
 *             reason_id=0 → 删除匹配键规则并释放其 reason（旧语义兼容）；
 *             reason_id 非 0 → 只删匹配键且 reason 相同的规则并释放该 reason。
 * 返回 0 成功；-1 失败（非法/未找到/无空闲）。
 */
int l2_punt_class_dst_add_del_ex (u8 cls, int is_add, const u8 * dst_mac,
				  const u8 * mac_mask, u8 mask_valid,
				  u16 ethertype, u16 vlan, u16 reason_id,
				  u16 * out_reason_id);

/* 兼容旧签名（reason_id=0；不返回 reason）。 */
int l2_punt_class_dst_add_del (u8 cls, int is_add, const u8 * dst_mac,
			       const u8 * mac_mask, u8 mask_valid,
			       u16 ethertype, u16 vlan);

/*
 * punt-policy 钩子（由 punt-policy 插件提供）：
 *   admit(sw_if_index, reason(=cls), action_in, &verdict) 返回 0 表示已判决：
 *     verdict = L2_PUNT_VERDICT_PASS  上送（原动作不变）
 *     verdict = L2_PUNT_VERDICT_DROP  丢弃（COPY 丢副本/原帧照常转发；REDIRECT 丢原帧不回弧）
 *     verdict = L2_PUNT_VERDICT_FWD   COPY 原帧照常转发（超限降级）
 *   action_in 为 L2_PUNT_API_ACTION_COPY / REDIRECT。
 */
#define L2_PUNT_VERDICT_PASS 0
#define L2_PUNT_VERDICT_DROP 1
#define L2_PUNT_VERDICT_FWD 2

typedef struct l2_punt_policy_ops
{
  /* reason: 0..320（u16）；action_in: L2_PUNT_API_ACTION_COPY/REDIRECT */
  int (*admit) (u32 sw_if_index, u16 reason, u8 action_in, u8 * verdict);
} l2_punt_policy_ops_t;

/* 供 punt-policy 插件调用：注册/覆盖钩子（线程/加载顺序无关，仅指针赋值）。 */
void l2_punt_policy_register (void *ops);

#endif /* __included_l2_punt_h__ */

/*
 * fd.io coding-style-patch-verification: ON
 *
 * Local Variables:
 * eval: (c-set-style "gnu")
 * End:
 */
