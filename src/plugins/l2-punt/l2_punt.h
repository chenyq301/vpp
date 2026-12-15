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

/* 插件主结构。 */
typedef struct
{
  /* 每接口 × 每分类的动作表：itf_action[sw_if_index][cls] */
  u8 **itf_action;
  /* 全局默认动作：global_action[cls] */
  u8 global_action[L2_PUNT_MAX_CLASS];

  /* 每接口 × 每分类的统计。 */
  l2_punt_stats_t **itf_stats;

  /* 内置分类的目标 MAC（index 与 l2_punt_class 对应）。 */
  u8 class_dst_mac[L2_PUNT_MAX_CLASS][6];
  /* 自定义规则。 */
  l2_punt_dst_t dst[L2_PUNT_MAX_CLASS][L2_PUNT_MAX_DST];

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
} l2_punt_main_t;

extern l2_punt_main_t l2_punt_main;

/* 错误。 */
extern vlib_log_class_t l2_punt_logger;

/* 默认配置：把内置分类的 MAC 初始化好。 */
void l2_punt_setup_defaults (l2_punt_main_t * pm);

/* 配置变更后刷新 feature 状态（per-interface 的弧启用/停用）。 */
void l2_punt_update_itf_features (u32 sw_if_index);

/* 分类判定：返回分类索引，-1 表示不匹配。 */
int l2_punt_classify (const u8 * dst_mac, u16 ethertype_or_llc, u16 vlan);

/* 取生效动作。 */
u8 l2_punt_action_get (u32 sw_if_index, u8 cls);

/* 设置接口级 / 全局动作。 */
void l2_punt_itf_class_set (u32 sw_if_index, u8 cls, u8 action, u8 enable);
void l2_punt_global_class_set (u8 cls, u8 action, u8 enable);

/* 取某接口某分类的统计。 */
l2_punt_stats_t *l2_punt_stats_get (u32 sw_if_index, u8 cls);

/* 添加/删除自定义匹配规则。 */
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
  int (*admit) (u32 sw_if_index, u8 reason, u8 action_in, u8 * verdict);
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
