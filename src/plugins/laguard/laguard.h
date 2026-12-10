/*
 * SPDX-License-Identifier: Apache-2.0
 * laguard.h - 经典网络攻击防护插件（laguard）主头文件
 *
 * 职责：
 *   - 定义攻击枚举、动作位、统计项与主结构；
 *   - 定义数据面要用的快照结构（配置读取无锁）；
 *   - 声明 CLI / API / 配置层 / 数据面共用函数。
 *
 * 与 01-方案设计-v4.3.md 对应：
 *   - 配置模型：每 (接口, 攻击) 一份 {enabled, actions}；
 *   - 快照：ACQUIRE/RELEASE 原子发布，旧快照由 alert-process 在 worker barrier 内释放；
 *   - 计数：per-worker u64 数组（不用 vlib_node_increment_counter，避免 counter 越界）；
 *   - 分片组表：per-thread bihash(48_8) + 有序区间 + blocked 状态机。
 */
#ifndef __included_laguard_h__
#define __included_laguard_h__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ip/punt.h>
#include <vppinfra/bihash_48_8.h>
#include <vppinfra/fifo.h>

/* ---------------- 攻击检测点（与 laguard.api 的 laguard_attack 逐值一致） ---------------- */
#define foreach_laguard_attack                                                \
  _ (LAND, "land")                                                            \
  _ (LAND_V6, "land-v6")                                                      \
  _ (LAND_PORT, "land-port")                                                  \
  _ (PING_OF_DEATH, "ping-of-death")                                          \
  _ (PING_OF_DEATH_V6, "ping-of-death-v6")                                    \
  _ (JUMBO_OPTION, "jumbo-option")                                            \
  _ (OVERSIZE, "oversize")                                                    \
  _ (TRAILING_BYTES, "trailing-bytes")                                        \
  _ (SMURF_BROADCAST, "smurf-broadcast")                                      \
  _ (SMURF_255, "smurf-255")                                                  \
  _ (FRAGGLE_BROADCAST, "fraggle-broadcast")                                  \
  _ (FRAGGLE_MCAST, "fraggle-mcast")                                          \
  _ (SMURF_ECHO6, "smurf-echo6")                                              \
  _ (UDP_PORT_ZERO, "udp-port-zero")                                          \
  _ (TEARDROP, "teardrop")                                                    \
  _ (TEARDROP_V6, "teardrop-v6")                                              \
  _ (FRAG_DUPLICATE, "frag-duplicate")                                        \
  _ (FRAG_ZERO_LEN, "frag-zero-len")                                          \
  _ (FRAG_TOO_LONG, "frag-too-long")                                          \
  _ (FRAG_ALIGN, "frag-align")                                                \
  _ (ATOMIC_FRAG, "atomic-frag")                                              \
  _ (FRAG_HOLE, "frag-hole")                                                  \
  _ (FRAG_HDR_RSV, "frag-hdr-rsv")                                            \
  _ (ICMP_REFLECT, "icmp-reflect")                                            \
  _ (ICMP_AMP_LIMIT, "icmp-amp-limit")                                        \
  _ (ICMP_ERR_MALFORMED, "icmp-err-malformed")                                \
  _ (IPPROTO_RESERVED, "ipproto-reserved")

typedef enum
{
#define _(sym, str) LAGUARD_ATTACK_##sym,
  foreach_laguard_attack
#undef _
    LAGUARD_ATTACK_NONE,	/* 哨兵：表示"全部"，不能作为配置值 */
} laguard_attack_t;

/* ---------------- 动作位（与 laguard.api 的 laguard_action 逐值一致） ---------------- */
#define LAGUARD_ACTION_NONE	      (0x0000)
#define LAGUARD_ACTION_DROP	      (0x0001)	/* 丢弃 */
#define LAGUARD_ACTION_FORWARD_TO_CPU (0x0002)	/* 丢弃 + punt */
#define LAGUARD_ACTION_COPY_TO_CPU    (0x0004)	/* 转发 + 克隆 punt */
#define LAGUARD_ACTION_ALERT	      (0x0008)	/* 告警 */

#define LAGUARD_ACTION_ALL                                                    \
  (LAGUARD_ACTION_DROP | LAGUARD_ACTION_FORWARD_TO_CPU |                      \
   LAGUARD_ACTION_COPY_TO_CPU | LAGUARD_ACTION_ALERT)

#define LAGUARD_ACTION_DISPOSITION_MASK                                       \
  (LAGUARD_ACTION_DROP | LAGUARD_ACTION_FORWARD_TO_CPU |                      \
   LAGUARD_ACTION_COPY_TO_CPU)

/* 返回动作类别；<0 表示非法（未知位，或多于一个去向动作） */
static_always_inline int
laguard_action_classify (u16 a)
{
  int n;

  if (a & ~LAGUARD_ACTION_ALL)
    return -1;
  n = !!(a & LAGUARD_ACTION_DROP) + !!(a & LAGUARD_ACTION_FORWARD_TO_CPU) +
    !!(a & LAGUARD_ACTION_COPY_TO_CPU);
  if (n > 1)
    return -1;
  if (a & LAGUARD_ACTION_DROP)
    return 0;			/* DROP */
  if (a & LAGUARD_ACTION_FORWARD_TO_CPU)
    return 1;			/* FORWARD_TO_CPU */
  if (a & LAGUARD_ACTION_COPY_TO_CPU)
    return 2;			/* COPY_TO_CPU */
  return 3;			/* 只旁路（NONE / 仅 ALERT） */
}

/* ---------------- punt 种类 ---------------- */
/* 全局参数 flags（与 laguard.api 的 laguard_global_flags 数值一致） */
#define LAGUARD_GF_GROUP_TIMEOUT     0x0001
#define LAGUARD_GF_TOMBSTONE_TTL     0x0002
#define LAGUARD_GF_EXPIRE_INTERVAL   0x0004
#define LAGUARD_GF_MAX_GROUPS	     0x0008
#define LAGUARD_GF_MAX_FRAG_PER_GRP  0x0010
#define LAGUARD_GF_MTU_LIMIT	     0x0020
#define LAGUARD_GF_FRAGGLE_PORT      0x0040
#define LAGUARD_GF_LOG_LEVEL	     0x0100

#define LAGUARD_PUNT_KIND_DROP_PUNT 0
#define LAGUARD_PUNT_KIND_COPY	    1

/* ---------------- 错误计数（show errors 用；不含 27 个攻击） ---------------- */
#define foreach_laguard_error                                                 \
  _ (CLONE_FAIL, "copy_to_cpu clone failure")                                 \
  _ (PUNT_FAIL, "punt enqueue failure")                                       \
  _ (ALERT_QUEUE_FULL, "alert queue full")                                    \
  _ (FRAG_GROUP_LIMIT, "fragment group limit reached")                        \
  _ (FRAG_NO_BUF, "no buffer for fragment group")

typedef enum
{
#define _(sym, str) LAGUARD_ERROR_##sym,
  foreach_laguard_error
#undef _
    LAGUARD_ERROR_MAX,
} laguard_error_t;

/* ---------------- 配置结构 ---------------- */
typedef struct
{
  u8 enabled;
  u16 actions;
} laguard_attack_cfg_t;

typedef struct
{
  u32 enabled_bitmap;		/* 位 i = attack i 使能 */
  laguard_attack_cfg_t cfg[LAGUARD_ATTACK_NONE];
} laguard_if_cfg_t;

typedef struct
{
  u32 group_timeout_ms;
  u32 tombstone_ttl_ms;
  u32 expire_interval_ms;
  u32 max_groups;
  u32 max_frag_per_group;
  u32 mtu_limit;
  u32 n_fraggle_ports;
  u32 fraggle_ports[32];
  u32 icmp_amp_window_ms;	/* 一期只读：set 时忽略 */
  u32 icmp_amp_limit;		/* 一期只读 */
  u8 log_level;
  u8 _pad[3];
  u32 punt_reason[4];		/* 只读：暴露给外部 punt socket 订阅 */
} laguard_global_cfg_t;

typedef struct laguard_snapshot
{
  u32 gen;
  laguard_if_cfg_t *ifcfg;	/* vec[sw_if_index] */
  laguard_global_cfg_t g;
} laguard_snapshot_t;

/* ---------------- 分片组表 ---------------- */
typedef struct
{
  u32 first, last;		/* 字节偏移，闭区间 */
} laguard_range_t;

typedef union
{
  struct
  {
    ip6_address_t src;		/* v4 仅前 4 字节有效 */
    ip6_address_t dst;
    u32 frag_id;
    u8 proto;
    u8 af;
    u16 _pad;
    u32 fib_index;
    u8 _reserved[4];
  };
  u64 as_u64[6];
} laguard_group_key_t;

STATIC_ASSERT_SIZEOF (laguard_group_key_t, 48);

typedef struct
{
  laguard_group_key_t key;
  laguard_range_t *ranges;
  f64 last_heard;
  u32 ctx_id;
  u32 last_packet_octet;
  u16 n_frag;
  u8 seen_last;
  u8 tombstone;
  u8 blocked;
  u8 _pad;
} laguard_group_t;

/* 告警条目：数据面写，alert-process 读 */
typedef struct
{
  u32 sw_if_index;
  u8 attack;
  u8 af;
  u8 action_taken;
  u8 proto;
  u8 src[16];
  u8 dst[16];
  u16 src_port;
  u16 dst_port;
  u32 pkt_len;
  f64 ts;
} laguard_alert_t;

typedef struct
{
  laguard_group_t *pool;
  clib_bihash_48_8_t by_key;
  laguard_alert_t *alerts;	/* clib_fifo */
  u64 attack_counters[LAGUARD_ATTACK_NONE];
  u64 error_counters[LAGUARD_ERROR_MAX];
  u32 groups_evicted;
  u64 total_fragments;
} laguard_per_thread_t;

/* ---------------- 主结构 ---------------- */
typedef struct
{
  vlib_main_t *vlib_main;

  laguard_snapshot_t *cur;
  laguard_snapshot_t **to_free;
  clib_spinlock_t cfg_lock;
  u32 gen;

  laguard_per_thread_t *per_thread;	/* vec[thread_index + 1]，含主线程 */

  vlib_punt_hdl_t punt_hdl;
  u32 punt_reason[2][2];

  u16 msg_id_base;

  /*
   * 节点索引（用于 enable/disable 与错误计数）。
   *
   * 顺序：
   *   [0..5] 原有的 6 个 L3 弧节点（ip4/ip6 的 unicast/multicast/local）
   *   [6]    laguard-l2_ip4  ← 新增，挂在 l2-input-ip4 弧（L2 桥接 IPv4）
   *   [7]    laguard-l2_ip6  ← 新增，挂在 l2-input-ip6 弧（L2 桥接 IPv6）
   *
   * L2 弧与 L3 弧互斥：ethernet-input 决定报文走 L2 还是 L3，
   * 因此同一报文只会经过其中一组，天然不会重复检测。
   */
  u32 node_index[8];

  u32 expire_node_index;
  u32 alert_node_index;

  /* 接口子网表（Smurf 广播判定） */
  struct laguard_ip4_subnet
  {
    ip4_address_t addr;
    u8 len;
  } **ip4_subnets;
  struct laguard_ip6_subnet
  {
    ip6_address_t addr;
    u8 len;
  } **ip6_subnets;

  /* 接口已插入特征弧的标记：vec[sw_if_index]，1 = 已插 */
  u32 *if_bitmap;

  /* 事件订阅客户端 */
  u32 *alert_clients;

  /* CLI 写命令开关（LAGUARD_ALLOW_CLI_SET=1 时打开） */
  u8 cli_allow_set;
} laguard_main_t;

extern laguard_main_t laguard_main;

/* 弧索引（与 laguard_plugin.c 的注册顺序、laguard_cfg.c 的弧表一致）。 */
enum
{
  LAGUARD_ARC_IP4_UCAST = 0,
  LAGUARD_ARC_IP4_MCAST,
  LAGUARD_ARC_IP4_LOCAL,
  LAGUARD_ARC_IP6_UCAST,
  LAGUARD_ARC_IP6_MCAST,
  LAGUARD_ARC_IP6_LOCAL,
  LAGUARD_ARC_L2_IP4,		/* 新增：L2 桥接 IPv4 */
  LAGUARD_ARC_L2_IP6,		/* 新增：L2 桥接 IPv6 */
  LAGUARD_ARC_MAX,
};

/* 数据面包上下文：只在一个包的处理过程中有效 */
typedef struct
{
  u32 sw_if_index;
  u8 af;
  u8 af_pad[3];
  u16 l4_src;
  u16 l4_dst;
  u8 proto;
  u8 has_l4;
  u8 has_addr;			/* 1 = src/dst 有效 */
  u8 _pad[2];
  /* 报文源/目的地址：IPv4 只用前 4 字节。
   *
   * 说明（缺陷修复）：
   *   告警结构 laguard_alert_t 里有 src/dst，但此前 pkt_ctx 没有这两个
   *   字段，laguard_alert_add() 又以 clib_memset 全零初始化，导致上报
   *   的告警地址恒为 0.0.0.0。这里补齐字段，并在节点里按实际 IP 头填充。 */
  u8 src[16];
  u8 dst[16];
} laguard_pkt_ctx_t;

/* ---------------- 各层接口 ---------------- */
laguard_snapshot_t *laguard_snapshot_clone (laguard_snapshot_t *s);
void laguard_snapshot_free (laguard_snapshot_t *s);
void laguard_snapshot_publish (laguard_main_t *lm, laguard_snapshot_t *s);

int laguard_cfg_attack_enable_disable (laguard_main_t *lm, u32 sw_if_index,
				       u8 attack, u8 enable);
int laguard_cfg_attack_set_action (laguard_main_t *lm, u32 sw_if_index,
				   u8 attack, u16 actions);
int laguard_cfg_interface_set (laguard_main_t *lm, u32 sw_if_index,
			       const u8 *enabled, const u16 *actions);
int laguard_cfg_attack_all (laguard_main_t *lm, u8 attack, u8 enable,
			    int set_action, u16 actions);
int laguard_cfg_set_global (laguard_main_t *lm, const laguard_global_cfg_t *g,
			    u32 flags, u8 port_op, u32 port,
			    const u32 *ports, u32 n_ports);
void laguard_cfg_init (laguard_main_t *lm);
void laguard_arc_sync (laguard_main_t *lm, u32 sw_if_index);

u32 laguard_attack_hit (vlib_main_t *vm, vlib_node_runtime_t *node, u32 *bi,
			laguard_pkt_ctx_t *c, laguard_attack_t attack,
			u16 actions);

/* 分片跟踪：命中时返回 attack id（>=0），否则返回 -1；hit 为输出参数 */
int laguard_frag_track (vlib_main_t *vm, laguard_per_thread_t *pt,
			laguard_group_key_t *key, u32 off, u32 len, int more,
			laguard_attack_t *hit);

/* 告警队列写入（数据面） */
void laguard_alert_add (vlib_main_t *vm, laguard_per_thread_t *pt,
			laguard_attack_t attack, laguard_pkt_ctx_t *c,
			u32 pkt_len);

/* 各节点的攻击名数组（show errors 之外的可观测） */
extern char **laguard_attack_names;

#endif /* __included_laguard_h__ */
