/*
 * SPDX-License-Identifier: Apache-2.0
 * scanguard.h - 扫描探测防护插件（scanguard）主头文件
 *
 * 对应设计：~/opencode/vpp-sdk/scanguard/01-方案设计.md（v1.4）
 *
 * 职责：
 *   - 定义 19 个检测点（S01–S19）、动作位、配置与统计结构；
 *   - 定义源表、pair 表、封禁表、目的速率表的数据结构；
 *   - 声明配置层 / 数据面 / CLI 之间共用的函数。
 *
 * 本期（P1）实现范围：
 *   S01–S12、S14、S19 为 P1 检测点；S13、S15–S18 为 P2，配置时返回
 *   VNET_API_ERROR_UNIMPLEMENTED。
 */
#ifndef __included_scanguard_h__
#define __included_scanguard_h__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vppinfra/hash.h>
#include <vppinfra/pool.h>
#include <vppinfra/lock.h>

/* ---------------- 检测点（与设计 §2 的 S01–S19 一一对应） ---------------- */
typedef enum
{
  SG_ATTACK_H_ADDR_TCP = 0,	/* S01 IP 横扫（TCP SYN） */
  SG_ATTACK_H_ADDR_UDP,		/* S02 IP 横扫（UDP） */
  SG_ATTACK_H_ADDR_ICMP,	/* S03 Ping sweep */
  SG_ATTACK_V_PORT_TCP,		/* S04 端口纵扫（TCP） */
  SG_ATTACK_V_PORT_UDP,		/* S05 端口纵扫（UDP） */
  SG_ATTACK_PROTO_SCAN,		/* S06 IP 协议扫描 */
  SG_ATTACK_TCP_NULL,		/* S07 NULL 扫描 */
  SG_ATTACK_TCP_FIN,		/* S08 FIN 扫描 */
  SG_ATTACK_TCP_XMAS,		/* S09 Xmas 扫描 */
  SG_ATTACK_TCP_SYNFIN,		/* S10 SYN+FIN 非法组合 */
  SG_ATTACK_TCP_SYNRST,		/* S11 SYN+RST 非法组合 */
  SG_ATTACK_TCP_MAIMON,		/* S12 Maimon 扫描 */
  SG_ATTACK_TCP_ACK_UNSOL,	/* S13 ACK 扫描（P2） */
  SG_ATTACK_TCP_BAD_HDR,	/* S14 TCP 头异常 */
  SG_ATTACK_HALFOPEN_RST,	/* S15 半开扫描（P2） */
  SG_ATTACK_CLOSED_FB,		/* S16 闭端口反馈（P2） */
  SG_ATTACK_SLOW_H_ADDR,	/* S17 慢速横扫（P2） */
  SG_ATTACK_SLOW_V_PORT,	/* S18 慢速纵扫（P2） */
  SG_ATTACK_SYN_FLOOD_DST,	/* S19 SYN 洪泛（只允许 ALERT/COPY） */
  SG_ATTACK_NONE,		/* 哨兵，不能作为配置值 */
} scanguard_attack_t;

#define SG_ATTACK_N SG_ATTACK_NONE

/* ---------------- 动作位（与设计 §6.1 一致） ---------------- */
#define SG_ACTION_NONE	      (0x00)
#define SG_ACTION_ALERT	      (0x01)	/* 告警，不改变去向 */
#define SG_ACTION_DROP	      (0x02)	/* 丢弃触发报文 */
#define SG_ACTION_BLOCK	      (0x04)	/* 丢弃 + 封禁源 */
#define SG_ACTION_LIMIT	      (0x08)	/* 源级令牌桶，超限丢弃 */
#define SG_ACTION_COPY_TO_CPU (0x10)	/* 放行 + 副本（P1 仅计数，见研制总结） */
#define SG_ACTION_ALL                                                         \
  (SG_ACTION_ALERT | SG_ACTION_DROP | SG_ACTION_BLOCK | SG_ACTION_LIMIT |     \
   SG_ACTION_COPY_TO_CPU)
#define SG_ACTION_DISPOSITION_MASK                                            \
  (SG_ACTION_DROP | SG_ACTION_BLOCK | SG_ACTION_LIMIT | SG_ACTION_COPY_TO_CPU)

/* 数据面去向（按优先级从低到高排列，用于同一报文多检测点命中时取最强者） */
typedef enum
{
  SG_DISP_PASS = 0,
  SG_DISP_COPY,
  SG_DISP_LIMIT,
  SG_DISP_DROP,
  SG_DISP_BLOCK,
} scanguard_disp_t;

/* 全局开关 enforce 三态（U6） */
#define SG_ENFORCE_OFF	 0
#define SG_ENFORCE_MANUAL 1
#define SG_ENFORCE_FULL	 2

/* hash_get_mem 返回值指针：本辅助函数返回值本身，未命中返回 0（值 = 池下标 + 1） */
static_always_inline uword
sg_hget (uword *h, const void *key)
{
  uword *p = hash_get_mem (h, key);
  return p ? p[0] : 0;
}

/* 检测点是否在 P1 实现 */
static_always_inline int
sg_attack_implemented (int attack)
{
  return !(attack == SG_ATTACK_TCP_ACK_UNSOL ||
	   attack == SG_ATTACK_HALFOPEN_RST || attack == SG_ATTACK_CLOSED_FB ||
	   attack == SG_ATTACK_SLOW_H_ADDR || attack == SG_ATTACK_SLOW_V_PORT);
}

/* 检测点是否允许 BLOCK（设计 §2：S14、S19 永不封禁） */
static_always_inline int
sg_attack_block_allowed (int attack)
{
  return !(attack == SG_ATTACK_TCP_BAD_HDR || attack == SG_ATTACK_SYN_FLOOD_DST);
}

/* 检测点是否允许 DROP/LIMIT（S19 只允许 ALERT 与 COPY） */
static_always_inline int
sg_attack_disposition_allowed (int attack, u8 actions)
{
  if (attack == SG_ATTACK_SYN_FLOOD_DST &&
      (actions & (SG_ACTION_DROP | SG_ACTION_BLOCK | SG_ACTION_LIMIT)))
    return 0;
  if (attack == SG_ATTACK_TCP_BAD_HDR && (actions & SG_ACTION_BLOCK))
    return 0;
  return 1;
}

/* 动作合法性：去向动作互斥，且只能包含已知位 */
static_always_inline int
sg_action_valid (u8 a)
{
  int n;

  if (a & ~SG_ACTION_ALL)
    return 0;
  n = !!(a & SG_ACTION_DROP) + !!(a & SG_ACTION_BLOCK) +
    !!(a & SG_ACTION_LIMIT) + !!(a & SG_ACTION_COPY_TO_CPU);
  return n <= 1;
}

/* ---------------- 配置结构（设计 §7.1） ---------------- */
typedef struct
{
  u8 enabled;
  u8 actions;			/* SG_ACTION_* */
  u32 threshold;		/* 去重集合容量或命中数 */
  u32 window_ms;		/* 窗口（ms） */
  u32 block_time_s;		/* BLOCK 时长（s） */
} scanguard_attack_cfg_t;

typedef struct
{
  u8 any_enabled;		/* 任一检测点使能则为 1，用于快路径零开销判断 */
  u8 arc_on;			/* 是否已挂接 ip4-unicast 特征弧 */
  u8 block_allowed;		/* 运维声明：入向源验证（uRPF strict） */
  u8 _pad;
  scanguard_attack_cfg_t cfg[SG_ATTACK_N];
} scanguard_if_cfg_t;

/* 计数槽位：每接口 SG_CTR_STRIDE 个，前 SG_ATTACK_N 个为检测点，最后一个为 MANUAL（人工封禁） */
#define SG_CTR_MANUAL SG_ATTACK_N
#define SG_CTR_STRIDE (SG_ATTACK_N + 1)

/* 计数（每接口 × 检测点）；数据面用原子加 */
typedef struct
{
  u64 hits;			/* 命中（探测类报文） */
  u64 blocked;			/* 被封禁表丢弃 */
  u64 dropped;			/* DROP/BLOCK 触发丢弃 */
  u64 limited;			/* LIMIT 超限丢弃 */
  u64 copied;			/* COPY 次数 */
  u64 alerted;			/* 告警（受限速后） */
  u64 alert_dropped;		/* 因限速未告警 */
} scanguard_counters_t;

/* 前缀表（白名单源、保护、排除目的、服务源）；设计 §7.3 */
typedef enum
{
  SG_KIND_WHITELIST_SRC = 0,
  SG_KIND_PROTECTED,
  SG_KIND_EXCLUDE_DST,
  SG_KIND_SERVICE_SRC,
  SG_KIND_N,
} scanguard_kind_t;

typedef struct
{
  u8 af;			/* 4 或 6 */
  u8 len;			/* 前缀长度 */
  u8 addr[16];		/* v4 使用前 4 字节 */
} scanguard_prefix_t;

/* ---------------- 数据面状态 ---------------- */

/* 地址键（源表、封禁表、目的速率表共用，20 字节，与设计 §4.5 的定长 key 对应） */
typedef struct
{
  u8 af;
  u8 pad[3];
  u8 addr[16];
} scanguard_key_t;

STATIC_ASSERT_SIZEOF (scanguard_key_t, 20);

/* 有界去重集合元素：精确地址（或端口、协议号）+ 最后出现时间（ms，绝对） */
typedef struct
{
  u8 key[16];
  f64 ts;
} scanguard_elt_t;

/* 源→目的 pair（S04/S05/S06 的端口与协议集合） */
typedef struct
{
  u8 af;
  u8 dst[16];
  scanguard_elt_t *tcp_ports;
  scanguard_elt_t *udp_ports;
  scanguard_elt_t *protos;
  f64 last_seen;
} scanguard_pair_t;

/* 源表项 */
typedef struct
{
  scanguard_key_t key;
  f64 last_seen;
  scanguard_elt_t *h_tcp;	/* S01：不同目的地址 */
  scanguard_elt_t *h_udp;	/* S02 */
  scanguard_elt_t *h_icmp;	/* S03 */
  scanguard_pair_t *pairs;	/* S04/S05/S06 */
  f64 *l1[SG_ATTACK_N];		/* 无状态检测点的命中时间戳（窗口内） */
  f64 tokens;			/* LIMIT 令牌桶 */
  f64 tb_ts;
} scanguard_src_t;

/* 封禁表项（设计 §6.2.1） */
typedef struct
{
  scanguard_key_t key;
  u32 attack;			/* 首次触发的检测点；MANUAL 时为 SG_ATTACK_NONE */
  u32 sw_if_index;
  f64 expire;			/* 0 表示永久（仅人工） */
  u8 manual;
  u8 _pad[3];
  u64 blocked;
} scanguard_block_t;

/* 目的速率表项（S19），1 秒窗口的两个桶 */
typedef struct
{
  f64 win_start;
  u32 cur;
  u32 prev;
} scanguard_dst_t;

/* 告警事件记录（M1b）：数据面写入环形队列，process 节点在主线程转为 scanguard_alert 事件。
 * action 为数据面去向 SG_DISP_*（投递时映射为 API 的 action_taken）。 */
#define SG_ALERT_RING 1024
typedef struct
{
  u32 sw_if_index;
  u8 attack;
  u8 action;			/* scanguard_disp_t */
  u8 af;
  u8 proto;
  u16 dport;
  u8 src[16];
  u8 dst[16];
  u32 count;			/* 该检测点在该接口的累计命中数（截断到 u32） */
  f64 ts;			/* vlib_time_now 秒 */
} scanguard_alert_ev_t;

/* 每 worker 不需要单独结构：数据面共享结构由 scanguard_main.lock 保护 */
typedef struct
{
  vlib_main_t *vlib_main;

  /* 配置（写在主线程 barrier 内，数据面只读） */
  scanguard_if_cfg_t *ifcfg;	/* vec[sw_if_index] */
  scanguard_counters_t *ctrs;	/* vec[sw_if_index * SG_ATTACK_N + attack] */
  scanguard_prefix_t *prefixes[SG_KIND_N];
  u8 enforce;
  u32 limit_pps;
  u32 alert_rate_per_s;
  u32 max_blocks;
  u8 cli_allow_set;
  u16 msg_id_base;		/* binary API 消息 ID 基址（scanguard_api.c 挂接） */

  /* 运行时状态（由 lock 保护） */
  clib_spinlock_t lock;
  scanguard_src_t *srcs;	/* pool */
  uword *src_hash;		/* key -> index+1 */
  scanguard_block_t *blocks;	/* pool */
  uword *block_hash;		/* key -> index+1 */
  scanguard_dst_t *dsts;	/* pool */
  uword *dst_hash;		/* key -> index+1 */
  u32 n_blocks_auto;		/* 当前自动封禁项数（用于 max_blocks） */

  /* 告警限速窗口 */
  f64 alert_window_start;
  u32 alert_sent;

  /* 告警事件（M1b）：环形队列由 lock 保护；订阅者在主线程维护 */
  scanguard_alert_ev_t alert_ring[SG_ALERT_RING];
  u32 alert_ring_head;
  u32 alert_ring_tail;
  u64 alert_ring_full;
  u32 *alert_clients;		/* 订阅 scanguard_alert 的 client_index 列表 */
  u64 alert_delivered;		/* 已投递的事件消息数（每个订阅者计一次） */
  u64 alert_no_subscriber;	/* 无订阅者时丢弃的告警数 */

  /* 统计：表满等全局计数 */
  u64 src_table_full;
  u64 pair_overflow;
  u64 block_table_full;
  u64 alert_global_dropped;
} scanguard_main_t;

extern scanguard_main_t scanguard_main;

/* 数据面 / 配置 / CLI 之间的接口 */
const char *scanguard_attack_name (int attack);
int scanguard_attack_from_name (const char *name, u32 *attack);
int scanguard_actions_parse (const char *s, u8 *actions);
int scanguard_urpf_strict_enabled (u32 sw_if_index);
int scanguard_prefix_match (scanguard_kind_t kind, u8 af, const u8 *addr);

int scanguard_cfg_ensure_if (vlib_main_t *vm, u32 sw_if_index);
void scanguard_cfg_arc_sync (vlib_main_t *vm, u32 sw_if_index);
void scanguard_cfg_arc_sync_all (vlib_main_t *vm);
void scanguard_cfg_barrier_begin (vlib_main_t *vm);
void scanguard_cfg_barrier_end (vlib_main_t *vm);

int scanguard_block_add_auto (u8 af, const u8 *addr, u32 attack,
			      u32 sw_if_index, f64 now, u32 block_time_s);
void scanguard_block_add_manual (u8 af, const u8 *addr, u32 timeout_s,
				 u8 permanent, f64 now);
int scanguard_block_del (u8 af, const u8 *addr);
void scanguard_block_clear (void);


/* ---------------- 插件私有 retval（07 §4.3；取值区间 -1100..-1199，需全树核对无占用） ---------------- */
#define SG_RV_NOT_PERMITTED (-1100)	/* uRPF strict 未启用导致 block_allowed 被拒，或 BLOCK 无 block_allowed */

/* ---------------- 配置下发（CLI 与 API 共用，见 scanguard_cfg.c） ---------------- */
int scanguard_cfg_attack_set (vlib_main_t *vm, u32 sw, u32 attack,
			      const scanguard_attack_cfg_t *in);
int scanguard_cfg_attack_get (u32 sw, u32 attack, scanguard_attack_cfg_t *out);
int scanguard_cfg_if_block_allowed (vlib_main_t *vm, u32 sw, u8 on);
int scanguard_cfg_if_get (u32 sw, u8 *block_allowed);
int scanguard_cfg_global (vlib_main_t *vm, u8 enforce, u32 limit_pps,
			  u32 alert_rate, u32 max_blocks);
int scanguard_cfg_block_add (vlib_main_t *vm, u8 af, const u8 *addr,
			     u32 timeout_s, u8 permanent);
int scanguard_cfg_block_del (vlib_main_t *vm, u8 af, const u8 *addr);
int scanguard_cfg_block_clear (vlib_main_t *vm);
int scanguard_cfg_prefix (vlib_main_t *vm, u8 is_add, u8 kind, u8 af, u8 len,
			  const u8 *addr);
void scanguard_alert_drain (vlib_main_t *vm);
void sg_prefix_change_cfg (scanguard_kind_t k, const scanguard_prefix_t *np,
			   int add);

#endif /* __included_scanguard_h__ */
