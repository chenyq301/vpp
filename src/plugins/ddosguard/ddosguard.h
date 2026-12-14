/* SPDX-License-Identifier: Apache-2.0
 * ddosguard.h - 抗 DoS/DDoS 插件公共定义
 *
 * 设计要点：
 *   - 检测点 D01..D09（本期），D10/D11 保留枚举；
 *   - 去向动作互斥：DROP / BLOCK / LIMIT / COPY_TO_CPU 至多一个；
 *   - 快路径只写 per-worker 数据，聚合/规则发布在 process 节点；
 *   - 配置快照原子发布，旧快照由 process 在 barrier 内回收。
 */
#ifndef __DDOSGUARD_H__
#define __DDOSGUARD_H__

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vppinfra/bihash_24_8.h>
#include <vppinfra/bihash_40_8.h>

/* ---------------- 检测点 ---------------- */
typedef enum ddosguard_attack_t_
{
  DDOSGUARD_ATTACK_SYN_FLOOD_DST = 0,		/* D01 */
  DDOSGUARD_ATTACK_UDP_FLOOD_DST = 1,		/* D02 */
  DDOSGUARD_ATTACK_ICMP_FLOOD_DST = 2,		/* D03 */
  DDOSGUARD_ATTACK_TCP_FLAGS_FLOOD_DST = 3,	/* D04 */
  DDOSGUARD_ATTACK_AMPLIFY_RESP_FLOOD = 4,	/* D05 */
  DDOSGUARD_ATTACK_SRC_FLOOD = 5,		/* D06 */
  DDOSGUARD_ATTACK_CONN_RATE_SRC = 6,		/* D07 */
  DDOSGUARD_ATTACK_UDP_PORT_FLOOD_DST = 7,	/* D08 */
  DDOSGUARD_ATTACK_MIXED_FLOOD_DST = 8,		/* D09 */
  DDOSGUARD_ATTACK_FRAG_FLOOD_DST = 9,		/* D10，P2 */
  DDOSGUARD_ATTACK_IP_PROTO_FLOOD_DST = 10,	/* D11，P2 */
  DDOSGUARD_ATTACK_NONE = 11,
} ddosguard_attack_t;

#define DDOSGUARD_N_ATTACKS DDOSGUARD_ATTACK_NONE

/* ---------------- 动作位 ---------------- */
#define DDOSGUARD_ACTION_NONE		 (0)
#define DDOSGUARD_ACTION_ALERT		 (1 << 0)
#define DDOSGUARD_ACTION_DROP		 (1 << 1)
#define DDOSGUARD_ACTION_BLOCK		 (1 << 2)
#define DDOSGUARD_ACTION_LIMIT		 (1 << 3)
#define DDOSGUARD_ACTION_COPY_TO_CPU	 (1 << 4)
#define DDOSGUARD_ACTION_ALL		 (0x1f)

/* 去向互斥：DROP/BLOCK/LIMIT/COPY 至多一个 */
#define DDOSGUARD_ACTION_DISPOSITION					\
  (DDOSGUARD_ACTION_DROP | DDOSGUARD_ACTION_BLOCK |			\
   DDOSGUARD_ACTION_LIMIT | DDOSGUARD_ACTION_COPY_TO_CPU)

static_always_inline int
ddosguard_action_classify (u8 actions)
{
  int n = !!(actions & DDOSGUARD_ACTION_DROP) +
    !!(actions & DDOSGUARD_ACTION_BLOCK) +
    !!(actions & DDOSGUARD_ACTION_LIMIT) +
    !!(actions & DDOSGUARD_ACTION_COPY_TO_CPU);
  if (actions & ~DDOSGUARD_ACTION_ALL)
    return -1;
  return n > 1 ? -1 : 0;
}

/* enforce 三态 */
#define DDOSGUARD_ENFORCE_OFF	 0
#define DDOSGUARD_ENFORCE_MANUAL 1
#define DDOSGUARD_ENFORCE_FULL	 2

/* 前缀类别 */
#define DDOSGUARD_KIND_WHITELIST_SRC 0
#define DDOSGUARD_KIND_PROTECTED_SRC 1
#define DDOSGUARD_KIND_EXCLUDE_DST   2
#define DDOSGUARD_KIND_SERVICE_SRC   3
#define DDOSGUARD_KIND_N	     4

/* ---------------- key ---------------- */
/* 源/ victim / 前缀通用 key（24B） */
typedef struct
{
  u32 fib_index;
  u8 af;			/* 4 或 6 */
  u8 plen;			/* 32 / 64 / 128 */
  u8 pad[2];
  u8 addr[16];			/* v4 用前 4 字节 */
} ddosguard_key_t;

/* 规则 key（40B）：victim + src(src=0 表示通配) + 协议/目的端口 */
typedef struct
{
  u32 fib_index;
  u8 victim[16];
  u8 src[16];			/* 全 0 = 通配 */
  u8 proto;
  u8 af;
  u16 dport;			/* 网络序；0 表示不限 */
} ddosguard_rule_key_t;

STATIC_ASSERT_SIZEOF (ddosguard_key_t, 24);
STATIC_ASSERT_SIZEOF (ddosguard_rule_key_t, 40);

/* ---------------- 配置与表项 ---------------- */
typedef struct
{
  u8 enabled;
  u8 actions;
  u16 pad;
  u32 threshold_pps;
  u32 window_ms;
  u32 block_time_s;
} ddosguard_attack_cfg_t;

typedef struct
{
  u32 gen;
  u8 enabled[DDOSGUARD_N_ATTACKS];
  ddosguard_attack_cfg_t cfg[DDOSGUARD_N_ATTACKS];
  u8 if_enabled[256];		/* 按 sw_if_index，简单定长 */
  u8 if_block_allowed[256];
  u8 enforce;
  u32 alert_rate_per_s;
  u32 max_blocks;
  u32 limit_pps_src;
  u32 limit_pps_victim;
  u32 rule_ttl_s;
  u32 copy_pps;
  u32 amplify_ports[16];
  u32 n_amplify_ports;
} ddosguard_snapshot_t;

typedef struct
{
  ddosguard_rule_key_t key;
  u8 attack;
  u8 actions;
  u16 pad;
  u32 expire_s;
  u64 packets;
  u64 bytes;
  u64 tokens;			/* LIMIT 用：process 补充，快路径原子扣减 */
} ddosguard_rule_t;

typedef struct
{
  ddosguard_key_t key;
  u32 attack_id;		/* 0xFE = MANUAL */
  u32 sw_if_index;
  u32 first_seen_s;
  u32 expire_s;		/* 0 = 永久（人工） */
  u8 manual;
  u8 pad[3];
  u64 blocked;
} ddosguard_block_t;

typedef struct
{
  ddosguard_key_t key;
  u32 fib_index;
  u8 af;
  u8 plen;
  u16 pad;
  u32 threshold_override[DDOSGUARD_N_ATTACKS];
} ddosguard_victim_t;

typedef struct
{
  ddosguard_key_t key;
  u8 kind;
  u8 pad[3];
} ddosguard_prefix_t;

/* ---------------- 每 worker 数据 ---------------- */
#define DDOSGUARD_SKETCH_ROWS	 4
#define DDOSGUARD_SKETCH_COLS	 1024
#define DDOSGUARD_SKETCH_BUCKETS 10
#define DDOSGUARD_SKETCH_ELEMS \
  (DDOSGUARD_SKETCH_ROWS * DDOSGUARD_SKETCH_COLS * DDOSGUARD_SKETCH_BUCKETS)
#define DDOSGUARD_SKETCH_IDX(r, col, b) \
  (((u32) (r) * DDOSGUARD_SKETCH_COLS + (col)) * DDOSGUARD_SKETCH_BUCKETS + (b))
#define DDOSGUARD_SKETCH_MAX 0xffffffffu
#define DDOSGUARD_MARK_MAGIC 0x44444755u	/* "DDGU"：给 scanguard 的跳过标记 */

/* 把 victim hash 与检测点 ID 混合，使各检测点拥有独立的 sketch 空间 */
static_always_inline u64
ddosguard_mix_hash (u64 h, u8 attack)
{
  h ^= (u64) attack + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
  h ^= h >> 33;
  h *= 0xff51afd7ed558ccdULL;
  h ^= h >> 33;
  return h;
}

typedef struct
{
  /* 单缓冲 + 10 个时间桶：worker 写当前桶，process 读上一桶，互不覆盖。
   * 不再做双缓冲翻转/清零，消除与 worker 旧 frame 的数据竞争。 */
  u32 *victim;
  u32 *src;
  u64 sketch_saturated;
  u64 errors;
  /* 每 worker 独立计数，控制面聚合，避免全局非原子写 */
  u64 hits[DDOSGUARD_N_ATTACKS];
  u64 dropped[DDOSGUARD_N_ATTACKS];
  u64 limited[DDOSGUARD_N_ATTACKS];
  u64 blocked[DDOSGUARD_N_ATTACKS];
  u64 alerted[DDOSGUARD_N_ATTACKS];
} ddosguard_per_thread_t;

typedef struct
{
  u8 *alerts;			/* clib_fifo of ddosguard_alert_msg_t */
} ddosguard_alert_per_thread_t;

typedef struct ddosguard_alert_msg_t_
{
  u32 sw_if_index;
  u8 attack;
  u8 actions;
  u8 proto;
  u8 _pad;
  u32 fib_index;
  u8 victim[16];
  u8 src[16];
  u32 rate_pps;
  u64 ts_ms;
} ddosguard_alert_msg_t;

/* 采样环记录：process 从它提取精确 src / proto / dport */
typedef struct
{
  u32 sw_if_index;
  u32 fib_index;
  u8 af;
  u8 proto;
  u16 dport;
  u8 victim[16];
  u8 src[16];
} ddosguard_sample_t;

/* ---------------- 主结构 ---------------- */
typedef struct
{
  vlib_main_t *vlib_main;
  ddosguard_snapshot_t *cur;
  ddosguard_snapshot_t **to_free;
  clib_spinlock_t cfg_lock;
  u32 gen;

  clib_bihash_24_8_t victim_by_key;
  clib_bihash_24_8_t block_by_key;
  clib_bihash_40_8_t rule_by_key;
  clib_bihash_24_8_t prefix_by_key;

  ddosguard_victim_t *victim_pool;
  ddosguard_block_t *block_pool;
  ddosguard_rule_t *rule_pool;
  ddosguard_prefix_t *prefix_pool;

  ddosguard_per_thread_t *per_thread;
  ddosguard_alert_per_thread_t *alert_pt;
  ddosguard_sample_t **sample_rings;

  u64 alert_dropped;		/* 控制面写，原子访问 */
  u64 rule_full;
  u64 block_full;
  u64 rule_installed;

  u32 msg_id_base;
  u32 client_index_want;		/* 订阅告警的客户端（单客户端简化） */
  u32 want_alert;
  u32 punt_reason_copy;
  u32 epoch_s;			/* 上一个epoch的整秒，仅秒变化时翻转缓冲 */
  u8 bucket;			/* 当前 1s 桶号，process 每秒推进 */

  f64 last_detect;
  f64 last_expire;
} ddosguard_main_t;

extern ddosguard_main_t ddosguard_main;

/* ---------------- 节点 next ---------------- */
typedef enum
{
  DDOSGUARD_NEXT_NORMAL = 0,
  DDOSGUARD_NEXT_DROP = 1,
  DDOSGUARD_NEXT_PUNT = 2,
  DDOSGUARD_NEXT_N_NEXT,
} ddosguard_next_t;

typedef struct
{
  u8 attack;
  u8 actions;
  u8 af;
  u8 proto;
  u32 victim[4];
  u32 src[4];
} ddosguard_trace_t;

/* ---------------- API 辅助 ---------------- */
int ddosguard_cfg_if_set (u32 sw_if_index, u8 enabled, u8 block_allowed);
int ddosguard_cfg_attack_set (u8 attack, const ddosguard_attack_cfg_t *cfg);
int ddosguard_cfg_global_set (const ddosguard_snapshot_t *g);
int ddosguard_cfg_victim_add (const ddosguard_key_t *key,
			      const u32 *overrides);
int ddosguard_cfg_victim_del (const ddosguard_key_t *key);
int ddosguard_cfg_prefix_add (const ddosguard_key_t *key, u8 kind);
int ddosguard_cfg_prefix_del (const ddosguard_key_t *key, u8 kind);
int ddosguard_cfg_block_add (const ddosguard_key_t *key, u32 timeout_s,
			     u8 manual, u32 attack_id);
int ddosguard_cfg_block_del (const ddosguard_key_t *key);
ddosguard_snapshot_t *ddosguard_snapshot_clone (ddosguard_snapshot_t *old);
void ddosguard_snapshot_free (ddosguard_snapshot_t *s);
int ddosguard_rule_add (const ddosguard_rule_key_t *key, u8 attack, u8 actions,
			u32 ttl_s);
void ddosguard_rule_del (u32 pool_index);
int ddosguard_prefix_match (const ddosguard_key_t *key, u8 kind);

/* 由 API handler 调用，把 IPv6 地址写入 key */
void ddosguard_key_set (ddosguard_key_t *k, u32 fib, u8 af, u8 plen,
			const u8 *addr);
u8 *format_ddosguard_key (u8 *s, va_list *args);
u8 *format_ddosguard_attack (u8 *s, va_list *args);
u8 *format_ddosguard_action (u8 *s, va_list *args);

/* 控制面聚合：从各 worker 的 per-thread 计数求和 */
u64 ddosguard_stat_sum (u32 kind, u8 attack);
#define DDOSGUARD_STAT_HITS     0
#define DDOSGUARD_STAT_DROPPED  1
#define DDOSGUARD_STAT_LIMITED  2
#define DDOSGUARD_STAT_BLOCKED  3
#define DDOSGUARD_STAT_ALERTED  4
#define DDOSGUARD_STAT_SAT      5

/* 命令行初始化 */
void ddosguard_cli_init (vlib_main_t *vm);

#endif /* __DDOSGUARD_H__ */
