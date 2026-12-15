/*
 * SPDX-License-Identifier: Apache-2.0
 * sgcore.h - 统一源策略插件（P1）共享定义。
 *
 * 设计依据：opencode/vpp-sdk/sgcore/01-方案设计.md（v0.5）。
 * 并发约定：
 *   - 名单与配置只在主线程写（API、sgcore-proc），经同一控制面函数；
 *   - worker 只读 allow（mtrie）、block、verdict 与配置字；
 *   - 对 worker 写入的唯一途径是请求环（sgcore_request_push）。
 */
#ifndef included_sgcore_h
#define included_sgcore_h

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/buffer.h>
#include <vnet/ip/ip4.h>
#include <vnet/ip/ip4_mtrie.h>
#include <vnet/feature/feature.h>

/* 缓冲区标记别名（01 §5.2）。 */
#define SG_BUF_ALLOW VNET_BUFFER_F_AVAIL1
#define SG_BUF_DETECTED VNET_BUFFER_F_AVAIL2

/* 全局配置字（01 §5.4）：bit0 auto_mitigation，bit1 auto_block，
 * bit2 gate URPF_STRICT，bit3 gate SYN_COMPLETE（P1 不可置位），
 * bit32–63 版本号。 */
#define SG_CFG_AUTO_MITIGATION (1ull << 0)
#define SG_CFG_AUTO_BLOCK (1ull << 1)
#define SG_CFG_GATE_URPF_STRICT (1ull << 2)
#define SG_CFG_GATE_SYN_COMPLETE (1ull << 3)
#define SG_CFG_GATE_MASK (SG_CFG_GATE_URPF_STRICT | SG_CFG_GATE_SYN_COMPLETE)
#define SG_CFG_VERSION_SHIFT 32
#define SG_CFG_DEFAULT SG_CFG_AUTO_MITIGATION /* auto_mitigation=1，其余 0 */

#define SG_ALLOW_MAX 4096
#define SG_PROTECT_MAX 4096
#define SG_BLOCK_SLOTS 16384
#define SG_VERDICT_SLOTS 131072
#define SG_VERDICT_CAP_DEFAULT 16384
#define SG_VERDICT_CAP_MAX 65536
#define SG_REQ_RING 8192
#define SG_REASON_MAX 63
#define SG_VERSION 1
#define SG_AUDIT_RETAIN_DEFAULT 1000	/* C-20：审计保留条数，SDK 初始化可配置（1–10000） */
#define SG_AUDIT_RETAIN_MAX 10000
#define SG_VERDICT_HYST_DEFAULT 10	/* C-21：恢复迟滞百分比，SDK 初始化可配置（1–50） */
#define SG_VERDICT_HYST_MAX 50

/* 攻击类别（与 scanguard 一致：0 ip-sweep，1 port-scan）。 */
#define SG_ATTACK_ANY 0xff

/* 请求环条目类型 */
typedef enum
{
  SG_REQ_BLOCK = 1,
  SG_REQ_VERDICT = 2,
} sg_req_type_t;

typedef struct
{
  u8 type;
  u8 attack;
  u32 sw_if_index;
  u32 src;	/* 网络序 */
  u32 dst;	/* 网络序；ip-sweep 为 0 */
  u32 block_min;	/* BLOCK_REQ：老化分钟，0 为永久 */
  u32 now_s;
} sg_req_t;

typedef struct
{
  sg_req_t slot[SG_REQ_RING];
  u32 head; /* 生产者（worker）写，__atomic 访问 */
  u32 tail; /* 消费者（主线程）写，__atomic 访问 */
  u64 dropped;
  u64 pushed;
} sg_ring_t;

/* 控制副本的前缀条目（allow、protect）。adj = 数组下标 + 1。 */
typedef struct
{
  u8 used;
  u8 len;
  u8 dying;	/* 批量删除中：待删除 */
  u8 dying_gone;	/* 已从 mtrie 删除（cover 计算排除） */
  u32 addr;	/* 主机序，已掩码 */
  u32 expire_s;	/* 绝对秒，0 为永久 */
  char reason[SG_REASON_MAX + 1];
} sg_pfx_t;

/* 块表冷数据（SDK-4）：控制副本，只在主线程读写。按地址（网络序）索引，线性查找。 */
typedef struct
{
  u8 used;
  u8 origin;	/* SG_ORIGIN_* */
  u8 owner;	/* SG_OWNER_*（首次写入者） */
  u8 attack;	/* SG_ATTACK_ANY 表示不适用 */
  u32 addr;	/* 网络序，与块表一致 */
  u32 count;	/* 累计写入次数 */
  char reason[SG_REASON_MAX + 1];	/* 最近一次写入的原因 */
} sg_bmeta_t;

#define SG_ORIGIN_MANUAL 0
#define SG_ORIGIN_AUTO 1
#define SG_OWNER_MANUAL 0
#define SG_OWNER_SCANGUARD 1
#define SG_CLEAR_MANUAL 0
#define SG_CLEAR_AUTO 1
#define SG_CLEAR_ALL 2

#define SG_WAIT_SAFE() vlib_worker_wait_one_loop ()
#include "sgcore_tables.h"

typedef struct
{
  u64 cfg;	/* 配置字（原子读写，见 SG_CFG_*） */
  u32 now_s;	/* sgcore-proc 每 1 ms 更新，供节点使用 */
  u32 clock_offset_s;	/* 测试钩子：时钟前移秒数（SGCORE_TEST_HOOKS），默认 0 */

  /* 数据面结构 */
  ip4_mtrie_16_t *allow_mtrie;
  u8 urpf_ok[256];	/* 按 sw_if_index 下标（P1 上限 256 个接口） */
  u8 block_deny[256];	/* P-3：按接口的最近一次 BLOCK 拒绝原因（0 为无；SG_SUSP_* 数值） */
/* BLOCK 拒绝原因码（与 scanguard 的 SG_SUSP_* 及 SDK 挂起原因数值一致）。 */
#define SG_DENY_GATE 3
#define SG_DENY_URPF 4
#define SG_DENY_POLICY 5
#define SG_DENY_TABLE 6

  /* 控制副本（主线程） */
  sg_pfx_t allow[SG_ALLOW_MAX];
  u32 n_allow;
  sg_pfx_t protect[SG_PROTECT_MAX];
  u32 n_protect;

  /* 表（sgcore_tables.h） */
  sg_blk_t block;
  sg_vt_t verdict;
  u32 verdict_cap;
  u32 audit_retain;	/* C-20 */
  u32 verdict_hyst_pct;	/* C-21 */

  /* 请求环：每线程一个 */
  sg_ring_t *rings;

  /* 控制面重入保护 */
  u8 txn_active;

  /* 计数（主线程写，API 读） */
  u64 req_dropped;
  u64 txn_reentry;
  u64 gate_denied;
  u64 urpf_denied;
  u64 policy_skip;
  u64 table_full;
  u64 verdict_drop_rejected;
  u8 verdict_full;	/* VERDICT_FULL 状态（迟滞） */

  /* 插件符号：urpf_get_mode（VPP 本地补丁，见 sgcore/01 §7.4） */
  void *urpf_get_mode_fn;

  /* 块表冷数据（SDK-4），容量与块表负载上限一致 */
  sg_bmeta_t bmeta[SG_BLOCK_SLOTS / 2];

  /* 同步状态（SDK sync_status）：proc 最近一次 tick 与最近一次 uRPF 轮询（秒） */
  f64 last_tick;
  f64 urpf_poll_at;

  /* 进程与 API */
  vlib_main_t *vlib_main;
  u32 *alert_clients;
  u32 msg_id_base;
} sgcore_main_t;

extern sgcore_main_t sgcore_main;

/* 节点错误计数（node 与 proc 共用） */
#define foreach_sgcore_error                                                  \
  _ (ALLOW, "allow hits")                                                     \
  _ (BLOCKED, "block hits (source blocked)")

typedef enum
{
#define _(sym, str) SGCORE_ERROR_##sym,
  foreach_sgcore_error
#undef _
    SGCORE_N_ERROR,
} sgcore_error_t;

/* 控制面（sgcore_policy.c） */
int sg_txn_enter (void);
void sg_txn_leave (void);
int sg_reason_ok (const char *r);
u64 sg_cfg_get (void);
int sg_auto_mitigation_set (u8 on, const char *reason);
int sg_block_policy_set (u8 auto_block, u8 gate_mask, const char *reason);
int sg_global_set (u32 verdict_cap, const char *reason);
int sg_retention_set (u32 audit_retain, u32 hyst_pct, const char *reason);
int sg_allow_add (u32 addr, u8 len, u32 expire_min, const char *reason);
int sg_allow_del (u32 addr, u8 len, const char *reason);
int sg_protect_add (u32 addr, u8 len, const char *reason);
int sg_protect_del (u32 addr, u8 len, const char *reason);
int sg_block_add (u32 addr, u32 expire_min, const char *reason);
int sg_block_del (u32 addr, const char *reason);
int sg_verdict_clear_range (u8 all, u32 sw_if_index, u8 attack, u32 src,
			    const char *reason);
int sg_expire_sweep (u32 now_s);
int sg_allow_clear (const char *reason);
int sg_protect_clear (const char *reason);
int sg_block_clear (u8 scope, const char *reason);
u64 sg_node_error_sum (u32 err);
void sg_urpf_poll (void);
void sg_drain_rings (vlib_main_t *vm);
int sg_policy_init (vlib_main_t *vm);
int sg_rings_alloc (void);
int sg_policy_covers (u32 addr);

/* 请求环（worker 生产，主线程消费） */
int sgcore_request_push (sg_req_t *req);
u64 sgcore_req_pushed (void);
u64 sgcore_req_dropped (void);

#ifdef SGCORE_TEST_HOOKS
/* 测试：worker 线程解析 UDP 9999 报文提交请求（sgcore_test.c）。 */
void sgcore_test_producer (vlib_buffer_t *b, u32 sw_if_index, const ip4_header_t *ip);
#endif

/* 节点（sgcore_node.c）：检查 allow 与 block。 */
extern vlib_node_registration_t sgcore_policy_ip4_node;

#endif /* included_sgcore_h */
