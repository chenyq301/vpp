/*
 * Copyright (c) 2026
 * SPDX-License-Identifier: Apache-2.0
 *
 * punt_policy.h - punt_policy（CPU 协议栈保护：l2-punt 上送按协议 reason 限速+告警）
 *
 * 设计要点（详见 ~/opencode/lldp/01-punt-policy-policy独立模块方案设计.md）：
 *   - reason = 协议分类（0..6 与 l2-punt class 对齐，7 预留）；
 *   - 每个 reason 策略可配 pps/burst/color/priority/over_limit/alert_enable/
 *     alert_pps/drop_pps/color_enable；
 *   - 超过 pps 的 l2-punt 报文：drop（COPY 丢副本原帧转发；REDIRECT 丢原帧不回弧），
 *     并在 process 节点按 alert_pps 限频发 punt_policy_alert 告警事件
 *     （携带告警原因 alert_reason + 协议名 reason_name）；
 *   - 配置写入在主线程（API/CLI），以快照原子发布（gen 双缓冲），旧快照由
 *     process 节点在 worker barrier 后回收（对齐 ddosguard 做法）。
 */
#ifndef __included_punt_policy_h__
#define __included_punt_policy_h__

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <sys/un.h>
#include <stdint.h>

#include <punt-policy/punt_policy.api_enum.h>
#include <punt-policy/punt_policy.api_types.h>

/* ---------------- reason（协议分类，u16） ---------------- */
/* 0..6 知名协议、7 reserved、8..64 预留（未来知名协议）、65..320 自定义 */
#define PUNT_POLICY_MAX_REASON 321
/* 7=FWD_CPU、8=IP_EXCEPTION（IP 路由 CPU nexthop 上送，见 punt_policy_cfg.c） */
#define PUNT_POLICY_REASON_FWD_CPU 7
#define PUNT_POLICY_REASON_IP_EXCEPTION 8
#define PUNT_POLICY_REASON_NONE 9
#define PUNT_POLICY_REASON_CUSTOM_BASE 65
#define PUNT_POLICY_REASON_CUSTOM_COUNT 256
#define PUNT_POLICY_REASON_CUSTOM_END (PUNT_POLICY_REASON_CUSTOM_BASE + PUNT_POLICY_REASON_CUSTOM_COUNT)

/* ---------------- 颜色 ---------------- */
#define PUNT_POLICY_COLOR_NONE 0
#define PUNT_POLICY_COLOR_GREEN 1
#define PUNT_POLICY_COLOR_YELLOW 2
#define PUNT_POLICY_COLOR_RED 3
#define PUNT_POLICY_COLOR_MAX 4

/* ---------------- 优先级（0 最高） ---------------- */
#define PUNT_POLICY_PRIO_MIN 0
#define PUNT_POLICY_PRIO_MAX 7

/* ---------------- 超限动作（本期固定 DROP，字段保留） ---------------- */
#define PUNT_POLICY_OVER_DROP 0
#define PUNT_POLICY_OVER_FWD 1

/* ---------------- 告警原因 ---------------- */
#define PUNT_POLICY_ALERT_RATE_EXCEEDED 1
#define PUNT_POLICY_ALERT_BURST_EXCEEDED 2
#define PUNT_POLICY_ALERT_COLOR_RED 3

/* ---------------- 配置更新掩码 ---------------- */
#define PUNT_POLICY_F_PPS (1u << 0)
#define PUNT_POLICY_F_BURST (1u << 1)
#define PUNT_POLICY_F_COLOR (1u << 2)
#define PUNT_POLICY_F_PRIORITY (1u << 3)
#define PUNT_POLICY_F_OVER_LIMIT (1u << 4)
#define PUNT_POLICY_F_ALERT (1u << 5)
#define PUNT_POLICY_F_ALERT_PPS (1u << 6)
#define PUNT_POLICY_F_DROP_PPS (1u << 7)
#define PUNT_POLICY_F_COLOR_EN (1u << 8)
#define PUNT_POLICY_F_ALL 0x1ffu

/* 告警限频默认值（alert_pps=0 时使用）。 */
#define PUNT_POLICY_DEFAULT_ALERT_PPS 10

/* 协议名（reason_name，告警事件与 CLI 使用）。 */
extern const char *punt_policy_reason_names[PUNT_POLICY_MAX_REASON];
const char *punt_policy_reason_name (u16 reason);
const char *punt_policy_color_name_str (u8 color);
const char *punt_policy_alert_reason_name_str (u8 alert_reason);

/* ---------------- 每 reason 策略快照 ---------------- */
typedef struct
{
  u32 pps;			/* 允许上送速率（包/秒）；0=不限速 */
  u32 burst;			/* 令牌桶深度（包）；0=取 pps */
  u8 color;			/* 该 reason 报文颜色标记 */
  u8 priority;			/* 0..7，越小越优先 */
  u8 over_limit;		/* 本期固定 DROP */
  u8 alert_enable;		/* 1=超限发告警 */
  u8 color_enable;		/* 1=按颜色分桶限速 */
  u8 _pad[3];
  u32 alert_pps;		/* 告警限频（条/秒）；0=默认 10 */
  u32 drop_pps;			/* 预留 */
} punt_policy_reason_cfg_t;

typedef struct
{
  u32 gen;
  u8 enabled;			/* 插件总开关 */
  u8 alert_enable;		/* 告警总开关 */
  u8 _pad[2];
  u32 global_pps;		/* 0=关闭总出口限速 */
  u32 global_burst;
  punt_policy_reason_cfg_t reason[PUNT_POLICY_MAX_REASON];
} punt_policy_snapshot_t;

/* ---------------- 令牌桶（每 worker 每 reason 每颜色 1 个） ---------------- */
#define PUNT_POLICY_N_THREADS_MAX 64

typedef struct
{
  f64 tokens;
  f64 last_update;		/* clib_time_now（秒） */
  u64 passed;
  u64 dropped;
  u64 alerted;
} punt_policy_bucket_t;

/* 令牌桶纯逻辑（punt_policy_rate.c，可单测）：返回 1=放行，0=超限。 */
int punt_policy_rate_allow (punt_policy_bucket_t * b, u32 pps, u32 burst,
			    f64 now);

/* ---------------- 每 worker 统计（缓存行对齐） ---------------- */
typedef struct
{
  u64 passed;
  u64 limited;
  u64 dropped;
  u64 alerted;
} __attribute__ ((aligned (CLIB_CACHE_LINE_BYTES))) punt_policy_stat_t;

/* 告警待发标记（数据面置位，process 节点消费并限频发送）。 */
typedef struct
{
  u8 pending;			/* 本周期有超限 */
  u8 _pad[3];
  u32 last_sw_if_index;		/* 最近一次超限的接口 */
  u32 last_color;
  u32 last_priority;
  f64 first_exceed_time;	/* 连续超限起始时间（秒） */
  f64 last_exceed_time;
  u64 observed_pkts;		/* 本周期上送请求数（含被丢） */
  u64 dropped_pkts;		/* 本周期丢弃数 */
  u64 last_alert_time;		/* 告警限频令牌桶时间（秒） */
  f64 alert_tokens;		/* 告警限频令牌 */
  u64 alerts_sent;
} punt_policy_pending_t;

/* ---------------- 主结构 ---------------- */
typedef struct
{
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
  vlib_log_class_t logger;

  /* 配置快照（原子发布；旧快照延迟回收）。 */
  punt_policy_snapshot_t *cur;
  punt_policy_snapshot_t **to_free;
  clib_spinlock_t cfg_lock;
  u32 gen;

  /* 每 worker 桶：[n_threads][reason][color 0..3]（下标 = reason*4+color）。 */
  punt_policy_bucket_t *buckets[PUNT_POLICY_N_THREADS_MAX];
  u32 n_threads;

  /* 每 worker 统计：[n_threads][reason]。 */
  punt_policy_stat_t *stats[PUNT_POLICY_N_THREADS_MAX];

  /* 每 reason 告警待发/限频状态（主线程 process 与数据面共享，简单起见单份）。 */
  punt_policy_pending_t pending[PUNT_POLICY_MAX_REASON];

  /* 全局总出口桶（global_pps>0 时使用，每 worker 一个）。 */
  punt_policy_bucket_t *global_buckets[PUNT_POLICY_N_THREADS_MAX];

  /* 告警订阅（单客户端简化，对齐 ddosguard）。 */
  u32 client_index_want;
  u32 want_alert;

  /* 消息号基址。 */
  u16 msg_id_base;

  /* ops 注册给 l2-punt 的钩子（见 l2_punt.h）。 */
  void *l2_ops;
} punt_policy_main_t;

extern punt_policy_main_t punt_policy_main;

/* ---------------- 对 l2-punt 暴露的判决接口 ---------------- */
/* verdict 取值（与 l2_punt.h 的 l2_punt_verdict_t 一致）。 */
#define PUNT_POLICY_VERDICT_PASS 0
#define PUNT_POLICY_VERDICT_DROP 1
#define PUNT_POLICY_VERDICT_FWD 2

/*
 * 核心判决（l2-punt COPY/REDIRECT 分支调用）：
 *   sw_if_index : VPP 接口索引（统计/告警用）
 *   reason      : l2-punt 分类号 0..6
 *   action_in   : 原始动作 L2_PUNT_API_ACTION_COPY/REDIRECT（0/1/2/3）
 *   verdict     : 输出 PUNT_POLICY_VERDICT_*
 * 返回 0 表示已判决；<0 表示 policy 未生效（调用方按 PASS 处理）。
 */
int punt_policy_admit (u32 sw_if_index, u16 reason, u8 action_in, u8 * verdict);

/* 导出给 l2-punt 的 ops 表（l2-punt 通过插件符号查询回填）。 */
void *punt_policy_l2_ops_get (void);

/* ---------------- 配置辅助（API/CLI/init 共用） ---------------- */
/* 取当前快照（调用方不得修改）。 */
punt_policy_snapshot_t *punt_policy_snapshot_get (void);

/*
 * 按字段掩码更新某 reason 策略（mask=0 等价 F_ALL）。
 * 返回 0 成功；-EINVAL 参数非法；其他负值为内部错误。
 */
int punt_policy_cfg_reason_set (u16 reason, u32 mask,
				const punt_policy_reason_cfg_t * cfg);

/* 读某 reason 当前配置。 */
int punt_policy_cfg_reason_get (u16 reason, punt_policy_reason_cfg_t * out);

/* 全局配置设置/读取。 */
int punt_policy_cfg_global_set (u8 enabled, u8 alert_enable,
				u32 global_pps, u32 global_burst);
int punt_policy_cfg_global_get (u8 * enabled, u8 * alert_enable,
				u32 * global_pps, u32 * global_burst);

/* 默认策略表（单一来源；init 与 CLI/SDK 恢复默认共用）。 */
void punt_policy_defaults (punt_policy_snapshot_t * s);

/* 统计归零（全部 worker/reason）。 */
void punt_policy_stats_reset (void);

/* 汇总某 reason 的统计（跨 worker）。 */
void punt_policy_stat_sum (u16 reason, u64 * passed, u64 * limited,
			   u64 * dropped, u64 * alerted, u64 * tokens_x1000);

/* startup.conf 解析（在 init 中调用）。 */
int punt_policy_parse_config (vlib_main_t * vm, punt_policy_snapshot_t * s);

/* 告警发送（process 节点调用；也供 API/CLI 自测调用）。 */
void punt_policy_alert_send (u16 reason, u8 alert_reason, u32 sw_if_index,
			     u8 color, u8 priority, u32 cfg_pps,
			     u32 observed_pps, u32 dropped, u32 duration_ms);

#endif /* __included_punt_policy_h__ */

/*
 * fd.io coding-style-patch-verification: ON
 *
 * Local Variables:
 * eval: (c-set-style "gnu")
 * End:
 */
