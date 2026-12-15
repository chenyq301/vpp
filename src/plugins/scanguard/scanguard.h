/*
 * SPDX-License-Identifier: Apache-2.0
 * scanguard.h - 扫描探测防护插件（v3.4，P1）共享定义。
 *
 * 设计依据：opencode/vpp-sdk/scanguard/01-方案设计.md（v3.4）、02-VPP-SDK接口设计.md（v3.4）、
 *           08-CLI设计说明.md（v3.2）；sgcore/01-方案设计.md（v0.7）。
 *
 * 分工：scanguard 只做检测、计数、告警；持久 DROP 裁决与 BLOCK 黑名单由 sgcore 执行，
 *       通过 sgcore 导出函数（vlib_get_plugin_symbol）提交请求。
 * 并发：每个 worker 独占自己的检测状态（scanguard_main.th[thread]），在 worker 线程内初始化；
 *       配置由主线程写入，worker 只读。
 */
#ifndef included_scanguard_h
#define included_scanguard_h

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/buffer.h>
#include <vnet/ip/ip.h>
#include <vnet/feature/feature.h>
#include <string.h>
#include <errno.h>

/* 缓冲区标记：与 sgcore 相同的别名（sgcore/01 §5.2）。 */
#define SG_BUF_ALLOW VNET_BUFFER_F_AVAIL1
#define SG_BUF_DETECTED VNET_BUFFER_F_AVAIL2

#define SG_IF_MAX 256
#define SG_CLS_IP_SWEEP 0
#define SG_CLS_PORT_SCAN 1
#define SG_CLS_MAX 2
#define SG_ATTACK_NONE 0xff

#define SG_ACT_ALERT 0x01
#define SG_ACT_DROP 0x02
#define SG_ACT_BLOCK 0x04
#define SG_ACT_COPY 0x10
#define SG_ACT_ALL 0x17

#define SG_MAX_THREADS 8
#define SG_AGG_IDX SG_MAX_THREADS	/* 聚合器状态槽（仅主线程使用，scanguard/01 §4.3） */
#define SG_EV_RING 8192		/* 每 worker 的 DISTINCT 事件环 */
#define SG_GTRIG_SLOTS 16384	/* 全局触发表 */
#define SG_GTRIG_PROBE 64
#define SG_SRC_TABLE_MAX 8192	/* 每线程、每接口、每类的源（分组）上限 */
#define SG_ELEM_BUDGET 524288	/* 每线程元素上限 */
#define SG_ALERT_RING 1024
/* 审计（P-8，C-20）：环容量上限；默认保留条数（sgcore 不可用时使用）。 */
#define SG_AUDIT_MAX 10000
#define SG_AUDIT_RETAIN_DEFAULT 1000
/* 审计操作码（与 SDK vpp_sdk_scanguard_audit_op 数值一致）。 */
#define SG_AUDIT_ATTACK_SET 1
#define SG_AUDIT_IF_CLEAR 2
#define SG_AUDIT_GLOBAL_SET 3
#define SG_ALERT_RATE_DEFAULT 100
#define SG_ALERT_RATE_MAX 100000
#define SG_MAX_RATE_MAX 10000
#define SG_WINDOW_MS_MIN 100
#define SG_WINDOW_MS_MAX 60000
#define SG_BLOCK_MIN_MAX 1000
#define SG_REASON_MAX 63

typedef struct
{
  u8 enabled;
  u8 configured;	/* 曾经配置过（用于 dump） */
  u8 actions;
  u32 max_rate;
  u32 window_ms;
  u32 block_time_min;
} sg_attack_cfg_t;

/* 计数（口径见 scanguard/01 §3.7）。 */
typedef struct
{
  u64 triggered;
  u64 matched;
  u64 dropped;
  u64 copied;
  u64 alerted;
  u64 block_requested;
  u64 block_denied;
  u64 table_full;
  u64 skipped_allow;
  u64 skipped_detected;
  u64 alert_dropped;
  u64 dist_dropped;
} sg_cnt_t;

typedef struct
{
  u32 prev, next;
  u32 group;
  u32 val;	/* 元素值：ip-sweep 为目的地址，port-scan 为目的端口 */
  f64 ts;
} sg_elem_t;

typedef struct
{
  u32 ifx;
  u32 src;
  u32 dst;	/* 端口扫描时为目的地址；ip-sweep 为 0 */
  u8 cls;
  u8 used;
  u8 triggered;
  u32 head, tail;
  u32 n;
} sg_group_t;

typedef struct
{
  u8 kind;	/* 0 DETECT */
  u8 cls;
  u8 action;
  u32 ifx;
  u32 src;
  u32 dst;
  u16 dport;
  u32 count;
  f64 ts;
  u32 cap;	/* VERDICT_* 有效 */
  u32 hyst;	/* VERDICT_* 有效 */
} sg_alert_t;

/* 审计记录（环形，最旧在前；容量由 sgcore 的 audit_retain 决定）。 */
typedef struct
{
  u64 ts_ms;
  u8 op;
  u32 sw_if_index;
  u8 attack;	/* 0xff 表示不适用 */
  char reason[SG_REASON_MAX + 1];
} sg_audit_t;

/* DISTINCT 事件：worker 发现新元素（分组内首次出现）时上报给聚合器。 */
typedef struct
{
  u32 ifx;
  u32 src;
  u32 gdst;
  u32 elem;
  u8 cls;
  f64 ts;
} sg_dist_t;

/* 全局触发表项（seqlock：writer 为主线程，reader 为 worker）。until_us 为 0 表示空槽。 */
typedef struct
{
  u32 seq;
  u64 k0, k1;
  u64 until_us;
} sg_gslot_t;

/* 开放寻址哈希（线性探测、墓碑删除）：键为两个 u64，值为池下标。 */
typedef struct
{
  u64 k0, k1;
  u32 v;	/* 0 空槽，1 墓碑，其它 = 池下标 + 2 */
} sg_hent_t;

typedef struct
{
  sg_hent_t *e;
  u32 cap;	/* 2 的幂 */
  u32 n_live;
  u32 n_tomb;
} sg_ht_t;

/* 每 worker 状态：仅由所属 worker 读写（告警环例外：worker 生产，主线程消费）。 */
typedef struct
{
  u8 inited;
  sg_group_t *groups;	/* pool */
  sg_elem_t *elems;	/* pool */
  sg_ht_t group_ht;
  sg_ht_t elem_ht;
  u32 n_groups[SG_IF_MAX][SG_CLS_MAX];
  sg_cnt_t cnt[SG_IF_MAX][SG_CLS_MAX];
  f64 last_sweep;
  /* 告警：令牌桶 + SPSC 环 */
  f64 tokens;
  f64 last_refill;
  sg_alert_t ring[SG_ALERT_RING];
  u32 ring_head;	/* 生产者（worker）写 */
  u32 ring_tail;	/* 消费者（主线程进程）写 */
  sg_dist_t ev[SG_EV_RING];
  u32 ev_head;	/* 生产者（worker）写 */
  u32 ev_tail;	/* 消费者（聚合器）写 */
} sg_thread_t;

typedef struct
{
  sg_attack_cfg_t cfg[SG_IF_MAX][SG_CLS_MAX];
  u32 alert_rate_per_s;
  u32 n_threads;	/* 线程总数（含主线程） */

  /* sgcore 导出函数（vlib_get_plugin_symbol 解析，sgcore_ok 置位后有效） */
  u8 sgcore_ok;
  int (*sgc_request_verdict) (u32 sw_if_index, u8 attack, u32 src, u32 dst);
  int (*sgc_request_block) (u32 sw_if_index, u32 src, u32 block_min);
  int (*sgc_auto_block_on) (void);
  int (*sgc_verdict_hit) (u32 sw_if_index, u8 attack, u32 src, u32 dst);
  int (*sgc_auto_mitigation_on) (void);
  void (*sgc_verdict_usage) (u32 *live, u32 *cap, u8 *full, u32 *hyst);
  u8 (*sgc_block_deny_reason) (u32 sw_if_index);
  u32 (*sgc_audit_retain) (void);
  int (*sgc_verdict_clear) (u8 all, u32 sw_if_index, u8 attack, u32 src,
			    const char *reason);

  /* 每接口启用的类数（用于决定 feature 挂接） */
  u8 n_enabled[SG_IF_MAX];

  u32 *alert_clients;
  u32 msg_id_base;

  sg_thread_t th[SG_MAX_THREADS + 1];	/* 最后一个为聚合器 */
  sg_gslot_t gtrig[SG_GTRIG_SLOTS];
  /* P-3：降级起始时刻（ms，0 表示正常）；分组首次触发时刻（ms，按接口与类） */
  u64 degraded_since_ms;
  u64 last_trig_ms[SG_IF_MAX][SG_CLS_MAX];
  /* P-7：上一次观察到的裁决表满状态（主线程维护） */
  u8 verdict_full_seen;
  /* P-8：审计环 */
  sg_audit_t audit[SG_AUDIT_MAX];
  u32 audit_head;
  u32 audit_n;
} scanguard_main_t;

extern scanguard_main_t scanguard_main;

#define foreach_scanguard_error                                               \
  _ (DROP, "scanguard drop")

typedef enum
{
#define _(sym, str) SCANGUARD_ERROR_##sym,
  foreach_scanguard_error
#undef _
    SCANGUARD_N_ERROR,
} scanguard_error_t;

/* 分组键（worker 与聚合器共用，scanguard/01 §4.2）。 */
static inline void
sg_gkeys (u64 *k0, u64 *k1, u32 ifx, u32 src, u32 gdst, u8 cls)
{
  *k0 = ((u64) ifx << 32) | src;
  *k1 = ((u64) gdst << 8) | cls;
}

/* 检测（scanguard_det.c） */
int sg_det_thread_init (u32 thread_index);
u8 sg_detect (sg_thread_t *t, u32 ifx, u8 cls, const sg_attack_cfg_t *c,
	      u32 src, u32 gdst, u32 elem, f64 now, u8 *transition);
void sg_alert_emit (sg_thread_t *t, u32 ifx, u8 cls, u8 action, u32 src, u32 dst,
		    u16 dport, u32 count, f64 now);
void sg_dist_push (sg_thread_t *t, u32 ifx, u8 cls, u32 src, u32 gdst, u32 elem,
		   f64 now);

/* 聚合与全局触发（scanguard_agg.c） */
void sg_agg_run (f64 now);
u8 sg_gtrig_hit (u64 k0, u64 k1, u64 now_us);
void sg_sum_cnt (u32 ifx, u8 cls, sg_cnt_t *sum);
void sg_det_sweep (sg_thread_t *t, f64 now);

/* 配置与 sgcore 解析（scanguard_cfg.c） */
/* 挂起原因（与 SDK vpp_sdk_scanguard_suspend_reason 数值一致）。 */
#define SG_SUSP_NONE 0
#define SG_SUSP_AUTO_MITIGATION_OFF 1
#define SG_SUSP_AUTO_BLOCK_OFF 2
#define SG_SUSP_GATE_DENIED 3
#define SG_SUSP_URPF_DENIED 4
#define SG_SUSP_POLICY_SKIP 5
#define SG_SUSP_TABLE_FULL 6
#define SG_SUSP_SGCORE_UNAVAILABLE 7

/* 能力位（scanguard_caps_get_reply.features）。 */
#define SG_FEAT_GLOBAL_GET 0x01
#define SG_FEAT_STATUS_FULL 0x02
#define SG_FEAT_VERDICT_EVENTS 0x04

void sg_resolve_sgcore (void);
u8 sg_effective_actions_ex (u8 actions, u8 *block_suspended, u8 *reason);
u8 sg_status_effective (u32 sw_if_index, u8 actions, u8 *block_suspended, u8 *reason);
int sg_attack_set (u32 sw_if_index, u8 attack, const sg_attack_cfg_t *in);
int sg_if_clear (u32 sw_if_index);
int sg_reason_ok (const char *r);
u8 sg_effective_actions (u8 actions, u8 *block_suspended);

/* 告警（scanguard_plugin.c） */
void sg_alert_drain (vlib_main_t *vm);

#endif /* included_scanguard_h */
