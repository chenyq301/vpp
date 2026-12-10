/*
 * SPDX-License-Identifier: Apache-2.0
 * laguard_plugin.c - 插件注册、初始化、进程节点（告警/过期）
 *
 * 初始化顺序（01-方案设计-v4.3.md §3.2）：
 *   1) 配置与快照（laguard_cfg_init）
 *   2) per-thread 状态（pool / bihash / 告警 fifo）
 *   3) punt：只分配 reason，绝不 vlib_punt_register("punt-dispatch")（N3）
 *   4) 接口地址回调（C10）
 *   5) 进程节点：alert-process（含快照回收）、expire-process
 */
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/feature/feature.h>
#include <vnet/plugin/plugin.h>
#include <vlib/log.h>
#include <vppinfra/bihash_48_8.h>
#include <vppinfra/xxhash.h>
#include <vlibmemory/api.h>
#include <vnet/format_fns.h>
#include <laguard/laguard.h>
#include <laguard/laguard.api_enum.h>
#include <laguard/laguard.api_types.h>

extern vlib_node_registration_t laguard_expire_process_node;
extern vlib_node_registration_t laguard_alert_process_node;

extern vlib_node_registration_t laguard_ip4_node;
extern vlib_node_registration_t laguard_ip4_mcast_node;
extern vlib_node_registration_t laguard_ip4_local_node;
extern vlib_node_registration_t laguard_ip6_node;
extern vlib_node_registration_t laguard_ip6_mcast_node;
extern vlib_node_registration_t laguard_ip6_local_node;
extern vlib_node_registration_t laguard_l2_ip4_node;
extern vlib_node_registration_t laguard_l2_ip6_node;

extern void laguard_subnet_callbacks_register (void);
extern void laguard_attack_names_init (void);
extern void laguard_frag_expire (vlib_main_t *vm, laguard_per_thread_t *pt);
extern void laguard_frag_flush (vlib_main_t *vm, u32 sw_if_index, u8 af);
extern void laguard_cli_init (vlib_main_t *vm);

static vlib_log_class_t laguard_logger;

/* ---------------- 特征弧注册 ---------------- */

VNET_FEATURE_INIT (laguard_ip4_feature, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "laguard-ip4",
  .runs_before = VNET_FEATURES ("ip4-full-reassembly-feature", "ip4-inacl",
				"ip4-lookup"),
};

VNET_FEATURE_INIT (laguard_ip4_mcast_feature, static) = {
  .arc_name = "ip4-multicast",
  .node_name = "laguard-ip4-mcast",
  .runs_before = VNET_FEATURES ("ip4-mfib-forward-lookup"),
};

VNET_FEATURE_INIT (laguard_ip4_local_feature, static) = {
  .arc_name = "ip4-local",
  .node_name = "laguard-ip4-local",
  .runs_before = VNET_FEATURES ("ip4-local-end-of-arc"),
};

VNET_FEATURE_INIT (laguard_ip6_feature, static) = {
  .arc_name = "ip6-unicast",
  .node_name = "laguard-ip6",
  .runs_before = VNET_FEATURES ("ip6-full-reassembly-feature", "ip6-inacl",
				"ip6-lookup"),
};

VNET_FEATURE_INIT (laguard_ip6_mcast_feature, static) = {
  .arc_name = "ip6-multicast",
  .node_name = "laguard-ip6-mcast",
  .runs_before = VNET_FEATURES ("ip6-mfib-forward-lookup"),
};

VNET_FEATURE_INIT (laguard_ip6_local_feature, static) = {
  .arc_name = "ip6-local",
  .node_name = "laguard-ip6-local",
  .runs_before = VNET_FEATURES ("ip6-local-end-of-arc"),
};

/*
 * L2 桥接检测（方案 05）。
 *
 * VPP 26.10 的 L2 侧没有单一的 "l2-input" 弧，只有按 ethertype 分流的：
 *   l2-input-ip4 / l2-input-ip6 / l2-input-nonip
 * 它们的起始节点是 l2-input-feat-arc，结束节点是 l2-input-feat-arc-end。
 *
 * 注意两点（实测）：
 *   1) 该弧里报文仍带以太网头，长度在 vnet_buffer->l2.l2_len；
 *   2) 只做 vnet_feature_enable_disable() 不够，还必须打开接口的
 *      L2INPUT_FEAT_INPUT_FEAT_ARC 位，否则 l2-input 不会进入子弧。
 */
VNET_FEATURE_INIT (laguard_l2_ip4_feature, static) = {
  .arc_name = "l2-input-ip4",
  .node_name = "laguard-l2_ip4",
  .runs_before = VNET_FEATURES ("l2-input-feat-arc-end"),
};

VNET_FEATURE_INIT (laguard_l2_ip6_feature, static) = {
  .arc_name = "l2-input-ip6",
  .node_name = "laguard-l2_ip6",
  .runs_before = VNET_FEATURES ("l2-input-feat-arc-end"),
};

/* ---------------- 过期进程 ---------------- */

static uword
laguard_expire_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
			vlib_frame_t *f)
{
  laguard_snapshot_t *s;

  (void) rt;
  (void) f;

  while (1)
    {
      uword i;

      s = __atomic_load_n (&laguard_main.cur, __ATOMIC_ACQUIRE);

      vec_foreach_index (i, laguard_main.per_thread)
	laguard_frag_expire (vm, &laguard_main.per_thread[i]);

      vlib_process_suspend (vm, (f64) s->g.expire_interval_ms / 1000.0);
    }
  return 0;
}

VLIB_REGISTER_NODE (laguard_expire_process_node) = {
  .function = laguard_expire_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "laguard-expire-process",
};

/* ---------------- 告警进程 ---------------- */

#define LAGUARD_ALERT_GLOBAL_PER_SEC 100

/* 极简令牌桶：每 1 秒最多 100 条全局告警。 */
typedef struct
{
  f64 window_start;
  u32 sent;
} laguard_alert_bucket_t;

static laguard_alert_bucket_t alert_bucket;

static void
laguard_alert_send (vlib_main_t *vm, laguard_alert_t *a)
{
  laguard_main_t *lm = &laguard_main;
  f64 now = vlib_time_now (vm);
  u32 i;

  /* 全局限流（B5） */
  if (now - alert_bucket.window_start >= 1.0)
    {
      alert_bucket.window_start = now;
      alert_bucket.sent = 0;
    }
  if (alert_bucket.sent >= LAGUARD_ALERT_GLOBAL_PER_SEC)
    return;
  alert_bucket.sent++;

  for (i = 0; i < vec_len (lm->alert_clients); i++)
    {
      u32 ci = lm->alert_clients[i];
      vl_api_registration_t *reg = vl_api_client_index_to_registration (ci);
      vl_api_laguard_alert_t *mp;

      if (!reg || !vl_api_can_send_msg (reg))
	continue;

      mp = vl_msg_api_alloc (sizeof (*mp));
      clib_memset (mp, 0, sizeof (*mp));
      mp->client_index = ci;
      mp->sw_if_index = htonl (a->sw_if_index);
      mp->attack = a->attack;
      mp->af = a->af;
      mp->action_taken = a->action_taken;
      mp->proto = a->proto;
      clib_memcpy (mp->src, a->src, 16);
      clib_memcpy (mp->dst, a->dst, 16);
      mp->src_port = htons (a->src_port);
      mp->dst_port = htons (a->dst_port);
      mp->pkt_len = htonl (a->pkt_len);
      mp->ts_ms = clib_host_to_net_u64 ((u64) (a->ts * 1000.0));
      mp->_vl_msg_id = htons (VL_API_LAGUARD_ALERT + lm->msg_id_base);
      vl_api_send_msg (reg, (u8 *) mp);
    }
}

/* 去重表：单点（alert-process），开放寻址，冲突不覆盖（B5）。 */
#define LAGUARD_DEDUP_SLOTS 4096

typedef struct
{
  u64 *keys;
  f64 *ts;
} laguard_dedup_t;

static laguard_dedup_t dedup;

static u32
laguard_dedup_hash (laguard_alert_t *a)
{
  u64 h = clib_xxhash ((u64) a->sw_if_index << 32 | a->attack << 8 | a->af);

  h ^= clib_xxhash ((u64) a->src[0] << 32 | a->src[1]);
  return (u32) (h % LAGUARD_DEDUP_SLOTS);
}

/* 返回 1 表示"可以发送"（未在 1 秒窗口内出现过）。 */
static int
laguard_dedup_check (laguard_alert_t *a, f64 now)
{
  u32 idx = laguard_dedup_hash (a);
  u64 key = idx ^ 0xdeadbeefULL;
  u32 probe;

  if (!dedup.keys)
    {
      dedup.keys = clib_mem_alloc (sizeof (u64) * LAGUARD_DEDUP_SLOTS);
      dedup.ts = clib_mem_alloc (sizeof (f64) * LAGUARD_DEDUP_SLOTS);
      clib_memset (dedup.keys, 0, sizeof (u64) * LAGUARD_DEDUP_SLOTS);
      clib_memset (dedup.ts, 0, sizeof (f64) * LAGUARD_DEDUP_SLOTS);
    }

  key = clib_xxhash ((u64) a->src[0] << 40 ^ (u64) a->src[1]) ^
    ((u64) a->sw_if_index << 8) ^ ((u64) a->attack << 40) ^ (u64) a->af;
  key |= 1;

  for (probe = 0; probe < 8; probe++)
    {
      u32 i = (idx + probe) % LAGUARD_DEDUP_SLOTS;
      if (dedup.keys[i] == key)
	{
	  if (now - dedup.ts[i] < 1.0)
	    return 0;
	  dedup.ts[i] = now;
	  return 1;
	}
      if (dedup.keys[i] == 0)
	{
	  dedup.keys[i] = key;
	  dedup.ts[i] = now;
	  return 1;
	}
    }
  return 1;			/* 探测满：放行，避免误抑制 */
}

static uword
laguard_alert_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
		       vlib_frame_t *f)
{
  (void) rt;
  (void) f;

  while (1)
    {
      uword i;
      f64 now = vlib_time_now (vm);
      laguard_main_t *lm = &laguard_main;

      /* 1) 告警：汇总所有 worker fifo → 去重 → 限流 → 发送 */
      vec_foreach_index (i, laguard_main.per_thread)
	{
	  laguard_per_thread_t *pt = &laguard_main.per_thread[i];
	  laguard_alert_t a;

	  while (clib_fifo_elts (pt->alerts))
	    {
	      clib_fifo_sub1 (pt->alerts, a);
	      if (!laguard_dedup_check (&a, now))
		continue;
	      laguard_alert_send (vm, &a);
	    }
	}

      /* 2) 快照回收：只在主线程、在 worker barrier 内释放（A4） */
      if (vec_len (lm->to_free))
	{
	  laguard_snapshot_t **dead = lm->to_free;

	  lm->to_free = 0;
	  vlib_worker_thread_barrier_sync (vm);
	  uword j;
	  for (j = 0; j < vec_len (dead); j++)
	    laguard_snapshot_free (dead[j]);
	  vec_free (dead);
	  vlib_worker_thread_barrier_release (vm);
	}

      vlib_process_suspend (vm, 0.05);
    }
  return 0;
}

VLIB_REGISTER_NODE (laguard_alert_process_node) = {
  .function = laguard_alert_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "laguard-alert-process",
};

/* ---------------- 初始化 / 清理 ---------------- */

static clib_error_t *
laguard_init (vlib_main_t *vm)
{
  laguard_main_t *lm = &laguard_main;
  uword n_threads;
  uword i;
  int rv;

  lm->vlib_main = vm;
  laguard_logger = vlib_log_register_class ("laguard", "main");
  laguard_attack_names_init ();

  /* 1) 配置 */
  laguard_cfg_init (lm);

  /* 2) per-thread 状态 */
  n_threads = vlib_get_n_threads ();
  vec_validate (lm->per_thread, n_threads);
  vec_foreach_index (i, lm->per_thread)
    {
      laguard_per_thread_t *pt = &lm->per_thread[i];
      clib_bihash_init_48_8 (&pt->by_key, "laguard-frag", 1024,
			     1024 * 1024);
      pt->alerts = 0;
    }

  /* 3) punt reason（只分配，不注册接收节点，N3） */
  lm->punt_hdl = vlib_punt_client_register ("laguard");
  if (lm->punt_hdl < 0)
    return clib_error_return (0, "laguard: punt_client_register failed (%d)",
			      lm->punt_hdl);

#define LAGUARD_PUNT_ALLOC(name, af, kind, flag)                              \
  do {                                                                        \
    vlib_punt_reason_t r;                                                     \
    rv = vlib_punt_reason_alloc (lm->punt_hdl, name, NULL, NULL, &r, flag,    \
				 NULL);                                       \
    if (rv)                                                                   \
      return clib_error_return (0, "laguard: reason '%s' alloc failed (%d)",  \
				name, rv);                                      \
    lm->punt_reason[af][kind] = r;                                            \
  } while (0)

  LAGUARD_PUNT_ALLOC ("laguard-ip4-drop-punt", 0, LAGUARD_PUNT_KIND_DROP_PUNT,
		      VNET_PUNT_REASON_F_IP4_PACKET);
  LAGUARD_PUNT_ALLOC ("laguard-ip4-copy", 0, LAGUARD_PUNT_KIND_COPY,
		      VNET_PUNT_REASON_F_IP4_PACKET);
  LAGUARD_PUNT_ALLOC ("laguard-ip6-drop-punt", 1, LAGUARD_PUNT_KIND_DROP_PUNT,
		      VNET_PUNT_REASON_F_IP6_PACKET);
  LAGUARD_PUNT_ALLOC ("laguard-ip6-copy", 1, LAGUARD_PUNT_KIND_COPY,
		      VNET_PUNT_REASON_F_IP6_PACKET);
#undef LAGUARD_PUNT_ALLOC

  /* 4) 接口地址回调（C10：注册回调，不订阅 API 事件） */
  laguard_subnet_callbacks_register ();

  /* 5) 节点索引 */
  lm->node_index[0] = laguard_ip4_node.index;
  lm->node_index[1] = laguard_ip4_mcast_node.index;
  lm->node_index[2] = laguard_ip4_local_node.index;
  lm->node_index[3] = laguard_ip6_node.index;
  lm->node_index[4] = laguard_ip6_mcast_node.index;
  lm->node_index[5] = laguard_ip6_local_node.index;
  lm->node_index[LAGUARD_ARC_L2_IP4] = laguard_l2_ip4_node.index;
  lm->node_index[LAGUARD_ARC_L2_IP6] = laguard_l2_ip6_node.index;

  lm->expire_node_index = laguard_expire_process_node.index;
  lm->alert_node_index = laguard_alert_process_node.index;

  /* 6) CLI 写命令开关（C5：生产包默认只读） */
  {
    const char *e = getenv ("LAGUARD_ALLOW_CLI_SET");
    lm->cli_allow_set = (e && (e[0] == '1' || e[0] == 't' || e[0] == 'y'));
  }

  /* 把 punt reason 写入初始快照的只读字段 */
  {
    laguard_global_cfg_t g;
    clib_memset (&g, 0, sizeof (g));
    laguard_cfg_set_global (lm, &g, 0, 0, 0, NULL, 0);
  }

  vlib_log_notice (laguard_logger, "laguard initialized (%lu threads)",
		   (unsigned long) n_threads);
  return NULL;
}

VLIB_INIT_FUNCTION (laguard_init);

VLIB_PLUGIN_REGISTER () = {
  .version = "26.10.0",
  .description = "laguard - legacy attack guard plugin",
};
