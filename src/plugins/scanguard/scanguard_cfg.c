/*
 * SPDX-License-Identifier: Apache-2.0
 * scanguard_cfg.c - 攻击配置（校验、生效、feature 挂接）与 sgcore 符号解析。
 *
 * 校验（scanguard/02 §4.1）：
 *   V-1 attack ∈ {0,1}；V-2 actions ⊆ 0x17；V-3 DROP/BLOCK/COPY 至多一个；
 *   V-4 启用时参数范围；V-5 BLOCK 要求 sgcore auto_block 开启（-EPERM）；
 *   V-6/V-7 DROP/BLOCK 要求 sgcore 可用（-ENOSYS）。
 * 降级（scanguard/05 §2.4、01 §5.3）：sgcore 不可用时 DROP/BLOCK 视为 ALERT；
 *   auto_block 关闭时 BLOCK 视为 DROP（block_suspended）。
 *
 * 并发：本文件函数只在主线程调用；worker 通过 __atomic 读取 enabled、sgcore_ok。
 */
#include <scanguard/scanguard.h>
#include <vlib/unix/plugin.h>
#include <vnet/feature/feature.h>
#include <errno.h>
#include <string.h>

scanguard_main_t scanguard_main;

#define SG_SGCORE_PLUGIN "sgcore_plugin.so"

void
sg_resolve_sgcore (void)
{
  scanguard_main_t *sm = &scanguard_main;
  void *f[9];
  u64 t;

  if (__atomic_load_n (&sm->sgcore_ok, __ATOMIC_ACQUIRE))
    return;
  f[0] = vlib_get_plugin_symbol (SG_SGCORE_PLUGIN, "sgcore_request_verdict");
  f[1] = vlib_get_plugin_symbol (SG_SGCORE_PLUGIN, "sgcore_request_block");
  f[2] = vlib_get_plugin_symbol (SG_SGCORE_PLUGIN, "sgcore_auto_block_on");
  f[3] = vlib_get_plugin_symbol (SG_SGCORE_PLUGIN, "sgcore_verdict_hit");
  f[4] = vlib_get_plugin_symbol (SG_SGCORE_PLUGIN, "sgcore_verdict_clear");
  f[5] = vlib_get_plugin_symbol (SG_SGCORE_PLUGIN, "sgcore_auto_mitigation_on");
  f[6] = vlib_get_plugin_symbol (SG_SGCORE_PLUGIN, "sgcore_verdict_usage");
  f[7] = vlib_get_plugin_symbol (SG_SGCORE_PLUGIN, "sgcore_block_deny_reason");
  f[8] = vlib_get_plugin_symbol (SG_SGCORE_PLUGIN, "sgcore_audit_retain");
  if (!f[0] || !f[1] || !f[2] || !f[3] || !f[4] || !f[5] || !f[6] || !f[7] || !f[8])
    {
      /* P-3：记录降级起始时刻（仅第一次），0 保留为"未降级" */
      if (!sm->degraded_since_ms)
	{
	  t = (u64) (vlib_time_now (vlib_get_main ()) * 1000.0);
	  sm->degraded_since_ms = t ? t : 1;
	}
      return;
    }
  sm->sgc_request_verdict = f[0];
  sm->sgc_request_block = f[1];
  sm->sgc_auto_block_on = f[2];
  sm->sgc_verdict_hit = f[3];
  sm->sgc_verdict_clear = f[4];
  sm->sgc_auto_mitigation_on = f[5];
  sm->sgc_verdict_usage = f[6];
  sm->sgc_block_deny_reason = f[7];
  sm->sgc_audit_retain = f[8];
  sm->degraded_since_ms = 0;
  __atomic_store_n (&sm->sgcore_ok, 1, __ATOMIC_RELEASE);
}

int
sg_reason_ok (const char *r)
{
  size_t n, i;

  if (!r)
    return -EINVAL;
  n = strlen (r);
  if (n < 1 || n > SG_REASON_MAX)
    return -EINVAL;
  for (i = 0; i < n; i++)
    if (r[i] <= 0x20 || r[i] >= 0x7f)
      return -EINVAL;
  return 0;
}

/*
 * 有效动作（降级后），同时给出挂起原因（P-3）。
 *   优先级：sgcore 不可用 > 紧急停用（auto_mitigation 关） > auto_block 未许可。
 *   紧急停用时 DROP、BLOCK 均挂起为 ALERT（Q-1：关闭即停止源级丢弃，含裁决）。
 */
u8
sg_effective_actions_ex (u8 actions, u8 *block_suspended, u8 *reason)
{
  scanguard_main_t *sm = &scanguard_main;
  u8 a = actions;

  *block_suspended = 0;
  *reason = SG_SUSP_NONE;
  if (!__atomic_load_n (&sm->sgcore_ok, __ATOMIC_ACQUIRE))
    {
      if (a & (SG_ACT_DROP | SG_ACT_BLOCK))
	{
	  a = (a & ~(SG_ACT_DROP | SG_ACT_BLOCK)) | SG_ACT_ALERT;
	  *block_suspended = 1;
	  *reason = SG_SUSP_SGCORE_UNAVAILABLE;
	}
      return a;
    }
  if ((a & (SG_ACT_DROP | SG_ACT_BLOCK)) && !sm->sgc_auto_mitigation_on ())
    {
      a = (a & ~(SG_ACT_DROP | SG_ACT_BLOCK)) | SG_ACT_ALERT;
      *block_suspended = 1;
      *reason = SG_SUSP_AUTO_MITIGATION_OFF;
      return a;
    }
  if ((a & SG_ACT_BLOCK) && !sm->sgc_auto_block_on ())
    {
      *block_suspended = 1;
      *reason = SG_SUSP_AUTO_BLOCK_OFF;
      a = (a & ~SG_ACT_BLOCK) | SG_ACT_DROP;
    }
  return a;
}

/*
 * 状态用的有效动作（API 与 CLI 使用，不在数据面调用）：在 sg_effective_actions_ex 的基础上，
 * 再计入 sgcore 最近一次 BLOCK 拒绝（门控 / URPF / 策略 / 表满，P-3）。
 * BLOCK 被拒时降为 DROP（数据面中 DROP 与 BLOCK 同样丢弃，因此数据面不需要这一步）。
 */
u8
sg_status_effective (u32 sw_if_index, u8 actions, u8 *block_suspended, u8 *reason)
{
  scanguard_main_t *sm = &scanguard_main;
  u8 a = sg_effective_actions_ex (actions, block_suspended, reason);

  if (!*block_suspended && (a & SG_ACT_BLOCK) &&
      __atomic_load_n (&sm->sgcore_ok, __ATOMIC_ACQUIRE))
    {
      u8 d = sm->sgc_block_deny_reason (sw_if_index);

      if (d)
	{
	  a = (a & ~SG_ACT_BLOCK) | SG_ACT_DROP;
	  *block_suspended = 1;
	  *reason = d;
	}
    }
  return a;
}

u8
sg_effective_actions (u8 actions, u8 *block_suspended)
{
  u8 reason;

  return sg_effective_actions_ex (actions, block_suspended, &reason);
}

static void
sg_feature_update (u32 sw_if_index, int was, int now)
{
  if (!was && now)
    vnet_feature_enable_disable ("ip4-unicast", "scanguard-ip4", sw_if_index, 1,
				 0, 0);
  else if (was && !now)
    vnet_feature_enable_disable ("ip4-unicast", "scanguard-ip4", sw_if_index, 0,
				 0, 0);
}

int
sg_attack_set (u32 sw_if_index, u8 attack, const sg_attack_cfg_t *in)
{
  scanguard_main_t *sm = &scanguard_main;
  sg_attack_cfg_t *c;
  u8 n_bits;
  int before, en;

  if (sw_if_index >= SG_IF_MAX || attack >= SG_CLS_MAX)
    return -EINVAL;
  if (in->actions & ~SG_ACT_ALL)
    return -EINVAL;
  n_bits = !!(in->actions & SG_ACT_DROP) + !!(in->actions & SG_ACT_BLOCK) +
	   !!(in->actions & SG_ACT_COPY);
  if (n_bits > 1)
    return -EINVAL;
  if (in->enabled)
    {
      if (in->max_rate < 1 || in->max_rate > SG_MAX_RATE_MAX)
	return -EINVAL;
      if (in->window_ms < SG_WINDOW_MS_MIN || in->window_ms > SG_WINDOW_MS_MAX)
	return -EINVAL;
      if (in->block_time_min < 1 || in->block_time_min > SG_BLOCK_MIN_MAX)
	return -EINVAL;
    }
  if (in->actions & (SG_ACT_DROP | SG_ACT_BLOCK))
    {
      sg_resolve_sgcore ();
      if (!__atomic_load_n (&sm->sgcore_ok, __ATOMIC_ACQUIRE))
	return -ENOSYS;
    }
  if ((in->actions & SG_ACT_BLOCK) && !sm->sgc_auto_block_on ())
    return -EPERM;

  c = &sm->cfg[sw_if_index][attack];
  before = sm->n_enabled[sw_if_index] > 0;
  c->max_rate = in->max_rate;
  c->window_ms = in->window_ms;
  c->block_time_min = in->block_time_min;
  c->actions = in->actions;
  c->configured = 1;
  en = in->enabled;
  if (en && !c->enabled)
    sm->n_enabled[sw_if_index]++;
  else if (!en && c->enabled)
    sm->n_enabled[sw_if_index]--;
  __atomic_store_n (&c->enabled, en, __ATOMIC_RELEASE);
  sg_feature_update (sw_if_index, before, sm->n_enabled[sw_if_index] > 0);
  return 0;
}

int
sg_if_clear (u32 sw_if_index)
{
  scanguard_main_t *sm = &scanguard_main;
  int was = sm->n_enabled[sw_if_index] > 0;
  u8 a;

  if (sw_if_index >= SG_IF_MAX)
    return -EINVAL;
  for (a = 0; a < SG_CLS_MAX; a++)
    {
      sg_attack_cfg_t *c = &sm->cfg[sw_if_index][a];

      __atomic_store_n (&c->enabled, 0, __ATOMIC_RELEASE);
      c->configured = 0;
      c->actions = 0;
      c->max_rate = 0;
      c->window_ms = 0;
      c->block_time_min = 0;
    }
  sm->n_enabled[sw_if_index] = 0;
  sg_feature_update (sw_if_index, was, 0);
  return 0;
}
