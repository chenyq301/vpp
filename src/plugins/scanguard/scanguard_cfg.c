/*
 * SPDX-License-Identifier: Apache-2.0
 * scanguard_cfg.c - 配置下发的共享实现（CLI 与 binary API 共用）
 *
 * 对应设计：07-VPP-SDK接口设计.md §4（API 语义与 retval）、§6.2（校验矩阵）。
 *
 * 约定：
 *   - 本文件的函数自己持有 worker barrier（调用方不得已经持有）；
 *   - 返回值为 VPP retval：0 成功，负数为 vnet 错误码或插件私有码（SG_RV_*）；
 *   - 校验顺序与 07 §6.2 一致：先语法，再组合，再接口能力（block_allowed 的 uRPF 权威校验）。
 */
#include <vnet/vnet.h>
#include <vnet/interface.h>
#include <vnet/api_errno.h>
#include <urpf/urpf.h>
#include <scanguard/scanguard.h>

/* 默认值（与 CLI 的 enable 行为一致；SDK 出厂默认在 SDK 侧持有） */
#define SG_DEFAULT_WINDOW_MS 10000
#define SG_DEFAULT_BLOCK_S   300

/*
 * 配置一个（接口, 检测点）：全量替换。
 * 成功后重算接口的 any_enabled，并同步特征弧挂接。
 */
int
scanguard_cfg_attack_set (vlib_main_t *vm, u32 sw, u32 attack,
			  const scanguard_attack_cfg_t *in)
{
  scanguard_main_t *sm = &scanguard_main;
  scanguard_if_cfg_t *ic;
  int rv = 0;
  int i;

  if (attack >= SG_ATTACK_N)
    return VNET_API_ERROR_INVALID_VALUE;
  if (!vnet_sw_interface_is_api_valid (vnet_get_main (), sw))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  if (!sg_attack_implemented (attack))
    return VNET_API_ERROR_UNIMPLEMENTED;

  if (in->enabled)
    {
      /* 使能时阈值与窗口必须有效（07 §6.2：threshold==0 → -EINVAL） */
      if (in->threshold == 0 || in->window_ms == 0)
	return VNET_API_ERROR_INVALID_VALUE;
      if (!sg_action_valid (in->actions))
	return VNET_API_ERROR_INVALID_VALUE;
      if (!sg_attack_disposition_allowed (attack, in->actions))
	return VNET_API_ERROR_INVALID_VALUE;
      if (!sg_attack_block_allowed (attack) && (in->actions & SG_ACTION_BLOCK))
	return VNET_API_ERROR_INVALID_VALUE;
    }
  else if (!sg_action_valid (in->actions))
    return VNET_API_ERROR_INVALID_VALUE;

  scanguard_cfg_barrier_begin (vm);
  scanguard_cfg_ensure_if (vm, sw);
  ic = &sm->ifcfg[sw];

  /* BLOCK 需要接口声明 block_allowed；block_allowed 由 uRPF 权威校验保证（N2） */
  if ((in->actions & SG_ACTION_BLOCK) && !ic->block_allowed)
    rv = SG_RV_NOT_PERMITTED;
  else
    {
      ic->cfg[attack] = *in;
      ic->any_enabled = 0;
      for (i = 0; i < SG_ATTACK_N; i++)
	if (ic->cfg[i].enabled)
	  ic->any_enabled = 1;
      scanguard_cfg_arc_sync (vm, sw);
    }
  scanguard_cfg_barrier_end (vm);
  return rv;
}

/* 读取一个（接口, 检测点）的配置；接口未配置过时返回出厂零值 */
int
scanguard_cfg_attack_get (u32 sw, u32 attack, scanguard_attack_cfg_t *out)
{
  scanguard_main_t *sm = &scanguard_main;

  if (attack >= SG_ATTACK_N)
    return VNET_API_ERROR_INVALID_VALUE;
  if (!vnet_sw_interface_is_api_valid (vnet_get_main (), sw))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  clib_memset (out, 0, sizeof (*out));
  if (sw < vec_len (sm->ifcfg))
    *out = sm->ifcfg[sw].cfg[attack];
  return 0;
}

/*
 * 设置接口 block_allowed。on=1 时权威校验 uRPF strict（N2）：
 * 未启用返回 SG_RV_NOT_PERMITTED，不修改状态。
 */
int
scanguard_cfg_if_block_allowed (vlib_main_t *vm, u32 sw, u8 on)
{
  scanguard_main_t *sm = &scanguard_main;

  if (!vnet_sw_interface_is_api_valid (vnet_get_main (), sw))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  if (on && !scanguard_urpf_strict_enabled (sw))
    return SG_RV_NOT_PERMITTED;

  scanguard_cfg_barrier_begin (vm);
  scanguard_cfg_ensure_if (vm, sw);
  sm->ifcfg[sw].block_allowed = on ? 1 : 0;
  scanguard_cfg_barrier_end (vm);
  return 0;
}

/* 读取接口 block_allowed（未配置过返回 0） */
int
scanguard_cfg_if_get (u32 sw, u8 *block_allowed)
{
  scanguard_main_t *sm = &scanguard_main;

  if (!vnet_sw_interface_is_api_valid (vnet_get_main (), sw))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  *block_allowed = (sw < vec_len (sm->ifcfg)) ? sm->ifcfg[sw].block_allowed : 0;
  return 0;
}

/*
 * 全局参数（全量替换）。enforce 取值 0/1/2（off/manual/full）。
 * 切换 enforce 后同步所有接口的特征弧（封禁项存在时 manual 生效，见 06 §6）。
 */
int
scanguard_cfg_global (vlib_main_t *vm, u8 enforce, u32 limit_pps,
		      u32 alert_rate, u32 max_blocks)
{
  scanguard_main_t *sm = &scanguard_main;

  if (enforce > SG_ENFORCE_FULL)
    return VNET_API_ERROR_INVALID_VALUE;
  if (limit_pps == 0 || alert_rate == 0 || max_blocks == 0)
    return VNET_API_ERROR_INVALID_VALUE;

  scanguard_cfg_barrier_begin (vm);
  sm->enforce = enforce;
  sm->limit_pps = limit_pps;
  sm->alert_rate_per_s = alert_rate;
  sm->max_blocks = max_blocks;
  scanguard_cfg_arc_sync_all (vm);
  scanguard_cfg_barrier_end (vm);
  return 0;
}

/*
 * 人工封禁增加。table_id 在 P1 忽略（08 文档：源全局作用域，见 06 偏差 D-4）。
 * timeout_s==0 且 !permanent：使用默认 3600 s；permanent 时 timeout 必须为 0。
 */
int
scanguard_cfg_block_add (vlib_main_t *vm, u8 af, const u8 *addr, u32 timeout_s,
			 u8 permanent)
{
  scanguard_main_t *sm = &scanguard_main;

  if (af != 4 && af != 6)
    return VNET_API_ERROR_INVALID_VALUE;
  if (permanent && timeout_s != 0)
    return VNET_API_ERROR_INVALID_VALUE;
  if (!permanent && timeout_s == 0)
    timeout_s = 3600;

  scanguard_cfg_barrier_begin (vm);
  scanguard_block_add_manual (af, addr, timeout_s, permanent, vlib_time_now (vm));
  scanguard_cfg_arc_sync_all (vm);
  scanguard_cfg_barrier_end (vm);
  (void) sm;
  return 0;
}

/* 删除封禁项（人工或自动）；不存在返回 VNET_API_ERROR_NO_SUCH_ENTRY */
int
scanguard_cfg_block_del (vlib_main_t *vm, u8 af, const u8 *addr)
{
  int rv;

  scanguard_cfg_barrier_begin (vm);
  rv = scanguard_block_del (af, addr);
  scanguard_cfg_arc_sync_all (vm);
  scanguard_cfg_barrier_end (vm);
  return rv ? VNET_API_ERROR_NO_SUCH_ENTRY : 0;
}

/* 清空全部封禁项 */
int
scanguard_cfg_block_clear (vlib_main_t *vm)
{
  scanguard_cfg_barrier_begin (vm);
  scanguard_block_clear ();
  scanguard_cfg_arc_sync_all (vm);
  scanguard_cfg_barrier_end (vm);
  return 0;
}

/*
 * 前缀类增删（白名单源 / 保护 / 排除目的 / 服务源）。
 * kind 0..3；af 4 或 6；len 为前缀长度；table_id 在 P1 忽略。
 */
int
scanguard_cfg_prefix (vlib_main_t *vm, u8 is_add, u8 kind, u8 af, u8 len,
		      const u8 *addr)
{
  scanguard_prefix_t p;
  u8 maxlen = af == 4 ? 32 : 128;

  if (kind >= SG_KIND_N || (af != 4 && af != 6) || len > maxlen)
    return VNET_API_ERROR_INVALID_VALUE;
  clib_memset (&p, 0, sizeof (p));
  p.af = af;
  p.len = len;
  clib_memcpy (p.addr, addr, af == 4 ? 4 : 16);

  scanguard_cfg_barrier_begin (vm);
  sg_prefix_change_cfg (kind, &p, is_add);
  scanguard_cfg_barrier_end (vm);
  return 0;
}

/* 前缀表增删（调用方在 barrier 内）：已存在则删除（del）或忽略（add），不存在则新增 */
void
sg_prefix_change_cfg (scanguard_kind_t k, const scanguard_prefix_t *np, int add)
{
  scanguard_main_t *sm = &scanguard_main;
  scanguard_prefix_t *p;
  u32 i;

  vec_foreach_index (i, sm->prefixes[k])
  {
    p = &sm->prefixes[k][i];
    if (p->af == np->af && p->len == np->len &&
	!clib_memcmp (p->addr, np->addr, 16))
      {
	if (!add)
	  vec_delete (sm->prefixes[k], 1, i);
	return;
      }
  }
  if (add)
    vec_add1 (sm->prefixes[k], *np);
}
