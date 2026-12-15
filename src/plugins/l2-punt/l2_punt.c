/*
 * Copyright (c) 2026
 * SPDX-License-Identifier: Apache-2.0
 *
 * l2_punt.c - 插件配置管理（动作表、统计表、feature 启用）
 */

#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/l2/l2_input.h>
#include <vnet/l2/l2_in_out_feat_arc.h>
#include <vnet/format_fns.h>

#include <l2-punt/l2_punt.h>

static l2_punt_stats_t *
l2_punt_get_stats (l2_punt_main_t * pm, u32 sw_if_index, u8 cls)
{
  if (!pm->itf_stats)
    return NULL;
  if (sw_if_index >= vec_len (pm->itf_stats))
    return NULL;
  if (!pm->itf_stats[sw_if_index])
    return NULL;
  return &pm->itf_stats[sw_if_index][cls];
}

l2_punt_stats_t *
l2_punt_stats_get (u32 sw_if_index, u8 cls)
{
  return l2_punt_get_stats (&l2_punt_main, sw_if_index, cls);
}

/*
 * 确保二维表已分配到 sw_if_index。
 */
static void
l2_punt_ensure_itf (l2_punt_main_t * pm, u32 sw_if_index)
{
  u32 i;

  vec_validate (pm->itf_action, sw_if_index);
  vec_validate (pm->itf_reason_action, sw_if_index);
  vec_validate (pm->itf_stats, sw_if_index);

  if (!pm->itf_action[sw_if_index])
    {
      pm->itf_action[sw_if_index] =
	clib_mem_alloc_aligned (L2_PUNT_MAX_CLASS, CLIB_CACHE_LINE_BYTES);
      clib_memset (pm->itf_action[sw_if_index], L2_PUNT_API_ACTION_FWD,
		   L2_PUNT_MAX_CLASS);
    }
  if (!pm->itf_reason_action[sw_if_index])
    {
      /* per-port × reason 表：初始全 UNSET（继承 class/全局默认）。 */
      pm->itf_reason_action[sw_if_index] =
	clib_mem_alloc_aligned (L2_PUNT_REASON_MAX, CLIB_CACHE_LINE_BYTES);
      clib_memset (pm->itf_reason_action[sw_if_index],
		   L2_PUNT_REASON_ACTION_UNSET, L2_PUNT_REASON_MAX);
    }
  if (!pm->itf_stats[sw_if_index])
    {
      pm->itf_stats[sw_if_index] =
	clib_mem_alloc_aligned (sizeof (l2_punt_stats_t) *
				L2_PUNT_MAX_CLASS, CLIB_CACHE_LINE_BYTES);
      clib_memset (pm->itf_stats[sw_if_index], 0,
		   sizeof (l2_punt_stats_t) * L2_PUNT_MAX_CLASS);
    }
  (void) i;
}

/*
 * 查询某接口某分类的生效动作。
 *
 * 优先级：接口级配置 > 全局默认。
 */
u8
l2_punt_action_get (u32 sw_if_index, u8 cls)
{
  l2_punt_main_t *pm = &l2_punt_main;

  if (cls >= L2_PUNT_MAX_CLASS)
    return L2_PUNT_API_ACTION_FWD;

  if (pm->itf_action && sw_if_index < vec_len (pm->itf_action) &&
      pm->itf_action[sw_if_index] &&
      pm->itf_action[sw_if_index][cls] != L2_PUNT_API_ACTION_FWD)
    return pm->itf_action[sw_if_index][cls];

  return pm->global_action[cls];
}

/*
 * 查询某接口某 reason 的生效动作。
 *
 * 优先级：per-port reason 规则 > per-port class 规则 > 全局 class 默认。
 * 说明：reason 表按 (sw_if_index, reason) 查，reason 可为协议 reason（0..5）、
 *       other（6）或自定义 reason（65..320）；cls 用于回退时定位 class 规则。
 */
u8
l2_punt_reason_action_get (u32 sw_if_index, u16 reason, u8 cls)
{
  l2_punt_main_t *pm = &l2_punt_main;

  if (cls >= L2_PUNT_MAX_CLASS)
    return L2_PUNT_API_ACTION_FWD;

  if (reason < L2_PUNT_REASON_MAX && pm->itf_reason_action &&
      sw_if_index < vec_len (pm->itf_reason_action) &&
      pm->itf_reason_action[sw_if_index] &&
      pm->itf_reason_action[sw_if_index][reason] !=
	L2_PUNT_REASON_ACTION_UNSET)
    return pm->itf_reason_action[sw_if_index][reason];

  return l2_punt_action_get (sw_if_index, cls);
}

/*
 * 接口级动作设置。
 */
void
l2_punt_itf_class_set (u32 sw_if_index, u8 cls, u8 action, u8 enable)
{
  l2_punt_main_t *pm = &l2_punt_main;

  if (cls >= L2_PUNT_MAX_CLASS)
    return;
  l2_punt_ensure_itf (pm, sw_if_index);
  pm->itf_action[sw_if_index][cls] =
    enable ? action : L2_PUNT_API_ACTION_FWD;
}

/*
 * per-port × reason 动作设置。
 *
 * enable=true：写 itf_reason_action[sw][reason] = action；
 * enable=false：清除该 (port, reason) 规则（置 UNSET，回退 class/全局）。
 */
void
l2_punt_itf_reason_set (u32 sw_if_index, u16 reason, u8 action, u8 enable)
{
  l2_punt_main_t *pm = &l2_punt_main;

  if (reason >= L2_PUNT_REASON_MAX)
    return;
  if (enable && action >= L2_PUNT_API_ACTION_FORWARD_TO_CPU + 1)
    return;
  l2_punt_ensure_itf (pm, sw_if_index);
  pm->itf_reason_action[sw_if_index][reason] =
    enable ? action : L2_PUNT_REASON_ACTION_UNSET;
}

/* 查询某接口某 reason 的显式配置值（UNSET=未配置）。 */
u8
l2_punt_itf_reason_get (u32 sw_if_index, u16 reason)
{
  l2_punt_main_t *pm = &l2_punt_main;

  if (reason >= L2_PUNT_REASON_MAX || !pm->itf_reason_action ||
      sw_if_index >= vec_len (pm->itf_reason_action) ||
      !pm->itf_reason_action[sw_if_index])
    return L2_PUNT_REASON_ACTION_UNSET;
  return pm->itf_reason_action[sw_if_index][reason];
}

/* 某接口是否配置了任意 per-port reason 规则。 */
int
l2_punt_itf_has_reason_rules (u32 sw_if_index)
{
  l2_punt_main_t *pm = &l2_punt_main;
  u16 r;

  if (!pm->itf_reason_action || sw_if_index >= vec_len (pm->itf_reason_action) ||
      !pm->itf_reason_action[sw_if_index])
    return 0;
  for (r = 0; r < L2_PUNT_REASON_MAX; r++)
    if (pm->itf_reason_action[sw_if_index][r] != L2_PUNT_REASON_ACTION_UNSET)
      return 1;
  return 0;
}

/*
 * 全局默认动作设置。
 */
void
l2_punt_global_class_set (u8 cls, u8 action, u8 enable)
{
  l2_punt_main_t *pm = &l2_punt_main;

  if (cls >= L2_PUNT_MAX_CLASS)
    return;
  pm->global_action[cls] = enable ? action : L2_PUNT_API_ACTION_FWD;
}

/*
 * 按目标 MAC + ethertype/LLC 判定报文分类（cls 0..6）与 reason（u16）。
 *
 * 内置分类：cls=0..5，reason=cls；命中 OTHER 自定义规则：cls=6，
 * reason=该规则的 reason_id（未绑定则 reason=6）。返回 -1 不匹配。
 */
int
l2_punt_classify_ex (const u8 * dst_mac, u16 ethertype_or_llc, u16 vlan,
		     u8 * cls_out, u16 * reason_out)
{
  l2_punt_main_t *pm = &l2_punt_main;
  int cls;
  int i;

  /* 先匹配内置分类。 */
  for (cls = 0; cls < L2_PUNT_MAX_CLASS; cls++)
    {
      if (cls == L2_PUNT_API_CLASS_OTHER)
	continue;
      /*
       * ARP 没有固定组播目的 MAC（请求是广播，应答是单播），
       * 只能按 ethertype 0x0806 匹配。
       */
      if (cls == L2_PUNT_API_CLASS_ARP)
	{
	  if (ethertype_or_llc == 0x0806)
	    goto match;
	  continue;
	}
      if (clib_memcmp (dst_mac, pm->class_dst_mac[cls], 6) != 0)
	continue;
      /* BPDU 用 LLC DSAP 0x42 区分，其余用 ethertype。 */
      if (cls == L2_PUNT_API_CLASS_BPDU)
	{
	  if (ethertype_or_llc == 0x42)
	    goto match;
	}
      else if (pm->class_dst_mac[cls][0] != 0)
	{
	  /* 内置分类的 MAC 有效即视为匹配（ethertype 由 MAC 唯一确定）。 */
	  goto match;
	}
    }

  /* 再匹配自定义规则。 */
  for (i = 0; i < L2_PUNT_MAX_DST; i++)
    {
      l2_punt_dst_t *d = &pm->dst[L2_PUNT_API_CLASS_OTHER][i];
      if (!d->used)
	continue;
      if (d->ethertype != 0xFFFF && d->ethertype != ethertype_or_llc)
	continue;
      if (d->vlan != 0xFFFF && d->vlan != vlan)
	continue;
      if (d->mac_mask_valid)
	{
	  int j;
	  for (j = 0; j < 6; j++)
	    if ((dst_mac[j] & d->mac_mask[j]) !=
		(d->dst_mac[j] & d->mac_mask[j]))
	      break;
	  if (j != 6)
	    continue;
	}
      else if (clib_memcmp (dst_mac, d->dst_mac, 6) != 0)
	continue;
      if (cls_out)
	*cls_out = L2_PUNT_API_CLASS_OTHER;
      if (reason_out)
	*reason_out = d->reason_id ? d->reason_id :
	  L2_PUNT_REASON_ANON_OTHER;
      return L2_PUNT_API_CLASS_OTHER;
    }

  return -1;

match:
  if (cls_out)
    *cls_out = (u8) cls;
  if (reason_out)
    *reason_out = (u16) cls;
  return cls;
}

/* 兼容旧接口：仅返回 cls（OTHER 返回 6，不返回规则 reason）。 */
int
l2_punt_classify (const u8 * dst_mac, u16 ethertype_or_llc, u16 vlan)
{
  return l2_punt_classify_ex (dst_mac, ethertype_or_llc, vlan, 0, 0);
}

/* 自定义 reason（65..320）位图分配/释放。 */
int
l2_punt_reason_alloc (u16 * reason_out)
{
  l2_punt_main_t *pm = &l2_punt_main;
  u32 w, b;

  if (!reason_out)
    return -1;
  for (w = 0; w < 4; w++)
    {
      if (~pm->custom_reason_bitmap[w] == 0)
	continue;
      for (b = 0; b < 64; b++)
	{
	  u64 bit = (u64) 1 << b;
	  if (pm->custom_reason_bitmap[w] & bit)
	    continue;
	  pm->custom_reason_bitmap[w] |= bit;
	  *reason_out = (u16) (L2_PUNT_REASON_CUSTOM_BASE + w * 64 + b);
	  return 0;
	}
    }
  return -1;			/* 256 个自定义 reason 已满 */
}

void
l2_punt_reason_free (u16 reason)
{
  l2_punt_main_t *pm = &l2_punt_main;
  u32 idx;

  if (reason < L2_PUNT_REASON_CUSTOM_BASE || reason >= L2_PUNT_REASON_MAX)
    return;
  idx = reason - L2_PUNT_REASON_CUSTOM_BASE;
  pm->custom_reason_bitmap[idx / 64] &= ~((u64) 1 << (idx % 64));
}

/* reason_id 合法性：0 或 65..320。 */
static int
reason_id_valid (u16 reason)
{
  return reason == 0 || (reason >= L2_PUNT_REASON_CUSTOM_BASE &&
			 reason < L2_PUNT_REASON_MAX);
}

/*
 * 添加/删除自定义规则（带 reason 绑定）。返回 0 成功，-1 失败。
 *
 *   is_add=1:
 *     - reason_id==0：自动分配 65..320（若匹配键已有规则且已绑定，
 *       返回其已有 reason；否则分配新 reason）。
 *     - reason_id!=0（65..320）：指定/改绑该 reason（旧 reason 释放）。
 *     - 同一 reason 不可被两条规则绑定（若被占用返回失败）。
 *     - 成功后 *out_reason_id = 该规则的 reason（is_add=0 时写 0）。
 *   is_add=0:
 *     - 匹配键 + （reason_id==0 或 reason 相同）的规则删除并释放其 reason。
 */
int
l2_punt_class_dst_add_del_ex (u8 cls, int is_add, const u8 * dst_mac,
			      const u8 * mac_mask, u8 mask_valid,
			      u16 ethertype, u16 vlan, u16 reason_id,
			      u16 * out_reason_id)
{
  l2_punt_main_t *pm = &l2_punt_main;
  int i;

  if (out_reason_id)
    *out_reason_id = 0;
  if (cls >= L2_PUNT_MAX_CLASS)
    return -1;
  if (!reason_id_valid (reason_id))
    return -1;
  if (cls != L2_PUNT_API_CLASS_OTHER && reason_id != 0)
    return -1;			/* 只有 OTHER 自定义规则可绑定 reason */

  /* 查找匹配键已有条目。 */
  for (i = 0; i < L2_PUNT_MAX_DST; i++)
    {
      l2_punt_dst_t *d = &pm->dst[cls][i];
      if (!d->used)
	continue;
      if (clib_memcmp (d->dst_mac, dst_mac, 6) == 0 &&
	  d->ethertype == ethertype && d->vlan == vlan)
	{
	  if (!is_add)
	    {
	      if (reason_id != 0 && d->reason_id != reason_id)
		continue;	/* 按 reason 精确删除：不匹配则继续找 */
	      l2_punt_reason_free (d->reason_id);
	      clib_memset (d, 0, sizeof (*d));
	      return 0;
	    }
	  /* 更新已有规则：掩码 + reason 绑定。 */
	  clib_memcpy (d->mac_mask, mac_mask, 6);
	  d->mac_mask_valid = mask_valid;
	  if (reason_id != 0)
	    {
	      if (d->reason_id != reason_id)
		{
		  l2_punt_reason_free (d->reason_id);
		  d->reason_id = reason_id;
		}
	    }
	  else if (d->reason_id == 0)
	    {
	      u16 r;
	      if (l2_punt_reason_alloc (&r) == 0)
		d->reason_id = r;
	      /* 分配失败则保持未绑定（reason=6），不阻断规则更新 */
	    }
	  if (out_reason_id)
	    *out_reason_id = d->reason_id ? d->reason_id :
	      L2_PUNT_REASON_ANON_OTHER;
	  return 0;
	}
    }

  if (!is_add)
    return -1;

  /* 新增规则：分配/使用 reason。 */
  {
    u16 r = reason_id;
    int j;

    if (r == 0)
      {
	if (l2_punt_reason_alloc (&r) != 0)
	  r = 0;		/* 无空闲：接受规则但匿名（reason=6），兼容旧行为 */
      }
    else
      {
	/* 检查该 reason 是否已被另一条规则占用。 */
	for (j = 0; j < L2_PUNT_MAX_DST; j++)
	  {
	    l2_punt_dst_t *o = &pm->dst[cls][j];
	    if (o->used && o->reason_id == r)
	      return -1;
	  }
      }

    for (i = 0; i < L2_PUNT_MAX_DST; i++)
      {
	l2_punt_dst_t *d = &pm->dst[cls][i];
	if (d->used)
	  continue;
	clib_memcpy (d->dst_mac, dst_mac, 6);
	clib_memcpy (d->mac_mask, mac_mask, 6);
	d->mac_mask_valid = mask_valid;
	d->ethertype = ethertype;
	d->vlan = vlan;
	d->reason_id = r;
	d->used = 1;
	if (out_reason_id)
	  *out_reason_id = r ? r : L2_PUNT_REASON_ANON_OTHER;
	return 0;
      }
    l2_punt_reason_free (r);
    return -1;			/* 表满（64 条） */
  }
}

int
l2_punt_class_dst_add_del (u8 cls, int is_add, const u8 * dst_mac,
			   const u8 * mac_mask, u8 mask_valid, u16 ethertype,
			   u16 vlan)
{
  return l2_punt_class_dst_add_del_ex (cls, is_add, dst_mac, mac_mask,
				       mask_valid, ethertype, vlan, 0, 0);
}

/*
 * 逐口启用/停用本插件的 feature。
 *
 * 为什么必须显式启用：
 *   l2-input-nonip 弧是"按接口启用"的。只有调了
 *   vnet_l2_feature_enable_disable()，该接口的报文才会进入弧；
 *   否则 l2-input 走位图模式，本节点根本不会被调用。
 *
 * 该封装内部会自动维护 l2-input 的 INPUT_FEAT_ARC 位（见
 * vnet_l2_feature_enable_disable 的实现），因此不需要额外调用
 * l2input_intf_bitmap_enable()。
 */
void
l2_punt_update_itf_features (u32 sw_if_index)
{
  l2_punt_main_t *pm = &l2_punt_main;
  int need = 0;
  int need_arp = 0;
  int cls;
  u16 r;

  for (cls = 0; cls < L2_PUNT_MAX_CLASS; cls++)
    if (pm->global_action[cls] != L2_PUNT_API_ACTION_FWD ||
	(pm->itf_action && sw_if_index < vec_len (pm->itf_action) &&
	 pm->itf_action[sw_if_index] &&
	 pm->itf_action[sw_if_index][cls] != L2_PUNT_API_ACTION_FWD))
      need = 1;

  /*
   * per-port × reason 规则：任一 reason 规则为非 FWD 时需要 l2-input-nonip
   * 弧；ARP(5) 规则为非 FWD 时还需要 arp 弧（三层口 ARP 走 arp feature 弧）。
   */
  if (pm->itf_reason_action && sw_if_index < vec_len (pm->itf_reason_action) &&
      pm->itf_reason_action[sw_if_index])
    {
      for (r = 0; r < L2_PUNT_REASON_MAX; r++)
	{
	  u8 a = pm->itf_reason_action[sw_if_index][r];
	  if (a == L2_PUNT_REASON_ACTION_UNSET ||
	      a == L2_PUNT_API_ACTION_FWD)
	    continue;
	  need = 1;
	  if (r == L2_PUNT_API_CLASS_ARP)
	    need_arp = 1;
	}
    }

  /*
   * 三层口/SVI 的 ARP：挂在 VPP "arp" feature 弧（runs_before arp-reply），
   * 需要同时看 per-port reason 的 ARP 规则和全局/接口 ARP 动作。
   */
  if (l2_punt_reason_action_get (sw_if_index, L2_PUNT_API_CLASS_ARP,
				L2_PUNT_API_CLASS_ARP) != L2_PUNT_API_ACTION_FWD)
    need_arp = 1;

  /*
   * 幂等去重：vnet_feature_enable_disable_with_index() 在 enable=1 时每次都会
   * vnet_config_add_feature（vec_add 不去重），重复调用会把同一个 feature
   * 叠加到弧上（feature_count 累加、cfg 出现多份 l2-punt-input），
   * 禁用时也只删一份。这里只在状态变化时调用启用/禁用。
   */
  /*
   * 注意：vnet_feature_is_enabled() 返回的是"是否配置/0/错误码(负数)"，
   * 0 表示未启用，负数才表示错误；这里统一用 (> 0) 判断已启用。
   */
  if (!(vnet_feature_is_enabled ("l2-input-nonip", "l2-punt-input",
				 sw_if_index) > 0) != !need)
    (void) vnet_l2_feature_enable_disable ("l2-input-nonip",
					   "l2-punt-input", sw_if_index,
					   need, 0, 0);
  /*
   * vnet_l2_feature_enable_disable() 只在弧的 have-features 状态"变化"时
   * 才去置/清 l2-input 位图里的 INPUT_FEAT_ARC 位。若该位此前被其它路径
   * 清掉（例如 set_int_l2_mode(MODE_L3) 的 feature_bitmap 赋值），
   * feature 配置仍在（had==has==true），位图位就再也回不来，l2-input
   * 会绕过 l2-input-nonip 弧（LACP/LLDP/BPDU 上送失败）。
   * 这里显式按 need 同步该位，保证弧一定被进入（need=false 时清除）。
   */
  l2input_intf_bitmap_enable (sw_if_index, L2INPUT_FEAT_INPUT_FEAT_ARC,
			      need ? 1 : 0);
  /*
   * arp 弧的 feature 只能给"接口存在且有效"的 sw_if_index 启用；VAPI 层
   * 已校验 sw_if_index。这里直接用 vnet_feature_enable_disable（arp 弧不是
   * l2 子弧，不需要 l2input bitmap）。
   */
  if (!(vnet_feature_is_enabled ("arp", "l2-punt-input", sw_if_index) > 0) !=
      !need_arp)
    (void) vnet_feature_enable_disable ("arp", "l2-punt-input", sw_if_index,
					need_arp, 0, 0);
}

/*
 * fd.io coding-style-patch-verification: ON
 *
 * Local Variables:
 * eval: (c-set-style "gnu")
 * End:
 */
