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
  vec_validate (pm->itf_stats, sw_if_index);

  if (!pm->itf_action[sw_if_index])
    {
      pm->itf_action[sw_if_index] =
	clib_mem_alloc_aligned (L2_PUNT_MAX_CLASS, CLIB_CACHE_LINE_BYTES);
      clib_memset (pm->itf_action[sw_if_index], L2_PUNT_API_ACTION_FWD,
		   L2_PUNT_MAX_CLASS);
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
 * 按目标 MAC + ethertype/LLC 判定报文属于哪个分类。
 *
 * 返回 -1 表示不匹配任何需要上送的分类。
 */
int
l2_punt_classify (const u8 * dst_mac, u16 ethertype_or_llc, u16 vlan)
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
	    return cls;
	  continue;
	}
      if (clib_memcmp (dst_mac, pm->class_dst_mac[cls], 6) != 0)
	continue;
      /* BPDU 用 LLC DSAP 0x42 区分，其余用 ethertype。 */
      if (cls == L2_PUNT_API_CLASS_BPDU)
	{
	  if (ethertype_or_llc == 0x42)
	    return cls;
	}
      else if (pm->class_dst_mac[cls][0] != 0)
	{
	  /* 内置分类的 MAC 有效即视为匹配（ethertype 由 MAC 唯一确定）。 */
	  return cls;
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
      return L2_PUNT_API_CLASS_OTHER;
    }

  return -1;
}

/*
 * 添加/删除自定义规则。返回 0 成功，-1 失败。
 */
int
l2_punt_class_dst_add_del (u8 cls, int is_add, const u8 * dst_mac,
			   const u8 * mac_mask, u8 mask_valid, u16 ethertype,
			   u16 vlan)
{
  l2_punt_main_t *pm = &l2_punt_main;
  int i;

  if (cls >= L2_PUNT_MAX_CLASS)
    return -1;

  /* 先找已有条目（用于删除或更新）。 */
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
	      clib_memset (d, 0, sizeof (*d));
	      return 0;
	    }
	  clib_memcpy (d->mac_mask, mac_mask, 6);
	  d->mac_mask_valid = mask_valid;
	  return 0;
	}
    }

  if (!is_add)
    return -1;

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
      d->used = 1;
      return 0;
    }

  return -1;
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
  int cls;

  for (cls = 0; cls < L2_PUNT_MAX_CLASS; cls++)
    if (pm->global_action[cls] != L2_PUNT_API_ACTION_FWD ||
	(pm->itf_action && sw_if_index < vec_len (pm->itf_action) &&
	 pm->itf_action[sw_if_index] &&
	 pm->itf_action[sw_if_index][cls] != L2_PUNT_API_ACTION_FWD))
      need = 1;

  (void) vnet_l2_feature_enable_disable ("l2-input-nonip",
					 "l2-punt-input", sw_if_index,
					 need, 0, 0);
}

/*
 * fd.io coding-style-patch-verification: ON
 *
 * Local Variables:
 * eval: (c-set-style "gnu")
 * End:
 */
