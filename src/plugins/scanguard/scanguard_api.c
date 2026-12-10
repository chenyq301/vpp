/*
 * SPDX-License-Identifier: Apache-2.0
 * scanguard_api.c - binary API handlers（M1：配置、查询、统计）
 *
 * 模板：src/plugins/laguard/laguard_api.c
 * 对应设计：07-VPP-SDK接口设计.md §4。
 *
 * 顺序约束（laguard N2）：#define REPLY_MSG_ID_BASE 必须在 include api_helper_macros.h 之前；
 * 生成的 scanguard.api.c 在 handler 之后 include；消息 ID 挂接在 setup_message_id_table()。
 *
 * 字节序：请求字段 ntohl/ntohs 转主机序；应答与事件字段转网络序；u64 用 clib_host_to_net_u64。
 * dump 的 details 用 vl_api_send_msg 逐条投递到请求方注册的客户端，由 stream 的 control_ping 结束。
 */
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/interface.h>
#include <vnet/api_errno.h>
#include <vlibmemory/api.h>
#include <vnet/format_fns.h>
#include <vnet/ip/ip_types_api.h>
#include <scanguard/scanguard.h>
#include <scanguard/scanguard.api_enum.h>
#include <scanguard/scanguard.api_types.h>

#define REPLY_MSG_ID_BASE scanguard_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

/* 从 API 地址结构取出 af（4/6）与地址字节；返回 0 成功 */
static int
sg_addr_from_api (const vl_api_address_t *a, u8 *af, u8 *addr)
{
  clib_memset (addr, 0, 16);
  if (a->af == ADDRESS_IP4)
    {
      *af = 4;
      clib_memcpy (addr, a->un.ip4, 4);
      return 0;
    }
  if (a->af == ADDRESS_IP6)
    {
      *af = 6;
      clib_memcpy (addr, a->un.ip6, 16);
      return 0;
    }
  return -1;
}

/* 把主机地址写入 API 地址结构 */
static void
sg_addr_to_api (vl_api_address_t *a, u8 af, const u8 *addr)
{
  clib_memset (a, 0, sizeof (*a));
  if (af == 4)
    {
      a->af = ADDRESS_IP4;
      clib_memcpy (a->un.ip4, addr, 4);
    }
  else
    {
      a->af = ADDRESS_IP6;
      clib_memcpy (a->un.ip6, addr, 16);
    }
}

/* 把 API 前缀写为插件前缀结构 */
static int
sg_prefix_from_api (const vl_api_prefix_t *p, u8 *af, u8 *len, u8 *addr)
{
  if (sg_addr_from_api (&p->address, af, addr))
    return -1;
  *len = p->len;
  return 0;
}

/* 当前 VPP 中插件可见的已实现检测点掩码 */
static u32
sg_implemented_mask (void)
{
  u32 m = 0;
  int i;

  for (i = 0; i < SG_ATTACK_N; i++)
    if (sg_attack_implemented (i))
      m |= 1u << i;
  return m;
}

/* ---------------- 能力 ---------------- */

static void
vl_api_scanguard_caps_get_t_handler (vl_api_scanguard_caps_get_t *mp)
{
  vl_api_scanguard_caps_get_reply_t *rmp;
  scanguard_main_t *sm = &scanguard_main;
  int rv = 0;

  REPLY_MACRO2 (VL_API_SCANGUARD_CAPS_GET_REPLY, ({
		  rmp->api_version = htonl (1);
		  rmp->implemented_mask = htonl (sg_implemented_mask ());
		  /* bit0 UPRF_GATE（block_allowed 由插件权威校验）；bit2 MANUAL_BLOCK */
		  rmp->features = htonl ((1u << 0) | (1u << 2));
		  rmp->max_blocks = htonl (sm->max_blocks);
		  rmp->n_attacks = SG_ATTACK_N;
		}));
}

/* ---------------- 单个（接口, 检测点） ---------------- */

static void
vl_api_scanguard_attack_set_t_handler (vl_api_scanguard_attack_set_t *mp)
{
  vl_api_scanguard_attack_set_reply_t *rmp;
  scanguard_attack_cfg_t cfg;
  int rv;

  cfg.enabled = mp->enabled;
  cfg.actions = mp->actions;
  cfg.threshold = ntohl (mp->threshold);
  cfg.window_ms = ntohl (mp->window_ms);
  cfg.block_time_s = ntohl (mp->block_time_s);

  rv = scanguard_cfg_attack_set (vlib_get_main (), ntohl (mp->sw_if_index),
				 mp->attack, &cfg);
  REPLY_MACRO (VL_API_SCANGUARD_ATTACK_SET_REPLY);
}

static void
vl_api_scanguard_attack_get_t_handler (vl_api_scanguard_attack_get_t *mp)
{
  vl_api_scanguard_attack_get_reply_t *rmp;
  scanguard_attack_cfg_t cfg;
  int rv;

  rv = scanguard_cfg_attack_get (ntohl (mp->sw_if_index), mp->attack, &cfg);
  REPLY_MACRO2 (VL_API_SCANGUARD_ATTACK_GET_REPLY, ({
		  rmp->enabled = cfg.enabled;
		  rmp->actions = cfg.actions;
		  rmp->threshold = htonl (cfg.threshold);
		  rmp->window_ms = htonl (cfg.window_ms);
		  rmp->block_time_s = htonl (cfg.block_time_s);
		}));
}

/* 遍历接口与检测点，逐条发送 details（stream） */
static void
vl_api_scanguard_attack_dump_t_handler (vl_api_scanguard_attack_dump_t *mp)
{
  scanguard_main_t *sm = &scanguard_main;
  vl_api_registration_t *rp;
  u32 want_sw = ntohl (mp->sw_if_index);
  u32 sw;
  int a;

  rp = vl_api_client_index_to_registration (mp->client_index);
  if (!rp)
    return;
  for (sw = 0; sw < vec_len (sm->ifcfg); sw++)
    {
      if (want_sw != ~0 && sw != want_sw)
	continue;
      if (!vnet_sw_interface_is_api_valid (vnet_get_main (), sw))
	continue;
      for (a = 0; a < SG_ATTACK_N; a++)
	{
	  vl_api_scanguard_attack_details_t *d;
	  scanguard_attack_cfg_t *c;

	  if (mp->attack != 0xff && mp->attack != a)
	    continue;
	  c = &sm->ifcfg[sw].cfg[a];
	  d = vl_msg_api_alloc (sizeof (*d));
	  clib_memset (d, 0, sizeof (*d));
	  d->_vl_msg_id = htons (VL_API_SCANGUARD_ATTACK_DETAILS + sm->msg_id_base);
	  d->context = mp->context;
	  d->sw_if_index = htonl (sw);
	  d->attack = a;
	  d->enabled = c->enabled;
	  d->actions = c->actions;
	  d->threshold = htonl (c->threshold);
	  d->window_ms = htonl (c->window_ms);
	  d->block_time_s = htonl (c->block_time_s);
	  vl_api_send_msg (rp, (u8 *) d);
	}
    }
}

/* ---------------- 接口属性 ---------------- */

static void
vl_api_scanguard_interface_set_t_handler (vl_api_scanguard_interface_set_t *mp)
{
  vl_api_scanguard_interface_set_reply_t *rmp;
  int rv;

  rv = scanguard_cfg_if_block_allowed (vlib_get_main (), ntohl (mp->sw_if_index),
				       mp->block_allowed ? 1 : 0);
  REPLY_MACRO (VL_API_SCANGUARD_INTERFACE_SET_REPLY);
}

static void
vl_api_scanguard_interface_get_t_handler (vl_api_scanguard_interface_get_t *mp)
{
  vl_api_scanguard_interface_get_reply_t *rmp;
  u8 ba = 0;
  int rv;

  rv = scanguard_cfg_if_get (ntohl (mp->sw_if_index), &ba);
  REPLY_MACRO2 (VL_API_SCANGUARD_INTERFACE_GET_REPLY, ({
		  rmp->block_allowed = ba ? 1 : 0;
		}));
}

/* ---------------- 全局 ---------------- */

static void
vl_api_scanguard_global_set_t_handler (vl_api_scanguard_global_set_t *mp)
{
  vl_api_scanguard_global_set_reply_t *rmp;
  int rv;

  rv = scanguard_cfg_global (vlib_get_main (), mp->enforce,
			     ntohl (mp->limit_pps), ntohl (mp->alert_rate_per_s),
			     ntohl (mp->max_blocks));
  REPLY_MACRO (VL_API_SCANGUARD_GLOBAL_SET_REPLY);
}

static void
vl_api_scanguard_global_get_t_handler (vl_api_scanguard_global_get_t *mp)
{
  vl_api_scanguard_global_get_reply_t *rmp;
  scanguard_main_t *sm = &scanguard_main;
  int rv = 0;

  REPLY_MACRO2 (VL_API_SCANGUARD_GLOBAL_GET_REPLY, ({
		  rmp->enforce = sm->enforce;
		  rmp->limit_pps = htonl (sm->limit_pps);
		  rmp->alert_rate_per_s = htonl (sm->alert_rate_per_s);
		  rmp->max_blocks = htonl (sm->max_blocks);
		}));
}

/* ---------------- 前缀 ---------------- */

static void
vl_api_scanguard_prefix_add_del_t_handler (vl_api_scanguard_prefix_add_del_t *mp)
{
  vl_api_scanguard_prefix_add_del_reply_t *rmp;
  u8 af, len, addr[16];
  int rv;

  if (sg_prefix_from_api (&mp->prefix, &af, &len, addr))
    rv = VNET_API_ERROR_INVALID_VALUE;
  else
    rv = scanguard_cfg_prefix (vlib_get_main (), mp->is_add, mp->kind, af, len,
			       addr);
  REPLY_MACRO (VL_API_SCANGUARD_PREFIX_ADD_DEL_REPLY);
}

static void
vl_api_scanguard_prefix_dump_t_handler (vl_api_scanguard_prefix_dump_t *mp)
{
  scanguard_main_t *sm = &scanguard_main;
  vl_api_registration_t *rp;
  scanguard_prefix_t *p;
  int k;

  rp = vl_api_client_index_to_registration (mp->client_index);
  if (!rp)
    return;
  for (k = 0; k < SG_KIND_N; k++)
    {
      if (mp->kind != 0xff && mp->kind != k)
	continue;
      vec_foreach (p, sm->prefixes[k])
      {
	vl_api_scanguard_prefix_details_t *d = vl_msg_api_alloc (sizeof (*d));
	clib_memset (d, 0, sizeof (*d));
	d->_vl_msg_id = htons (VL_API_SCANGUARD_PREFIX_DETAILS + sm->msg_id_base);
	d->context = mp->context;
	d->kind = k;
	d->table_id = 0;
	sg_addr_to_api (&d->prefix.address, p->af, p->addr);
	d->prefix.len = p->len;
	vl_api_send_msg (rp, (u8 *) d);
      }
    }
}

/* ---------------- 人工封禁 ---------------- */

static void
vl_api_scanguard_block_add_del_t_handler (vl_api_scanguard_block_add_del_t *mp)
{
  vl_api_scanguard_block_add_del_reply_t *rmp;
  u8 af, addr[16];
  int rv;

  if (sg_addr_from_api (&mp->addr, &af, addr))
    rv = VNET_API_ERROR_INVALID_VALUE;
  else if (mp->is_add)
    rv = scanguard_cfg_block_add (vlib_get_main (), af, addr,
				  ntohl (mp->timeout_s), mp->permanent ? 1 : 0);
  else
    rv = scanguard_cfg_block_del (vlib_get_main (), af, addr);
  REPLY_MACRO (VL_API_SCANGUARD_BLOCK_ADD_DEL_REPLY);
}

static void
vl_api_scanguard_block_clear_t_handler (vl_api_scanguard_block_clear_t *mp)
{
  vl_api_scanguard_block_clear_reply_t *rmp;
  int rv;

  rv = scanguard_cfg_block_clear (vlib_get_main ());
  REPLY_MACRO (VL_API_SCANGUARD_BLOCK_CLEAR_REPLY);
}

static void
vl_api_scanguard_block_dump_t_handler (vl_api_scanguard_block_dump_t *mp)
{
  scanguard_main_t *sm = &scanguard_main;
  vl_api_registration_t *rp;
  scanguard_block_t *b;
  f64 now = vlib_time_now (sm->vlib_main);

  rp = vl_api_client_index_to_registration (mp->client_index);
  if (!rp)
    return;
  clib_spinlock_lock (&sm->lock);
  pool_foreach (b, sm->blocks)
  {
    vl_api_scanguard_block_details_t *d = vl_msg_api_alloc (sizeof (*d));
    clib_memset (d, 0, sizeof (*d));
    d->_vl_msg_id = htons (VL_API_SCANGUARD_BLOCK_DETAILS + sm->msg_id_base);
    d->context = mp->context;
    d->table_id = 0;
    sg_addr_to_api (&d->addr, b->key.af, b->key.addr);
    d->attack = b->manual ? 0xff : (u8) b->attack;
    d->sw_if_index = htonl (b->manual ? ~0u : b->sw_if_index);
    d->manual = b->manual ? 1 : 0;
    d->permanent = b->expire == 0 ? 1 : 0;
    d->remaining_s = htonl (b->expire > now ? (u32) (b->expire - now) : 0);
    d->blocked = clib_host_to_net_u64 (b->blocked);
    vl_api_send_msg (rp, (u8 *) d);
  }
  clib_spinlock_unlock (&sm->lock);
}

/* ---------------- 统计 ---------------- */

static void
vl_api_scanguard_stats_dump_t_handler (vl_api_scanguard_stats_dump_t *mp)
{
  scanguard_main_t *sm = &scanguard_main;
  vl_api_registration_t *rp;
  u32 want_sw = ntohl (mp->sw_if_index);
  u32 sw;
  u32 a;

  rp = vl_api_client_index_to_registration (mp->client_index);
  if (!rp)
    return;
  for (sw = 0; sw < vec_len (sm->ifcfg); sw++)
    {
      if (want_sw != ~0 && sw != want_sw)
	continue;
      if (!vnet_sw_interface_is_api_valid (vnet_get_main (), sw))
	continue;
      for (a = 0; a <= SG_CTR_MANUAL; a++)
	{
	  scanguard_counters_t *c;
	  vl_api_scanguard_stats_details_t *d;

	  if (mp->attack != 0xff && mp->attack != a)
	    continue;
	  c = &sm->ctrs[sw * SG_CTR_STRIDE + a];
	  d = vl_msg_api_alloc (sizeof (*d));
	  clib_memset (d, 0, sizeof (*d));
	  d->_vl_msg_id = htons (VL_API_SCANGUARD_STATS_DETAILS + sm->msg_id_base);
	  d->context = mp->context;
	  d->sw_if_index = htonl (sw);
	  d->attack = a;
	  d->enabled = (a < SG_ATTACK_N) ? sm->ifcfg[sw].cfg[a].enabled : 0;
	  d->hits = clib_host_to_net_u64 (c->hits);
	  d->blocked = clib_host_to_net_u64 (c->blocked);
	  d->dropped = clib_host_to_net_u64 (c->dropped);
	  d->limited = clib_host_to_net_u64 (c->limited);
	  d->copied = clib_host_to_net_u64 (c->copied);
	  d->alerted = clib_host_to_net_u64 (c->alerted);
	  d->alert_dropped = clib_host_to_net_u64 (c->alert_dropped);
	  vl_api_send_msg (rp, (u8 *) d);
	}
    }
}

/* ---------------- 注册 ---------------- */

#include <scanguard/scanguard.api.c>

static clib_error_t *
scanguard_api_hookup (vlib_main_t *vm)
{
  scanguard_main.msg_id_base = setup_message_id_table ();
  (void) vm;
  return 0;
}

VLIB_API_INIT_FUNCTION (scanguard_api_hookup);
