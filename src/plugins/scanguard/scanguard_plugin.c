/*
 * SPDX-License-Identifier: Apache-2.0
 * scanguard_plugin.c - 插件注册、初始化、特征弧、名称表、前缀与封禁基础操作
 *
 * 初始化顺序：
 *   1) 全局锁与状态哈希表（源表 / 封禁表 / 目的速率表）；
 *   2) 读取环境变量 SCANGUARD_ALLOW_CLI_SET（设计 §10.3 的 C4 约定）；
 *   3) 特征弧注册（ip4-unicast，见 VNET_FEATURE_INIT）。
 */
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/feature/feature.h>
#include <vnet/plugin/plugin.h>
#include <vlib/unix/plugin.h>
#include <urpf/urpf.h>
#include <scanguard/scanguard.h>

/* ---------------- 特征弧注册（设计 §3.2） ---------------- */

/* 顺序：先于 ACL 计数，使被 ACL 拒绝的扫描仍被统计；先于 ip4-lookup 决定去向 */
VNET_FEATURE_INIT (scanguard_ip4_feature, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "scanguard-ip4",
  .runs_before = VNET_FEATURES ("acl-plugin-in-ip4-fa", "ip4-lookup"),
};

scanguard_main_t scanguard_main;

/* 检测点名称表（CLI 用；与设计 §2 的 S01–S19 对应） */
static const char *scanguard_names[SG_ATTACK_N] = {
  [SG_ATTACK_H_ADDR_TCP] = "h-addr-tcp",
  [SG_ATTACK_H_ADDR_UDP] = "h-addr-udp",
  [SG_ATTACK_H_ADDR_ICMP] = "h-addr-icmp",
  [SG_ATTACK_V_PORT_TCP] = "v-port-tcp",
  [SG_ATTACK_V_PORT_UDP] = "v-port-udp",
  [SG_ATTACK_PROTO_SCAN] = "proto-scan",
  [SG_ATTACK_TCP_NULL] = "tcp-null",
  [SG_ATTACK_TCP_FIN] = "tcp-fin",
  [SG_ATTACK_TCP_XMAS] = "tcp-xmas",
  [SG_ATTACK_TCP_SYNFIN] = "tcp-synfin",
  [SG_ATTACK_TCP_SYNRST] = "tcp-synrst",
  [SG_ATTACK_TCP_MAIMON] = "tcp-maimon",
  [SG_ATTACK_TCP_ACK_UNSOL] = "tcp-ack-unsol",
  [SG_ATTACK_TCP_BAD_HDR] = "tcp-bad-hdr",
  [SG_ATTACK_HALFOPEN_RST] = "halfopen-rst",
  [SG_ATTACK_CLOSED_FB] = "closed-fb",
  [SG_ATTACK_SLOW_H_ADDR] = "slow-h-addr",
  [SG_ATTACK_SLOW_V_PORT] = "slow-v-port",
  [SG_ATTACK_SYN_FLOOD_DST] = "syn-flood-dst",
};

/* 返回检测点名称；越界返回 "unknown" */
const char *
scanguard_attack_name (int attack)
{
  if (attack < 0 || attack >= SG_ATTACK_N)
    return "unknown";
  return scanguard_names[attack];
}

/* 按名称或编号查找检测点：接受 "S01"（大写 S + 两位数字）或 "1".."19"，也接受名称 */
int
scanguard_attack_from_name (const char *name, u32 *attack)
{
  int i;
  const char *p = name;
  u32 n = 0;

  if (name[0] == 'S' && name[1] >= '0' && name[1] <= '9')
    {
      p = name + 1;
      while (*p >= '0' && *p <= '9')
	n = n * 10 + (*p++ - '0');
      if (*p || n < 1 || n > SG_ATTACK_N)
	return -1;
      *attack = n - 1;
      return 0;
    }
  if (name[0] >= '0' && name[0] <= '9')
    {
      while (*p >= '0' && *p <= '9')
	n = n * 10 + (*p++ - '0');
      if (*p || n < 1 || n > SG_ATTACK_N)
	return -1;
      *attack = n - 1;
      return 0;
    }
  for (i = 0; i < SG_ATTACK_N; i++)
    if (!strcmp (name, scanguard_names[i]))
      {
	*attack = i;
	return 0;
      }
  return -1;
}

/* 解析动作列表，如 "alert,drop"；"none" 表示 0 */
int
scanguard_actions_parse (const char *s, u8 *actions)
{
  u8 a = 0;
  char buf[128];
  char *tok, *save = NULL;

  if (strlen (s) >= sizeof (buf))
    return -1;
  strcpy (buf, s);
  for (tok = strtok_r (buf, ",", &save); tok; tok = strtok_r (NULL, ",", &save))
    {
      if (!strcmp (tok, "none"))
	continue;
      else if (!strcmp (tok, "alert"))
	a |= SG_ACTION_ALERT;
      else if (!strcmp (tok, "drop"))
	a |= SG_ACTION_DROP;
      else if (!strcmp (tok, "block"))
	a |= SG_ACTION_BLOCK;
      else if (!strcmp (tok, "limit"))
	a |= SG_ACTION_LIMIT;
      else if (!strcmp (tok, "copy"))
	a |= SG_ACTION_COPY_TO_CPU;
      else
	return -1;
    }
  *actions = a;
  return 0;
}

/* ---------------- 前缀匹配（白名单 / 保护 / 排除目的 / 服务源） ---------------- */

/* 地址是否落在任一前缀内（逐条比较，P1 线性扫描；设计 L9 待压测） */
int
scanguard_prefix_match (scanguard_kind_t kind, u8 af, const u8 *addr)
{
  scanguard_prefix_t *p;
  scanguard_main_t *sm = &scanguard_main;

  vec_foreach (p, sm->prefixes[kind])
  {
    u8 bytes, bits, i, ok = 1;
    u8 len = p->len;

    if (p->af != af)
      continue;
    bytes = af == 4 ? 4 : 16;
    if (len > bytes * 8)
      continue;
    for (i = 0; i < len / 8 && ok; i++)
      if (addr[i] != p->addr[i])
	ok = 0;
    bits = len % 8;
    if (ok && bits)
      {
	u8 mask = (u8) (0xff << (8 - bits));
	if ((addr[len / 8] & mask) != (p->addr[len / 8] & mask))
	  ok = 0;
      }
    if (ok)
      return 1;
  }
  return 0;
}

/* ---------------- uRPF 状态查询（block_allowed 的 VPP 侧权威校验，N2） ---------------- */

/* urpf 模式查询函数类型（由 urpf 插件导出，见 urpf.c 的 urpf_get_mode） */
typedef urpf_mode_t (scanguard_urpf_get_mode_fn_t) (ip_address_family_t af,
						  vlib_dir_t dir,
						  u32 sw_if_index);

/* 返回 1 表示 ip4 入向 uRPF 为 strict；urpf 未加载或未启用返回 0 */
int
scanguard_urpf_strict_enabled (u32 sw_if_index)
{
  scanguard_urpf_get_mode_fn_t *fn;

  fn = (scanguard_urpf_get_mode_fn_t *)
    vlib_get_plugin_symbol ("urpf_plugin.so", "urpf_get_mode");
  if (!fn)
    return 0;
  return fn (AF_IP4, VLIB_RX, sw_if_index) == URPF_MODE_STRICT;
}

/* ---------------- 配置屏障（设计 §5.2：配置变更在 barrier 内完成） ---------------- */

void
scanguard_cfg_barrier_begin (vlib_main_t *vm)
{
  vlib_worker_thread_barrier_sync (vm);
}

void
scanguard_cfg_barrier_end (vlib_main_t *vm)
{
  vlib_worker_thread_barrier_release (vm);
}

/* 确保接口的配置与计数向量已分配（调用方必须处于 barrier 内） */
int
scanguard_cfg_ensure_if (vlib_main_t *vm, u32 sw_if_index)
{
  scanguard_main_t *sm = &scanguard_main;

  (void) vm;
  vec_validate (sm->ifcfg, sw_if_index);
  vec_validate (sm->ctrs, (sw_if_index + 1) * SG_CTR_STRIDE - 1);
  return 0;
}

/* 特征弧挂接条件（设计 §3.2 与 manual 封禁的生效要求）：
 *   接口有任何使能的检测点，或 enforce 非 off 且存在封禁项（人工封禁在被保护接口上生效）。
 * 调用方在 barrier 内。 */
static u8
scanguard_arc_wanted (scanguard_if_cfg_t *ic)
{
  scanguard_main_t *sm = &scanguard_main;

  if (ic->any_enabled)
    return 1;
  return sm->enforce != SG_ENFORCE_OFF && pool_elts (sm->blocks) > 0;
}

/* 根据挂接条件挂接或摘除 ip4-unicast 特征弧（设计 U3：无接口总开关） */
void
scanguard_cfg_arc_sync (vlib_main_t *vm, u32 sw_if_index)
{
  scanguard_main_t *sm = &scanguard_main;
  scanguard_if_cfg_t *ic;
  u8 want;

  (void) vm;
  if (sw_if_index >= vec_len (sm->ifcfg))
    return;
  ic = &sm->ifcfg[sw_if_index];
  want = scanguard_arc_wanted (ic);
  if (want == ic->arc_on)
    return;
  vnet_feature_enable_disable ("ip4-unicast", "scanguard-ip4", sw_if_index,
			       want, 0, 0);
  ic->arc_on = want;
}

/* 对全部已配置接口重新同步挂接（enforce 切换、封禁增删后调用；调用方在 barrier 内） */
void
scanguard_cfg_arc_sync_all (vlib_main_t *vm)
{
  scanguard_main_t *sm = &scanguard_main;
  u32 i;

  for (i = 0; i < vec_len (sm->ifcfg); i++)
    scanguard_cfg_arc_sync (vm, i);
}

/* ---------------- 封禁表基础操作（数据面与 CLI 共用，调用方持有 lock） ---------------- */

/* 查询封禁项；过期的自动项在此惰性删除。返回 NULL 表示未命中。 */
static scanguard_block_t *
sg_block_lookup_locked (u8 af, const u8 *addr, f64 now)
{
  scanguard_main_t *sm = &scanguard_main;
  scanguard_key_t key = { 0 };
  uword v;

  key.af = af;
  clib_memcpy (key.addr, addr, af == 4 ? 4 : 16);
  v = sg_hget (sm->block_hash, &key);
  if (!v)
    return NULL;
  scanguard_block_t *b = pool_elt_at_index (sm->blocks, v - 1);
  if (b->expire != 0 && now >= b->expire)
    {
      if (!b->manual)
	sm->n_blocks_auto--;
      hash_unset_mem (sm->block_hash, &key);
      pool_put (sm->blocks, b);
      return NULL;
    }
  return b;
}

/* 数据面自动封禁：已存在则刷新到期时间（不叠加），否则在容量内新增。
 * 返回 1 表示封禁已生效（新增或刷新），0 表示表满未写入（调用方须降级为告警）。 */
int
scanguard_block_add_auto (u8 af, const u8 *addr, u32 attack, u32 sw_if_index,
			  f64 now, u32 block_time_s)
{
  scanguard_main_t *sm = &scanguard_main;
  scanguard_block_t *b;
  scanguard_key_t key = { 0 };

  b = sg_block_lookup_locked (af, addr, now);
  if (b)
    {
      if (!b->manual)
	b->expire = now + block_time_s;
      return 1;
    }
  if (sm->n_blocks_auto >= sm->max_blocks)
    {
      sm->block_table_full++;
      return 0;
    }
  key.af = af;
  clib_memcpy (key.addr, addr, af == 4 ? 4 : 16);
  pool_get_zero (sm->blocks, b);
  b->key = key;
  b->attack = attack;
  b->sw_if_index = sw_if_index;
  b->expire = now + block_time_s;
  b->manual = 0;
  hash_set_mem (sm->block_hash, &b->key, (uword) (b - sm->blocks) + 1);
  sm->n_blocks_auto++;
  return 1;
}

/* 人工封禁（设计 §6.4）：默认时限 3600 s；permanent 时 expire=0 */
void
scanguard_block_add_manual (u8 af, const u8 *addr, u32 timeout_s, u8 permanent,
			    f64 now)
{
  scanguard_main_t *sm = &scanguard_main;
  scanguard_block_t *b;
  scanguard_key_t key = { 0 };

  b = sg_block_lookup_locked (af, addr, now);
  if (b)
    {
      /* 人工项不支持续期（设计 §6.4）：已存在则直接覆盖为新时限 */
      if (!b->manual)
	sm->n_blocks_auto--;
      b->manual = 1;
      b->attack = SG_ATTACK_NONE;
      b->expire = permanent ? 0 : now + timeout_s;
      return;
    }
  key.af = af;
  clib_memcpy (key.addr, addr, af == 4 ? 4 : 16);
  pool_get_zero (sm->blocks, b);
  b->key = key;
  b->attack = SG_ATTACK_NONE;
  b->manual = 1;
  b->expire = permanent ? 0 : now + timeout_s;
  hash_set_mem (sm->block_hash, &b->key, (uword) (b - sm->blocks) + 1);
}

/* 删除封禁项（人工或自动）；返回 0 表示删除成功，-1 表示不存在 */
int
scanguard_block_del (u8 af, const u8 *addr)
{
  scanguard_main_t *sm = &scanguard_main;
  scanguard_block_t *b;
  scanguard_key_t key = { 0 };
  uword v;

  key.af = af;
  clib_memcpy (key.addr, addr, af == 4 ? 4 : 16);
  v = sg_hget (sm->block_hash, &key);
  if (!v)
    return -1;
  b = pool_elt_at_index (sm->blocks, v - 1);
  if (!b->manual)
    sm->n_blocks_auto--;
  hash_unset_mem (sm->block_hash, &key);
  pool_put (sm->blocks, b);
  return 0;
}

/* 清空全部封禁项（CLI clear scanguard block） */
void
scanguard_block_clear (void)
{
  scanguard_main_t *sm = &scanguard_main;
  scanguard_block_t *b;

  pool_foreach (b, sm->blocks)
  {
    hash_unset_mem (sm->block_hash, &b->key);
  }
  pool_free (sm->blocks);
  sm->n_blocks_auto = 0;
}

/* ---------------- 初始化 ---------------- */

static clib_error_t *
scanguard_init (vlib_main_t *vm)
{
  scanguard_main_t *sm = &scanguard_main;
  char *env;

  clib_memset (sm, 0, sizeof (*sm));
  sm->vlib_main = vm;
  sm->enforce = SG_ENFORCE_OFF;
  sm->limit_pps = 10;
  sm->alert_rate_per_s = 100;
  sm->max_blocks = 16384;
  clib_spinlock_init (&sm->lock);
  sm->src_hash = hash_create_mem (0, sizeof (scanguard_key_t), sizeof (uword));
  sm->block_hash = hash_create_mem (0, sizeof (scanguard_key_t), sizeof (uword));
  sm->dst_hash = hash_create_mem (0, sizeof (scanguard_key_t), sizeof (uword));

  env = getenv ("SCANGUARD_ALLOW_CLI_SET");
  sm->cli_allow_set = (env && !strcmp (env, "1")) ? 1 : 0;
  return 0;
}

VLIB_INIT_FUNCTION (scanguard_init);

VLIB_PLUGIN_REGISTER () = {
  .version = "26.10.0",
  .description = "scanguard - scan/probe detection and mitigation (P1)",
};
