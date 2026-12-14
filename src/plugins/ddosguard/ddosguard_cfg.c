/* SPDX-License-Identifier: Apache-2.0
 * ddosguard_cfg.c - 配置快照、表项管理与通用辅助
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/feature/feature.h>
#include <vlibmemory/api.h>
#include <ddosguard/ddosguard.h>

ddosguard_main_t ddosguard_main;

void
ddosguard_key_set (ddosguard_key_t *k, u32 fib, u8 af, u8 plen, const u8 *addr)
{
  clib_memset (k, 0, sizeof (*k));
  k->fib_index = fib;
  k->af = af;
  k->plen = plen;
  clib_memcpy_fast (k->addr, addr, af == 4 ? 4 : 16);
}

u8 *
format_ddosguard_key (u8 *s, va_list *args)
{
  ddosguard_key_t *k = va_arg (*args, ddosguard_key_t *);
  if (k->af == 4)
    return format (s, "%U/%u", format_ip4_address,
		   (ip4_address_t *) k->addr, k->plen);
  return format (s, "%U/%u", format_ip6_address, (ip6_address_t *) k->addr,
		 k->plen);
}

static const char *attack_names[DDOSGUARD_N_ATTACKS] = {
  "syn-flood-dst", "udp-flood-dst", "icmp-flood-dst",
  "tcp-flags-flood-dst", "amplify-resp-flood", "src-flood",
  "conn-rate-src", "udp-port-flood-dst", "mixed-flood-dst",
  "frag-flood-dst", "ip-proto-flood-dst",
};

u8 *
format_ddosguard_attack (u8 *s, va_list *args)
{
  u32 a = va_arg (*args, u32);
  return format (s, "%s", a < DDOSGUARD_N_ATTACKS ? attack_names[a] : "?");
}

ddosguard_snapshot_t *
ddosguard_snapshot_clone (ddosguard_snapshot_t *old)
{
  ddosguard_snapshot_t *n;

  n = clib_mem_alloc (sizeof (*n));
  if (old)
    clib_memcpy_fast (n, old, sizeof (*n));
  else
    clib_memset (n, 0, sizeof (*n));
  return n;
}

void
ddosguard_snapshot_free (ddosguard_snapshot_t *s)
{
  clib_mem_free (s);
}

/* 发布快照：旧快照只入队，由 process 在 barrier 内释放 */
static void
snapshot_publish (ddosguard_snapshot_t *new)
{
  ddosguard_main_t *dm = &ddosguard_main;
  ddosguard_snapshot_t *old;

  clib_spinlock_lock (&dm->cfg_lock);
  new->gen = ++dm->gen;
  old = __atomic_exchange_n (&dm->cur, new, __ATOMIC_ACQ_REL);
  vec_add1 (dm->to_free, old);
  clib_spinlock_unlock (&dm->cfg_lock);
}

static ddosguard_snapshot_t *
snapshot_for_write (void)
{
  ddosguard_main_t *dm = &ddosguard_main;
  ddosguard_snapshot_t *cur, *n;

  cur = __atomic_load_n (&dm->cur, __ATOMIC_ACQUIRE);
  n = ddosguard_snapshot_clone (cur);
  return n;
}

int
ddosguard_cfg_if_set (u32 sw_if_index, u8 enabled, u8 block_allowed)
{
  ddosguard_snapshot_t *n;

  if (sw_if_index >= 256)
    return -2;

  /* 接口使能必须联动特征弧；检查返回值，失败时回滚并不得发布快照。 */
  {
    int rv4 = vnet_feature_enable_disable ("ip4-unicast", "ddosguard-ip4",
					   sw_if_index, enabled ? 1 : 0, 0, 0);
    int rv6 = vnet_feature_enable_disable ("ip6-unicast", "ddosguard-ip6",
					   sw_if_index, enabled ? 1 : 0, 0, 0);
    if (rv4 || rv6)
      {
	if (!rv4)
	  vnet_feature_enable_disable ("ip4-unicast", "ddosguard-ip4",
				       sw_if_index, 0, 0, 0);
	if (!rv6)
	  vnet_feature_enable_disable ("ip6-unicast", "ddosguard-ip6",
				       sw_if_index, 0, 0, 0);
	return -7;
      }
  }

  n = snapshot_for_write ();
  n->if_enabled[sw_if_index] = enabled;
  n->if_block_allowed[sw_if_index] = block_allowed;
  snapshot_publish (n);
  return 0;
}

int
ddosguard_cfg_attack_set (u8 attack, const ddosguard_attack_cfg_t *cfg)
{
  ddosguard_snapshot_t *n;

  if (attack >= DDOSGUARD_N_ATTACKS)
    return -7;
  if (ddosguard_action_classify (cfg->actions) < 0)
    return -7;
  n = snapshot_for_write ();
  n->cfg[attack] = *cfg;
  n->enabled[attack] = cfg->enabled;
  snapshot_publish (n);
  return 0;
}

int
ddosguard_cfg_global_set (const ddosguard_snapshot_t *g)
{
  ddosguard_snapshot_t *n = snapshot_for_write ();

  n->enforce = g->enforce;
  n->alert_rate_per_s = g->alert_rate_per_s;
  n->max_blocks = g->max_blocks;
  n->limit_pps_src = g->limit_pps_src;
  n->limit_pps_victim = g->limit_pps_victim;
  n->rule_ttl_s = g->rule_ttl_s;
  n->copy_pps = g->copy_pps;
  snapshot_publish (n);
  return 0;
}

/* ---------- 表项：victim ---------- */
int
ddosguard_cfg_victim_add (const ddosguard_key_t *key, const u32 *overrides)
{
  ddosguard_main_t *dm = &ddosguard_main;
  clib_bihash_kv_24_8_t kv;
  ddosguard_victim_t *v;

  clib_memset (&kv, 0, sizeof (kv));
  clib_memcpy_fast (kv.key, key, sizeof (*key));
  if (clib_bihash_search_24_8 (&dm->victim_by_key, &kv, &kv) == 0)
    return -7;

  pool_get_zero (dm->victim_pool, v);
  v->key = *key;
  v->fib_index = key->fib_index;
  v->af = key->af;
  v->plen = key->plen;
  if (overrides)
    clib_memcpy_fast (v->threshold_override, overrides,
		      sizeof (v->threshold_override));
  kv.value = v - dm->victim_pool + 1;
  clib_bihash_add_del_24_8 (&dm->victim_by_key, &kv, 1);
  return 0;
}

int
ddosguard_cfg_victim_del (const ddosguard_key_t *key)
{
  ddosguard_main_t *dm = &ddosguard_main;
  clib_bihash_kv_24_8_t kv;
  ddosguard_victim_t *v;

  clib_memset (&kv, 0, sizeof (kv));
  clib_memcpy_fast (kv.key, key, sizeof (*key));
  if (clib_bihash_search_24_8 (&dm->victim_by_key, &kv, &kv) < 0)
    return -6;
  v = pool_elt_at_index (dm->victim_pool, kv.value - 1);
  clib_bihash_add_del_24_8 (&dm->victim_by_key, &kv, 0);
  pool_put (dm->victim_pool, v);
  return 0;
}

/* ---------- 表项：前缀类 ---------- */
int
ddosguard_cfg_prefix_add (const ddosguard_key_t *key, u8 kind)
{
  ddosguard_main_t *dm = &ddosguard_main;
  clib_bihash_kv_24_8_t kv;
  ddosguard_prefix_t *p;
  ddosguard_key_t k = *key;

  /* kind 编码进 fib 的高 8 位，plen 保留真实前缀长度 */
  k.fib_index = key->fib_index | (kind << 24);
  clib_memset (&kv, 0, sizeof (kv));
  clib_memcpy_fast (kv.key, &k, sizeof (k));
  if (clib_bihash_search_24_8 (&dm->prefix_by_key, &kv, &kv) == 0)
    return -7;
  pool_get_zero (dm->prefix_pool, p);
  p->key = k;
  p->kind = kind;
  kv.value = p - dm->prefix_pool + 1;
  clib_bihash_add_del_24_8 (&dm->prefix_by_key, &kv, 1);
  return 0;
}

int
ddosguard_cfg_prefix_del (const ddosguard_key_t *key, u8 kind)
{
  ddosguard_main_t *dm = &ddosguard_main;
  clib_bihash_kv_24_8_t kv;
  ddosguard_prefix_t *p;
  ddosguard_key_t k = *key;

  k.fib_index = key->fib_index | (kind << 24);
  clib_memset (&kv, 0, sizeof (kv));
  clib_memcpy_fast (kv.key, &k, sizeof (k));
  if (clib_bihash_search_24_8 (&dm->prefix_by_key, &kv, &kv) < 0)
    return -6;
  p = pool_elt_at_index (dm->prefix_pool, kv.value - 1);
  clib_bihash_add_del_24_8 (&dm->prefix_by_key, &kv, 0);
  pool_put (dm->prefix_pool, p);
  return 0;
}

/* ---------- 表项：封禁 ---------- */
int
ddosguard_cfg_block_add (const ddosguard_key_t *key, u32 timeout_s,
			 u8 manual, u32 attack_id)
{
  ddosguard_main_t *dm = &ddosguard_main;
  clib_bihash_kv_24_8_t kv;
  ddosguard_block_t *b;
  ddosguard_snapshot_t *s;

  s = __atomic_load_n (&dm->cur, __ATOMIC_ACQUIRE);
  clib_memset (&kv, 0, sizeof (kv));
  clib_memcpy_fast (kv.key, key, sizeof (*key));
  if (clib_bihash_search_24_8 (&dm->block_by_key, &kv, &kv) == 0)
    {
      b = pool_elt_at_index (dm->block_pool, kv.value - 1);
      if (!manual && b->manual)
	return -7;
      b->expire_s = timeout_s ? unix_time_now () + timeout_s : 0;
      b->blocked = 0;
      return 0;
    }
  if (pool_elts (dm->block_pool) >= s->max_blocks)
    return -7;

  pool_get_zero (dm->block_pool, b);
  b->key = *key;
  b->attack_id = manual ? 0xFE : attack_id;
  b->first_seen_s = unix_time_now ();
  b->expire_s = timeout_s ? b->first_seen_s + timeout_s : 0;
  b->manual = manual;
  kv.value = b - dm->block_pool + 1;
  clib_bihash_add_del_24_8 (&dm->block_by_key, &kv, 1);
  return 0;
}

int
ddosguard_cfg_block_del (const ddosguard_key_t *key)
{
  ddosguard_main_t *dm = &ddosguard_main;
  clib_bihash_kv_24_8_t kv;
  ddosguard_block_t *b;

  clib_memset (&kv, 0, sizeof (kv));
  clib_memcpy_fast (kv.key, key, sizeof (*key));
  if (clib_bihash_search_24_8 (&dm->block_by_key, &kv, &kv) < 0)
    return -6;
  b = pool_elt_at_index (dm->block_pool, kv.value - 1);
  clib_bihash_add_del_24_8 (&dm->block_by_key, &kv, 0);
  pool_put (dm->block_pool, b);
  return 0;
}

/* ---------- 规则 ---------- */
int
ddosguard_rule_add (const ddosguard_rule_key_t *key, u8 attack, u8 actions,
		    u32 ttl_s)
{
  ddosguard_main_t *dm = &ddosguard_main;
  clib_bihash_kv_40_8_t kv;
  ddosguard_rule_t *r;
  f64 now = unix_time_now ();

  clib_memset (&kv, 0, sizeof (kv));
  clib_memcpy_fast (kv.key, key, sizeof (*key));
  if (clib_bihash_search_40_8 (&dm->rule_by_key, &kv, &kv) == 0)
    {
      r = pool_elt_at_index (dm->rule_pool, kv.value - 1);
      r->expire_s = now + ttl_s;
      r->packets = r->bytes = 0;
      return 0;
    }
  pool_get_zero (dm->rule_pool, r);
  r->key = *key;
  r->attack = attack;
  r->actions = actions;
  r->expire_s = now + ttl_s;
  kv.value = r - dm->rule_pool + 1;
  clib_bihash_add_del_40_8 (&dm->rule_by_key, &kv, 1);
  dm->rule_installed++;
  return 0;
}

void
ddosguard_rule_del (u32 pool_index)
{
  ddosguard_main_t *dm = &ddosguard_main;
  clib_bihash_kv_40_8_t kv;
  ddosguard_rule_t *r = pool_elt_at_index (dm->rule_pool, pool_index);

  clib_memset (&kv, 0, sizeof (kv));
  clib_memcpy_fast (kv.key, &r->key, sizeof (r->key));
  clib_bihash_add_del_40_8 (&dm->rule_by_key, &kv, 0);
  pool_put (dm->rule_pool, r);
}

/* 前缀匹配：白名单/保护/排除/服务源按最长前缀匹配（256 条线性扫描） */
int
ddosguard_prefix_match (const ddosguard_key_t *key, u8 kind)
{
  ddosguard_main_t *dm = &ddosguard_main;
  ddosguard_prefix_t *p;
  int best = -1;
  u32 best_len = 0;
  u32 addr_len = key->af == 4 ? 4 : 16;

  pool_foreach (p, dm->prefix_pool)
  {
    u32 plen;
    if (p->kind != kind || p->key.af != key->af ||
	p->key.fib_index != (key->fib_index | (kind << 24)))
      continue;
    plen = p->key.plen;
    if (plen > best_len && plen <= addr_len * 8 &&
	0 == memcmp (p->key.addr, key->addr, (plen + 7) / 8))
      {
	best_len = plen;
	best = p - dm->prefix_pool;
      }
  }
  return best;
}
