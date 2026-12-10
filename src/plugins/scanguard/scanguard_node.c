/*
 * SPDX-License-Identifier: Apache-2.0
 * scanguard_node.c - 数据面节点 scanguard-ip4（ip4-unicast 特征弧，入向）
 *
 * 每个报文的处理顺序（设计 §3.2）：
 *   1) 接口无任何使能检测点 → 直接放行（零开销）；
 *   2) 解析 IPv4 头，非法则放行；
 *   3) 白名单源 → 放行，不计数、不封禁；
 *   4) enforce 生效且封禁表命中 → 丢弃（计 blocked，归属 attack/MANUAL）；
 *   5) 无状态检测（S07–S12、S14）；
 *   6) 计数检测（S01–S06、S19）；
 *   7) 对本报文命中的检测点执行动作（门控后的去向取最强者）；
 *   8) 放行经 vnet_feature_next 进入弧上的下一个节点。
 *
 * 并发：所有状态访问在 scanguard_main.lock 内完成（P1 粗粒度锁，设计 §5.2 的分片锁待 P2）。
 */
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/feature/feature.h>
#include <scanguard/scanguard.h>

#define SG_NEXT_DROP 0		/* error-drop */
#define SG_N_NEXT    1

#define SG_ERROR_DROP 0
#define SG_ERROR_N    1

static char *scanguard_error_strings[] = {
  "dropped by scanguard",
};

/* IPv4 协议号（本文件局部使用） */
#define SG_PROTO_ICMP 1
#define SG_PROTO_TCP  6
#define SG_PROTO_UDP  17

/* TCP 标志位 */
#define SG_TCP_FIN 0x01
#define SG_TCP_SYN 0x02
#define SG_TCP_RST 0x04
#define SG_TCP_PSH 0x08
#define SG_TCP_ACK 0x10
#define SG_TCP_URG 0x20

/* 单报文解析结果 */
typedef struct
{
  u8 af;
  u8 proto;
  u8 src[16];
  u8 dst[16];
  u8 is_first;			/* 首分片（或未分片）：可解析 L4 */
  u8 has_l4;			/* L4 字段有效 */
  u8 flags;			/* TCP */
  u8 doff;			/* TCP data offset（字） */
  u8 icmp_type;
  u16 sport;
  u16 dport;
  u16 urgent;
  u16 l4_declared;		/* IP 声明的 L4 长度 */
} sg_pkt_t;

/* 检测点命中位图（每个 bit 表示 attack id） */
typedef u32 sg_mask_t;

/* 服务源排除的源端口集合（设计 §4.2.4） */
static const u16 sg_service_ports[] = { 53, 123, 67, 68, 5353, 1900, 137, 138 };

static int
sg_is_service_port (u16 p)
{
  int i;
  for (i = 0; i < (int) ARRAY_LEN (sg_service_ports); i++)
    if (sg_service_ports[i] == p)
      return 1;
  return 0;
}

/* 组播与广播目的地址不参与 S01–S05 计数（设计 §7.3 的默认排除） */
static int
sg_is_mcast_or_bcast_v4 (const u8 *a)
{
  return (a[0] >= 224 && a[0] <= 239) ||
    (a[0] == 255 && a[1] == 255 && a[2] == 255 && a[3] == 255);
}

/* 解析 IPv4 报文；非 IPv4 或头部非法返回 0 */
static int
sg_parse_ip4 (vlib_buffer_t *b, sg_pkt_t *p)
{
  ip4_header_t *ip = vlib_buffer_get_current (b);
  u32 hlen, tot, frag, avail;
  u8 *l4;

  if (b->current_length < sizeof (ip4_header_t))
    return 0;
  if ((ip->ip_version_and_header_length >> 4) != 4)
    return 0;
  hlen = (ip->ip_version_and_header_length & 0xf) * 4;
  if (hlen < 20 || hlen > b->current_length)
    return 0;
  tot = clib_net_to_host_u16 (ip->length);
  if (tot < hlen)
    return 0;

  p->af = 4;
  clib_memset (p->src, 0, 16);
  clib_memset (p->dst, 0, 16);
  clib_memcpy (p->src, &ip->src_address, 4);
  clib_memcpy (p->dst, &ip->dst_address, 4);
  p->proto = ip->protocol;

  frag = clib_net_to_host_u16 (ip->flags_and_fragment_offset);
  p->is_first = (frag & 0x1fff) == 0;
  p->has_l4 = 0;
  p->l4_declared = (u16) (tot - hlen);
  if (!p->is_first)
    return 1;

  l4 = (u8 *) ip + hlen;
  avail = b->current_length - hlen;
  if (p->proto == SG_PROTO_TCP)
    {
      /* 声明长度不足 20 字节的 TCP 头直接视为畸形（S14 判定依赖 doff） */
      if (avail < 14)
	return 1;
      p->sport = clib_net_to_host_u16 (*(u16 *) (l4 + 0));
      p->dport = clib_net_to_host_u16 (*(u16 *) (l4 + 2));
      p->doff = l4[12] >> 4;
      p->flags = l4[13];
      p->has_l4 = 1;
      if (avail >= 20)
	p->urgent = clib_net_to_host_u16 (*(u16 *) (l4 + 18));
      else
	p->urgent = 0;
    }
  else if (p->proto == SG_PROTO_UDP)
    {
      if (avail < 4)
	return 1;
      p->sport = clib_net_to_host_u16 (*(u16 *) (l4 + 0));
      p->dport = clib_net_to_host_u16 (*(u16 *) (l4 + 2));
      p->has_l4 = 1;
    }
  else if (p->proto == SG_PROTO_ICMP)
    {
      if (avail < 1)
	return 1;
      p->icmp_type = l4[0];
      p->has_l4 = 1;
    }
  return 1;
}

/* ---------------- 有界去重集合（设计 §4.2.1：精确比较，不使用哈希身份） ---------------- */

/* 插入 key 到集合并返回窗口内的有效元素数。
 * 返回值 >= cap 即表示达到阈值（"不同目的/端口/协议数 >= T"）。 */
static u32
sg_set_touch (scanguard_elt_t **set, const u8 *key, u32 cap, f64 now,
	      f64 win_s)
{
  u32 i, n = 0, found = 0;
  scanguard_elt_t *e;

  /* 惰性淘汰：去掉窗口外的元素（原地压缩） */
  for (i = 0; i < vec_len (*set); i++)
    {
      if (now - (*set)[i].ts > win_s)
	continue;
      if (n != i)
	(*set)[n] = (*set)[i];
      n++;
    }
  /* vec_set_len 不接受 NULL 向量：首次使用前集合为空，跳过 */
  if (*set)
    vec_set_len (*set, n);

  for (i = 0; i < n; i++)
    if (!clib_memcmp ((*set)[i].key, key, 16))
      {
	(*set)[i].ts = now;
	found = 1;
	break;
      }
  if (!found && n < cap)
    {
      vec_add2 (*set, e, 1);
      clib_memcpy (e->key, key, 16);
      e->ts = now;
      n++;
    }
  return n;
}

/* ---------------- 无状态命中时间戳（设计 §4.1：窗口内命中数 >= T） ---------------- */

static u32
sg_l1_touch (f64 **v, u32 cap, f64 now, f64 win_s)
{
  u32 i, n = 0;

  for (i = 0; i < vec_len (*v); i++)
    {
      if (now - (*v)[i] > win_s)
	continue;
      (*v)[n++] = (*v)[i];
    }
  if (*v)
    vec_set_len (*v, n);
  vec_add1 (*v, now);
  while (vec_len (*v) > cap)
    vec_delete (*v, 1, 0);
  return vec_len (*v);
}

/* ---------------- 源表 / pair 表 / 目的速率表 ---------------- */

/* 查找（不存在则创建）源表项；调用方持有 lock。容量满返回 NULL。 */
static scanguard_src_t *
sg_src_get (u8 af, const u8 *addr, f64 now)
{
  scanguard_main_t *sm = &scanguard_main;
  scanguard_key_t key = { 0 };
  scanguard_src_t *s;
  uword v;

  key.af = af;
  clib_memcpy (key.addr, addr, 16);
  v = sg_hget (sm->src_hash, &key);
  if (v)
    {
      s = pool_elt_at_index (sm->srcs, v - 1);
      s->last_seen = now;
      return s;
    }
  if (pool_elts (sm->srcs) >= 65536)
    {
      sm->src_table_full++;
      return NULL;
    }
  pool_get_zero (sm->srcs, s);
  s->key = key;
  s->last_seen = now;
  s->tokens = (f64) sm->limit_pps;
  s->tb_ts = now;
  hash_set_mem (sm->src_hash, &s->key, (uword) (s - sm->srcs) + 1);
  return s;
}

/* 查找（不存在则创建）pair 项；每源上限 512 个 pair */
static scanguard_pair_t *
sg_pair_get (scanguard_src_t *s, u8 af, const u8 *dst, f64 now)
{
  scanguard_main_t *sm = &scanguard_main;
  scanguard_pair_t *p;

  vec_foreach (p, s->pairs)
  {
    if (p->af == af && !clib_memcmp (p->dst, dst, 16))
      {
	p->last_seen = now;
	return p;
      }
  }
  if (vec_len (s->pairs) >= 512)
    {
      sm->pair_overflow++;
      return NULL;
    }
  vec_add2 (s->pairs, p, 1);
  clib_memset (p, 0, sizeof (*p));
  p->af = af;
  clib_memcpy (p->dst, dst, 16);
  p->last_seen = now;
  return p;
}

/* 目的速率表（S19）：两个 1 秒桶，估计速率 = prev × (1 − 已过比例) + cur */
static u32
sg_dst_rate (u8 af, const u8 *dst, f64 now)
{
  scanguard_main_t *sm = &scanguard_main;
  scanguard_key_t key = { 0 };
  scanguard_dst_t *d;
  uword v;
  f64 el;

  key.af = af;
  clib_memcpy (key.addr, dst, 16);
  v = sg_hget (sm->dst_hash, &key);
  if (!v)
    {
      if (pool_elts (sm->dsts) >= 65536)
	return 0;
      pool_get_zero (sm->dsts, d);
      d->win_start = now;
      hash_set_mem (sm->dst_hash, &key, (uword) (d - sm->dsts) + 1);
    }
  else
    d = pool_elt_at_index (sm->dsts, v - 1);

  el = now - d->win_start;
  if (el >= 1.0)
    {
      d->prev = (el < 2.0) ? d->cur : 0;
      d->cur = 0;
      d->win_start = now;
      el = 0.0;
    }
  d->cur++;
  return (u32) ((f64) d->prev * (1.0 - el) + (f64) d->cur);
}

/* ---------------- 动作与计数辅助 ---------------- */

static scanguard_counters_t *
sg_ctr (u32 sw, u32 slot)
{
  scanguard_main_t *sm = &scanguard_main;
  return &sm->ctrs[sw * SG_CTR_STRIDE + slot];
}

#define SG_INC(sw, slot, field)                                               \
  __atomic_fetch_add (&sg_ctr (sw, slot)->field, 1, __ATOMIC_RELAXED)

/* 告警限速（设计 §8.2：全局 alert_rate_per_s）；调用方持有 lock */
static int
sg_alert_allow (f64 now)
{
  scanguard_main_t *sm = &scanguard_main;

  if (now - sm->alert_window_start >= 1.0)
    {
      sm->alert_window_start = now;
      sm->alert_sent = 0;
    }
  if (sm->alert_sent >= sm->alert_rate_per_s)
    return 0;
  sm->alert_sent++;
  return 1;
}

/* 告警入队（M1b）：限速通过则计 alerted 并写入事件环形队列；否则计 alert_dropped。
 * 调用方持有 lock。事件环满时计 alert_ring_full（告警计数仍然成立）。 */
static void
sg_alert_emit (u32 sw, int attack, scanguard_disp_t eff, const sg_pkt_t *p, f64 now)
{
  scanguard_main_t *sm = &scanguard_main;
  scanguard_alert_ev_t *ev;
  u32 next;

  if (!sg_alert_allow (now))
    {
      SG_INC (sw, attack, alert_dropped);
      return;
    }
  SG_INC (sw, attack, alerted);

  next = (sm->alert_ring_head + 1) % SG_ALERT_RING;
  if (next == sm->alert_ring_tail)
    {
      sm->alert_ring_full++;
      return;
    }
  ev = &sm->alert_ring[sm->alert_ring_head];
  clib_memset (ev, 0, sizeof (*ev));
  ev->sw_if_index = sw;
  ev->attack = attack;
  ev->action = (u8) eff;
  ev->af = p->af;
  ev->proto = p->proto;
  ev->dport = p->dport;
  clib_memcpy (ev->src, p->src, 16);
  clib_memcpy (ev->dst, p->dst, 16);
  ev->count = (u32) sg_ctr (sw, attack)->hits;
  ev->ts = now;
  sm->alert_ring_head = next;
}

/* LIMIT 令牌桶：速率 limit_pps，容量 limit_pps（1 秒令牌）；返回 1 表示放行 */
static int
sg_limit_take (scanguard_src_t *s, f64 now)
{
  scanguard_main_t *sm = &scanguard_main;
  f64 cap = (f64) sm->limit_pps;

  s->tokens += (now - s->tb_ts) * (f64) sm->limit_pps;
  if (s->tokens > cap)
    s->tokens = cap;
  s->tb_ts = now;
  if (s->tokens >= 1.0)
    {
      s->tokens -= 1.0;
      return 1;
    }
  return 0;
}

/* 去向优先级比较：PASS < COPY < LIMIT < DROP < BLOCK */
static_always_inline int
sg_disp_stronger (scanguard_disp_t a, scanguard_disp_t b)
{
  return (int) a > (int) b;
}

/* ---------------- 单报文处理 ---------------- */

/* 返回 1 表示丢弃，0 表示放行；计数与封禁在 lock 内完成 */
static int
sg_process (vlib_main_t *vm, u32 sw, vlib_buffer_t *b)
{
  scanguard_main_t *sm = &scanguard_main;
  scanguard_if_cfg_t *ic = &sm->ifcfg[sw];
  sg_pkt_t p;
  sg_mask_t matched = 0, triggered = 0;
  f64 now = vlib_time_now (vm);
  scanguard_disp_t best = SG_DISP_PASS;
  u32 best_attack = SG_ATTACK_NONE;
  int drop = 0;
  scanguard_src_t *s = NULL;
  scanguard_block_t *blk;
  int i;
  int limit_drop = 0;

  if (!sg_parse_ip4 (b, &p))
    return 0;

  clib_spinlock_lock (&sm->lock);

  /* 3) 白名单源：不计数、不封禁 */
  if (scanguard_prefix_match (SG_KIND_WHITELIST_SRC, p.af, p.src))
    goto out;

  /* 4) 封禁表（enforce 为 manual 时只认人工项，为 full 时全部生效） */
  if (sm->enforce != SG_ENFORCE_OFF)
    {
      blk = NULL;
      {
	scanguard_key_t key = { 0 };
	uword v;
	key.af = p.af;
	clib_memcpy (key.addr, p.src, 16);
	v = sg_hget (sm->block_hash, &key);
	if (v)
	  {
	    scanguard_block_t *e = pool_elt_at_index (sm->blocks, v - 1);
	    /* 到期判断对自动项与有时限的人工项都生效（expire==0 为永久人工项） */
	    if (e->expire != 0 && now >= e->expire)
	      {
		if (!e->manual)
		  sm->n_blocks_auto--;
		hash_unset_mem (sm->block_hash, &key);
		pool_put (sm->blocks, e);
	      }
	    else if (e->manual || sm->enforce == SG_ENFORCE_FULL)
	      blk = e;
	  }
      }
      if (blk)
	{
	  blk->blocked++;
	  SG_INC (sw, blk->manual ? SG_CTR_MANUAL : blk->attack, blocked);
	  SG_INC (sw, blk->manual ? SG_CTR_MANUAL : blk->attack, dropped);
	  drop = 1;
	  goto out;
	}
    }

  /* 检测点使能判断：本接口没有任何使能项时，只做封禁查询（上面已做） */
  if (!ic->any_enabled)
    goto out;

  /* 首分片或非分片才有 L4 信息；无 L4 时只做 L3 计数（S06） */
  /* 5) 无状态检测：S07–S12、S14 */
  if (p.has_l4 && p.proto == SG_PROTO_TCP)
    {
      u8 f = p.flags;
      sg_mask_t m = 0;

      if (f == 0)
	m |= 1u << SG_ATTACK_TCP_NULL;
      if (f == SG_TCP_FIN)
	m |= 1u << SG_ATTACK_TCP_FIN;
      if ((f & (SG_TCP_FIN | SG_TCP_PSH | SG_TCP_URG)) ==
	  (SG_TCP_FIN | SG_TCP_PSH | SG_TCP_URG) &&
	  !(f & (SG_TCP_ACK | SG_TCP_SYN | SG_TCP_RST)))
	m |= 1u << SG_ATTACK_TCP_XMAS;
      if ((f & SG_TCP_SYN) && (f & SG_TCP_FIN))
	m |= 1u << SG_ATTACK_TCP_SYNFIN;
      if ((f & SG_TCP_SYN) && (f & SG_TCP_RST))
	m |= 1u << SG_ATTACK_TCP_SYNRST;
      if (f == (SG_TCP_FIN | SG_TCP_ACK))
	m |= 1u << SG_ATTACK_TCP_MAIMON;
      /* S14：data offset 小于 5、超出 IP 声明的 L4 长度，或 URG 未置位而 urgent 非零 */
      if (p.doff < 5 || (u32) p.doff * 4 > p.l4_declared ||
	  (!(f & SG_TCP_URG) && p.urgent != 0))
	m |= 1u << SG_ATTACK_TCP_BAD_HDR;
      matched |= m;
    }
  /* S14 也适用于截断的 TCP 头（只有 IP 声明的长度不足 20 字节，且无法读到 flags） */
  if (p.is_first && p.proto == SG_PROTO_TCP && !p.has_l4)
    matched |= 1u << SG_ATTACK_TCP_BAD_HDR;

  /* 只统计使能的检测点（设计：未使能项不计数） */
  {
    sg_mask_t enabled_mask = 0;
    for (i = 0; i < SG_ATTACK_N; i++)
      if (ic->cfg[i].enabled && sg_attack_implemented (i))
	enabled_mask |= 1u << i;
    matched &= enabled_mask;
  }

  /* 无状态检测点的窗口计数（命中即记入其 l1 向量） */
  {
    int a;
    for (a = 0; a < SG_ATTACK_N; a++)
      {
	if (!(matched & (1u << a)))
	  continue;
	if (a == SG_ATTACK_H_ADDR_TCP || a == SG_ATTACK_H_ADDR_UDP ||
	    a == SG_ATTACK_H_ADDR_ICMP || a == SG_ATTACK_V_PORT_TCP ||
	    a == SG_ATTACK_V_PORT_UDP || a == SG_ATTACK_PROTO_SCAN ||
	    a == SG_ATTACK_SYN_FLOOD_DST)
	  continue;
	if (!s)
	  s = sg_src_get (p.af, p.src, now);
	if (!s)
	  {
	    matched &= ~(1u << a);
	    continue;
	  }
	if (sg_l1_touch (&s->l1[a], ic->cfg[a].threshold, now,
			 ic->cfg[a].window_ms / 1000.0) >= ic->cfg[a].threshold)
	  triggered |= 1u << a;
      }
  }

  /* 6) 计数检测：S01–S06、S19 */
  {
    int is_syn = p.has_l4 && p.proto == SG_PROTO_TCP &&
      (p.flags & SG_TCP_SYN) && !(p.flags & SG_TCP_ACK);
    int is_udp_probe = p.has_l4 && p.proto == SG_PROTO_UDP;
    int is_icmp_echo = p.has_l4 && p.proto == SG_PROTO_ICMP &&
      p.icmp_type == 8;
    int dst_excluded = (p.af == 4 && sg_is_mcast_or_bcast_v4 (p.dst)) ||
      scanguard_prefix_match (SG_KIND_EXCLUDE_DST, p.af, p.dst);
    int svc_excl = 0;

    if (is_udp_probe && sg_is_service_port (p.sport) &&
	scanguard_prefix_match (SG_KIND_SERVICE_SRC, p.af, p.src))
      svc_excl = 1;

    /* S19：按目的计 SYN 速率（不依赖源） */
    if (is_syn && ic->cfg[SG_ATTACK_SYN_FLOOD_DST].enabled)
      {
	u32 rate = sg_dst_rate (p.af, p.dst, now);
	matched |= 1u << SG_ATTACK_SYN_FLOOD_DST;
	if (rate >= ic->cfg[SG_ATTACK_SYN_FLOOD_DST].threshold)
	  triggered |= 1u << SG_ATTACK_SYN_FLOOD_DST;
      }

    /* S01–S06 需要源表项 */
    if (((is_syn && (ic->cfg[SG_ATTACK_H_ADDR_TCP].enabled ||
		     ic->cfg[SG_ATTACK_V_PORT_TCP].enabled)) ||
	 (is_udp_probe && !svc_excl &&
	  (ic->cfg[SG_ATTACK_H_ADDR_UDP].enabled ||
	   ic->cfg[SG_ATTACK_V_PORT_UDP].enabled)) ||
	 (is_icmp_echo && ic->cfg[SG_ATTACK_H_ADDR_ICMP].enabled) ||
	 ic->cfg[SG_ATTACK_PROTO_SCAN].enabled) &&
	!scanguard_prefix_match (SG_KIND_WHITELIST_SRC, p.af, p.src))
      {
	if (!s)
	  s = sg_src_get (p.af, p.src, now);
	if (s)
	  {
	    u8 key[16];
	    u32 n;
	    scanguard_pair_t *pr = NULL;

	    clib_memset (key, 0, 16);
	    clib_memcpy (key, p.dst, p.af == 4 ? 4 : 16);

	    /* S01 IP 横扫 TCP（跨目的地址） */
	    if (is_syn && ic->cfg[SG_ATTACK_H_ADDR_TCP].enabled && !dst_excluded)
	      {
		matched |= 1u << SG_ATTACK_H_ADDR_TCP;
		n = sg_set_touch (&s->h_tcp, key, ic->cfg[SG_ATTACK_H_ADDR_TCP].threshold,
				  now, ic->cfg[SG_ATTACK_H_ADDR_TCP].window_ms / 1000.0);
		if (n >= ic->cfg[SG_ATTACK_H_ADDR_TCP].threshold)
		  triggered |= 1u << SG_ATTACK_H_ADDR_TCP;
	      }
	    /* S02 IP 横扫 UDP */
	    if (is_udp_probe && !svc_excl && ic->cfg[SG_ATTACK_H_ADDR_UDP].enabled &&
		!dst_excluded)
	      {
		matched |= 1u << SG_ATTACK_H_ADDR_UDP;
		n = sg_set_touch (&s->h_udp, key, ic->cfg[SG_ATTACK_H_ADDR_UDP].threshold,
				  now, ic->cfg[SG_ATTACK_H_ADDR_UDP].window_ms / 1000.0);
		if (n >= ic->cfg[SG_ATTACK_H_ADDR_UDP].threshold)
		  triggered |= 1u << SG_ATTACK_H_ADDR_UDP;
	      }
	    /* S03 Ping sweep */
	    if (is_icmp_echo && ic->cfg[SG_ATTACK_H_ADDR_ICMP].enabled && !dst_excluded)
	      {
		matched |= 1u << SG_ATTACK_H_ADDR_ICMP;
		n = sg_set_touch (&s->h_icmp, key, ic->cfg[SG_ATTACK_H_ADDR_ICMP].threshold,
				  now, ic->cfg[SG_ATTACK_H_ADDR_ICMP].window_ms / 1000.0);
		if (n >= ic->cfg[SG_ATTACK_H_ADDR_ICMP].threshold)
		  triggered |= 1u << SG_ATTACK_H_ADDR_ICMP;
	      }

	    /* S04/S05/S06：pair 维度（源→目的） */
	    if (!dst_excluded)
	      pr = sg_pair_get (s, p.af, p.dst, now);
	    if (pr)
	      {
		if (is_syn && ic->cfg[SG_ATTACK_V_PORT_TCP].enabled)
		  {
		    u8 pk[16] = { 0 };
		    pk[0] = p.dport >> 8;
		    pk[1] = p.dport & 0xff;
		    matched |= 1u << SG_ATTACK_V_PORT_TCP;
		    n = sg_set_touch (&pr->tcp_ports, pk, ic->cfg[SG_ATTACK_V_PORT_TCP].threshold,
				      now, ic->cfg[SG_ATTACK_V_PORT_TCP].window_ms / 1000.0);
		    if (n >= ic->cfg[SG_ATTACK_V_PORT_TCP].threshold)
		      triggered |= 1u << SG_ATTACK_V_PORT_TCP;
		  }
		if (is_udp_probe && !svc_excl && ic->cfg[SG_ATTACK_V_PORT_UDP].enabled)
		  {
		    u8 pk[16] = { 0 };
		    pk[0] = p.dport >> 8;
		    pk[1] = p.dport & 0xff;
		    matched |= 1u << SG_ATTACK_V_PORT_UDP;
		    n = sg_set_touch (&pr->udp_ports, pk, ic->cfg[SG_ATTACK_V_PORT_UDP].threshold,
				      now, ic->cfg[SG_ATTACK_V_PORT_UDP].window_ms / 1000.0);
		    if (n >= ic->cfg[SG_ATTACK_V_PORT_UDP].threshold)
		      triggered |= 1u << SG_ATTACK_V_PORT_UDP;
		  }
		if (ic->cfg[SG_ATTACK_PROTO_SCAN].enabled)
		  {
		    u8 pk[16] = { 0 };
		    pk[0] = p.proto;
		    matched |= 1u << SG_ATTACK_PROTO_SCAN;
		    n = sg_set_touch (&pr->protos, pk, ic->cfg[SG_ATTACK_PROTO_SCAN].threshold,
				      now, ic->cfg[SG_ATTACK_PROTO_SCAN].window_ms / 1000.0);
		    if (n >= ic->cfg[SG_ATTACK_PROTO_SCAN].threshold)
		      triggered |= 1u << SG_ATTACK_PROTO_SCAN;
		  }
	      }
	  }
      }
  }

  /* 只有已使能的检测点才可能被触发（防御性过滤） */
  triggered &= matched;

  /* 命中计数：每个 matched 检测点的 hits +1 */
  for (i = 0; i < SG_ATTACK_N; i++)
    if (matched & (1u << i))
      SG_INC (sw, i, hits);

  /* 7) 对触发的检测点执行动作（门控后取最强去向）；告警在最终去向确定后记账并入队（M1b） */
  for (i = 0; i < SG_ATTACK_N; i++)
    {
      scanguard_attack_cfg_t *cfg;
      scanguard_disp_t req, eff;
      int alert = 0;

      if (!(triggered & (1u << i)))
	continue;
      cfg = &ic->cfg[i];

      if (cfg->actions & SG_ACTION_BLOCK)
	req = SG_DISP_BLOCK;
      else if (cfg->actions & SG_ACTION_DROP)
	req = SG_DISP_DROP;
      else if (cfg->actions & SG_ACTION_LIMIT)
	req = SG_DISP_LIMIT;
      else if (cfg->actions & SG_ACTION_COPY_TO_CPU)
	req = SG_DISP_COPY;
      else
	req = SG_DISP_PASS;

      eff = req;
      if (cfg->actions & SG_ACTION_ALERT)
	alert = 1;

      /* 门控（设计 §6.2、§6.5）：enforce 非 full 时阻断类降级为告警 */
      if (eff == SG_DISP_DROP || eff == SG_DISP_BLOCK || eff == SG_DISP_LIMIT)
	{
	  if (sm->enforce != SG_ENFORCE_FULL)
	    {
	      eff = SG_DISP_PASS;
	      alert = 1;
	    }
	  else if (scanguard_prefix_match (SG_KIND_PROTECTED, p.af, p.src))
	    {
	      eff = SG_DISP_PASS;
	      alert = 1;
	    }
	  else if (eff == SG_DISP_BLOCK && !ic->block_allowed)
	    {
	      eff = SG_DISP_PASS;
	      alert = 1;
	    }
	}

      if (eff == SG_DISP_BLOCK)
	{
	  if (!s)
	    s = sg_src_get (p.af, p.src, now);
	  if (s && scanguard_block_add_auto (p.af, p.src, i, sw, now,
					     cfg->block_time_s))
	    {
	      /* 封禁写入成功：本包丢弃，计入 blocked 与 dropped */
	      SG_INC (sw, i, dropped);
	      SG_INC (sw, i, blocked);
	    }
	  else
	    {
	      /* 表满或源表满：降级为告警（设计 §6.2 第 4 条） */
	      eff = SG_DISP_PASS;
	      alert = 1;
	    }
	}
      else if (eff == SG_DISP_DROP)
	SG_INC (sw, i, dropped);
      else if (eff == SG_DISP_LIMIT)
	{
	  /* 令牌不足：本包丢弃并计入 limited（不计入 dropped）；令牌足够则最终去向为 PASS */
	  if (!s)
	    s = sg_src_get (p.af, p.src, now);
	  if (s && !sg_limit_take (s, now))
	    {
	      SG_INC (sw, i, limited);
	      limit_drop = 1;
	    }
	  else
	    eff = SG_DISP_PASS;
	}
      else if (eff == SG_DISP_COPY)
	SG_INC (sw, i, copied);

      if (alert)
	sg_alert_emit (sw, i, eff, &p, now);

      if (sg_disp_stronger (eff, best))
	{
	  best = eff;
	  best_attack = i;
	}
    }

  if (best == SG_DISP_BLOCK || best == SG_DISP_DROP || limit_drop)
    drop = 1;
  (void) best_attack;

out:
  clib_spinlock_unlock (&sm->lock);
  return drop;
}

/* ---------------- 节点函数 ---------------- */

static_always_inline uword
scanguard_ip4_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
		      vlib_frame_t *frame)
{
  scanguard_main_t *sm = &scanguard_main;
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;
  u32 n_total = frame->n_vectors;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 *bi = from;

  while (n_left)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, bi[0]);
      u32 sw = vnet_buffer (b)->sw_if_index[VLIB_RX];
      u32 nx = 0;
      int drop = 0;

      /* 特征弧只挂在使能了检测点的接口上（scanguard_cfg_arc_sync），这里只防御性检查越界 */
      if (sw < vec_len (sm->ifcfg))
	drop = sg_process (vm, sw, b);

      if (drop)
	{
	  b->error = node->errors[SG_ERROR_DROP];
	  nx = SG_NEXT_DROP;
	}
      else
	vnet_feature_next (&nx, b);
      next[0] = (u16) nx;

      bi++;
      next++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, n_total);
  return n_total;
}

VLIB_NODE_FN (scanguard_ip4_node) (vlib_main_t *vm, vlib_node_runtime_t *node,
				   vlib_frame_t *frame)
{
  return scanguard_ip4_inline (vm, node, frame);
}

VLIB_REGISTER_NODE (scanguard_ip4_node) = {
  .name = "scanguard-ip4",
  .vector_size = sizeof (u32),
  .n_errors = SG_ERROR_N,
  .error_strings = scanguard_error_strings,
  .n_next_nodes = SG_N_NEXT,
  .next_nodes = {
    [SG_NEXT_DROP] = "error-drop",
  },
};
