/*
 * SPDX-License-Identifier: Apache-2.0
 * sgcore_test.c - 测试钩子（仅 SGCORE_TEST_HOOKS 构建）。
 *
 * 1) sgcore_debug_request：主线程提交请求（经请求环，与 worker 相同路径）；
 * 2) sgcore_debug_clock_advance：时钟前移，用于过期测试；
 * 3) sgcore_test_producer：数据面节点在 worker 线程解析 UDP 9999 报文，
 *    以 payload[0]=类型、[1]=攻击类别、[2]=block 分钟提交请求，验证 worker 线程生产路径。
 */
#include <sgcore/sgcore.h>
#include <vnet/api_errno.h>
#include <vnet/udp/udp_packet.h>
#include <vlibmemory/api.h>
#include <sgcore/sgcore_test.api_enum.h>
#include <sgcore/sgcore_test.api_types.h>

static u16 sgcore_test_msg_id_base;
#define REPLY_MSG_ID_BASE sgcore_test_msg_id_base
#include <vlibapi/api_helper_macros.h>

#define SGCORE_TEST_UDP_PORT 9999

static void
vl_api_sgcore_debug_request_t_handler (vl_api_sgcore_debug_request_t *mp)
{
  vl_api_sgcore_debug_request_reply_t *rmp;
  sg_req_t req;
  int rv;

  clib_memset (&req, 0, sizeof (req));
  req.type = mp->type;
  req.attack = mp->attack;
  req.sw_if_index = ntohl (mp->sw_if_index);
  clib_memcpy (&req.src, mp->src, 4);
  clib_memcpy (&req.dst, mp->dst, 4);
  req.block_min = ntohl (mp->block_min);
  req.now_s = sgcore_main.now_s;
  rv = sgcore_request_push (&req);
  REPLY_MACRO (VL_API_SGCORE_DEBUG_REQUEST_REPLY);
}

static void
vl_api_sgcore_debug_clock_advance_t_handler (
  vl_api_sgcore_debug_clock_advance_t *mp)
{
  vl_api_sgcore_debug_clock_advance_reply_t *rmp;
  int rv = 0;

  sgcore_main.clock_offset_s += ntohl (mp->seconds);
  REPLY_MACRO (VL_API_SGCORE_DEBUG_CLOCK_ADVANCE_REPLY);
}

#include <sgcore/sgcore_test.api.c>

static clib_error_t *
sgcore_test_api_hookup (vlib_main_t *vm)
{
  REPLY_MSG_ID_BASE = setup_message_id_table ();
  return 0;
}

VLIB_API_INIT_FUNCTION (sgcore_test_api_hookup);

void
sgcore_test_producer (vlib_buffer_t *b, u32 sw_if_index,
		      const ip4_header_t *ip)
{
  udp_header_t *udp;
  u8 *p;
  sg_req_t req;

  if (ip->protocol != IP_PROTOCOL_UDP)
    return;
  udp = (udp_header_t *) (ip + 1);
  if (clib_net_to_host_u16 (udp->dst_port) != SGCORE_TEST_UDP_PORT)
    return;
  if (b->current_length <
      sizeof (ip4_header_t) + sizeof (udp_header_t) + 3)
    return;
  p = (u8 *) (udp + 1);
  clib_memset (&req, 0, sizeof (req));
  req.type = p[0];
  req.attack = p[1];
  req.block_min = p[2];
  req.sw_if_index = sw_if_index;
  req.src = ip->src_address.as_u32;
  req.dst = ip->dst_address.as_u32;
  req.now_s = sgcore_main.now_s;
  (void) sgcore_request_push (&req);
}
