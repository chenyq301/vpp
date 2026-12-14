/*
 * SPDX-License-Identifier: Apache-2.0
 * scanguard_test.c - 测试钩子（仅 SCANGUARD_TEST_HOOKS 构建）：模拟 worker 上报 DISTINCT 事件。
 */
#include <scanguard/scanguard.h>
#include <vnet/api_errno.h>
#include <vlibmemory/api.h>
#include <scanguard/scanguard_test.api_enum.h>
#include <scanguard/scanguard_test.api_types.h>

static u16 scanguard_test_msg_id_base;
#define REPLY_MSG_ID_BASE scanguard_test_msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_scanguard_debug_dist_t_handler (vl_api_scanguard_debug_dist_t *mp)
{
  vl_api_scanguard_debug_dist_reply_t *rmp;
  u32 th = ntohl (mp->thread);
  u32 sw = ntohl (mp->sw_if_index);
  u32 src, gdst, elem;
  int rv = 0;

  if (th > SG_MAX_THREADS - 1 || sw >= SG_IF_MAX || mp->attack >= SG_CLS_MAX)
    rv = -EINVAL;
  else
    {
      clib_memcpy (&src, mp->src, 4);
      clib_memcpy (&gdst, mp->gdst, 4);
      clib_memcpy (&elem, mp->elem, 4);
      if (mp->attack == SG_CLS_PORT_SCAN)
	elem = clib_net_to_host_u16 ((u16) elem);
      sg_dist_push (&scanguard_main.th[th], sw, mp->attack, src, gdst, elem,
		    vlib_time_now (vlib_get_main ()));
    }
  REPLY_MACRO (VL_API_SCANGUARD_DEBUG_DIST_REPLY);
}

#include <scanguard/scanguard_test.api.c>

static clib_error_t *
scanguard_test_api_hookup (vlib_main_t *vm)
{
  REPLY_MSG_ID_BASE = setup_message_id_table ();
  return 0;
}

VLIB_API_INIT_FUNCTION (scanguard_test_api_hookup);
