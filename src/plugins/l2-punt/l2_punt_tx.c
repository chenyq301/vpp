/*
 * Copyright (c) 2026
 * SPDX-License-Identifier: Apache-2.0
 *
 * l2_punt_tx.c - 上送节点：把报文写入客户端 Unix socket
 *
 * 报文格式（与 core punt 一致）：
 *   l2_punt_packetdesc_t { u32 sw_if_index; u32 action; }  (8 字节)
 *   + 完整以太帧
 *
 * VPP 是 server：客户端注册时提供自己的 socket 路径，这里 sendto 过去。
 */

#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/format_fns.h>
#include <vlibmemory/api.h>
#include <vlib/log.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <l2-punt/l2_punt.h>

typedef struct
{
  u32 sw_if_index;
  u32 action;
} __attribute__ ((packed)) l2_punt_tx_packetdesc_t;

typedef enum
{
  L2_PUNT_TX_NEXT_DROP,
  L2_PUNT_TX_N_NEXT,
} l2_punt_tx_next_t;

typedef enum
{
  L2_PUNT_TX_ERROR_NO_CLIENT,
  L2_PUNT_TX_ERROR_SEND,
  L2_PUNT_TX_N_ERROR,
} l2_punt_tx_error_t;

static char *l2_punt_tx_error_strings[] = {
  [L2_PUNT_TX_ERROR_NO_CLIENT] = "no client registered",
  [L2_PUNT_TX_ERROR_SEND] = "sendto failed",
};

/*
 * 把报文写入客户端 socket。
 *
 * 返回 0 成功，-1 失败。
 */
static inline int
l2_punt_send_to_client (vlib_main_t * vm, vlib_buffer_t * b, u32 sw_if_index)
{
  l2_punt_main_t *pm = &l2_punt_main;
  struct msghdr mh = { 0 };
  struct iovec iov[2];
  l2_punt_tx_packetdesc_t desc;
  u32 total = sizeof (desc) + b->current_length;
  u8 *buf;
  int rc;

  if (!pm->client_registered)
    return -1;

  /*
   * 检查客户端是否还活着。
   *
   * 为什么要查：进程被 kill -9 时不会调用 deregister，插件若不主动
   * 清理，注册会永久占用，导致后续客户端全部 "already exists"。
   * 这里在每次发送前确认 client 仍有效（代价是一次哈希查找，
   * 控制面流量很小，可接受）。
   */
  if (!vl_api_client_index_to_registration (pm->client_index))
    {
      vlib_log_warn (l2_punt_logger,
		     "l2-punt: client %u gone, releasing registration",
		     pm->client_index);
      pm->client_registered = 0;
      pm->client_index = 0;
      clib_memset (&pm->client_path, 0, sizeof (pm->client_path));
      return -1;
    }

  desc.sw_if_index = sw_if_index;
  desc.action = L2_PUNT_API_ACTION_COPY;

  buf = vlib_buffer_get_current (b);

  iov[0].iov_base = &desc;
  iov[0].iov_len = sizeof (desc);
  iov[1].iov_base = buf;
  iov[1].iov_len = b->current_length;

  mh.msg_name = &pm->client_path;
  mh.msg_namelen = sizeof (pm->client_path);
  mh.msg_iov = iov;
  mh.msg_iovlen = 2;

  /* 一次性发完（控制报文很小，非阻塞 socket 即可）。 */
  rc = sendmsg (pm->server_fd, &mh, MSG_DONTWAIT);
  if (rc < 0 || (u32) rc != total)
    {
      vlib_log_debug (l2_punt_logger,
		      "l2-punt: sendmsg failed rc=%d total=%u errno=%d", rc,
		      total, errno);
      return -1;
    }
  return 0;
}

/*
 * 上送节点：所有需要送 CPU 的报文都进这里。
 */
VLIB_NODE_FN (l2_punt_tx_node)
(vlib_main_t * vm, vlib_node_runtime_t * node, vlib_frame_t * frame)
{
  u32 n_left_from, *from, *to_next;
  u32 next_index;
  u32 n_sent = 0;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;
  next_index = node->cached_next_index;

  while (n_left_from > 0)
    {
      u32 n_left_to_next;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  u32 bi0 = from[0];
	  vlib_buffer_t *b0 = vlib_get_buffer (vm, bi0);
	  u32 sw_if_index0 = vnet_buffer (b0)->sw_if_index[VLIB_RX];

	  /*
	   * 报文送 socket 后即被消费，不再向下游转发。
	   * 因此这里只累加错误计数并释放 buffer，不入 next 帧。
	   */
	  if (l2_punt_send_to_client (vm, b0, sw_if_index0) == 0)
	    n_sent++;
	  else
	    b0->error = node->errors[L2_PUNT_TX_ERROR_SEND];

	  /* 让下一个 next 帧缓冲区保持可用；这里不需要真正入队。 */
	  from += 1;
	  n_left_from -= 1;
	  n_left_to_next -= 1;
	  vlib_buffer_free_one (vm, bi0);
	}

      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  return n_sent;
}

VLIB_REGISTER_NODE (l2_punt_tx_node) = {
  .name = "l2-punt-tx",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = L2_PUNT_TX_N_ERROR,
  .error_strings = l2_punt_tx_error_strings,
  .n_next_nodes = 1,
  .next_nodes = {
    [L2_PUNT_TX_NEXT_DROP] = "error-drop",
  },
};

/*
 * fd.io coding-style-patch-verification: ON
 *
 * Local Variables:
 * eval: (c-set-style "gnu")
 * End:
 */
