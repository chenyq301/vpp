/*
 * Copyright (c) 2026
 * SPDX-License-Identifier: Apache-2.0
 *
 * l2_punt_plugin.c - 插件注册与初始化
 */

#include <vnet/vnet.h>
#include <vpp/app/version.h>
#include <vnet/plugin/plugin.h>
#include <vlib/log.h>
#include <vnet/format_fns.h>

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <errno.h>

#include <l2-punt/l2_punt.h>

l2_punt_main_t l2_punt_main;
vlib_log_class_t l2_punt_logger;

/*
 * 内置分类的默认目标 MAC。
 *
 * 与 IEEE 保留组播地址对齐：
 *   BPDU  : 01:80:C2:00:00:00（802.3 + LLC DSAP 0x42）
 *   LACP  : 01:80:C2:00:00:02
 *   EAPOL : 01:80:C2:00:00:03
 *   LLDP  : 01:80:C2:00:00:0E
 *   PTP   : 01:1B:19:00:00:00
 */
static const u8 default_dst_mac[L2_PUNT_MAX_CLASS][6] = {
  [L2_PUNT_API_CLASS_BPDU] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x00 },
  [L2_PUNT_API_CLASS_LACP] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x02 },
  [L2_PUNT_API_CLASS_EAPOL] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x03 },
  [L2_PUNT_API_CLASS_LLDP] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e },
  [L2_PUNT_API_CLASS_PTP] = { 0x01, 0x1b, 0x19, 0x00, 0x00, 0x00 },
  [L2_PUNT_API_CLASS_ARP] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
  [L2_PUNT_API_CLASS_OTHER] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
};

/*
 * 初始化默认配置。
 *
 * 所有分类默认 FWD（不上送），目标 MAC 用内置表。
 * 客户端必须显式 enable 才会真的上送。
 */
void
l2_punt_setup_defaults (l2_punt_main_t * pm)
{
  int i;

  for (i = 0; i < L2_PUNT_MAX_CLASS; i++)
    {
      pm->global_action[i] = L2_PUNT_API_ACTION_FWD;
      clib_memcpy (pm->class_dst_mac[i], default_dst_mac[i], 6);
    }
}

/*
 * 插件初始化。
 *
 * 1) 建 malloc 堆（per-interface 的动作/统计二维表）；
 * 2) 准备默认配置；
 * 3) 如果 startup.conf 配了 l2_punt { socket ... }，创建服务端 socket。
 */
static clib_error_t *
l2_punt_init (vlib_main_t * vm)
{
  l2_punt_main_t *pm = &l2_punt_main;

  pm->vlib_main = vm;
  pm->vnet_main = vnet_get_main ();
  l2_punt_logger = vlib_log_register_class ("l2-punt", 0);

  l2_punt_setup_defaults (pm);

  /*
   * 创建服务端 socket（VPP 是 server，客户端按路径 sendto 过来）。
   *
   * 路径固定为 /run/vpp/l2-punt.sock，与本插件名对应。
   * 失败不阻断启动——客户端没注册时数据面不走发送分支。
   */
  {
    struct sockaddr_un addr;
    int fd = socket (AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0);

    if (fd >= 0)
      {
	clib_memset (&addr, 0, sizeof (addr));
	addr.sun_family = AF_UNIX;
	snprintf (pm->server_path, sizeof (pm->server_path),
		  "/run/vpp/l2-punt.sock");
	unlink (pm->server_path);
	strncpy (addr.sun_path, pm->server_path, sizeof (addr.sun_path) - 1);
	if (bind (fd, (struct sockaddr *) &addr, sizeof (addr)) < 0)
	  {
	    vlib_log_err (l2_punt_logger, "l2-punt: bind %s failed: %d",
			  pm->server_path, errno);
	    close (fd);
	  }
	else
	  pm->server_fd = fd;
      }
  }

  vlib_log_info (l2_punt_logger, "l2-punt plugin loaded (socket %s)",
		 pm->server_fd >= 0 ? pm->server_path : "none");

  return 0;
}

VLIB_INIT_FUNCTION (l2_punt_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "L2 control plane packet punt",
};

/*
 * fd.io coding-style-patch-verification: ON
 *
 * Local Variables:
 * eval: (c-set-style "gnu")
 * End:
 */
