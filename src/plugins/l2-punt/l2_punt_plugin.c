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
#include <vlib/punt.h>
#include <vlib/unix/plugin.h>
#include <dlfcn.h>
#include <stdio.h>

/* punt-policy 插件库文件（dlopen RTLD_NOLOAD 取已加载插件 handle）。 */
#define L2_PUNT_POLICY_SO "/opt/vpp/lib/x86_64-linux-gnu/vpp_plugins/punt_policy_plugin.so"

l2_punt_main_t l2_punt_main;
vlib_log_class_t l2_punt_logger;

/*
 * punt-policy 钩子注册（punt-policy 加载时调用；或 l2-punt 加载时反查回填）。
 * __attribute__((visibility("default")))：VPP 插件默认 -fvisibility=hidden，
 * 跨插件 dlsym(RTLD_DEFAULT, ...) 必须显式导出。
 */
__attribute__ ((visibility ("default"))) void
l2_punt_policy_register (void *ops)
{
  l2_punt_main.policy_ops = ops;
  vlib_log_info (l2_punt_logger, "l2-punt: policy ops %s",
		 ops ? "registered" : "cleared");
}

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

  /*
   * 回填 punt-policy 钩子：若 punt-policy 先于本插件加载，它注册时
   * l2_punt_policy_register 符号未必可见（弱符号解析时机），这里在
   * init 末尾主动查找已加载插件导出的 punt_policy_l2_ops_get()。
   */
  if (!pm->policy_ops)
    {
      FILE *fp;
      char line[512];
      void *ph = 0;

      /*
       * 为什么用 /proc/self/maps + dlopen(RTLD_NOLOAD)：
       *   - VPP 用 dlopen(RTLD_LAZY)（不带 RTLD_GLOBAL）加载插件，插件间
       *     符号不进全局表，dlsym(RTLD_DEFAULT) 查不到；
       *   - vlib_get_plugin_symbol() 需要 plugin_by_name_hash，而该表在
       *     vlib_load_new_plugins() 里要等全部 .so 加载完才重建，各插件
       *     VLIB_INIT_FUNCTION 在此之前执行，同样查不到；
       *   - 从 /proc/self/maps 取已加载 punt-policy .so 的真实路径，再
       *     dlopen(RTLD_NOLOAD) 拿 handle（不重复加载）取导出函数。
       */
      fp = fopen ("/proc/self/maps", "r");
      if (fp)
	  {
	    while (fgets (line, sizeof (line), fp))
	      {
		char *p = strstr (line, "punt-policy_plugin.so");
		if (p)
		  {
		    char *path = strchr (line, '/');
		    if (path)
		      {
			char *nl = strchr (path, '\n');
			if (nl) *nl = 0;
			ph = dlopen (path, RTLD_LAZY | RTLD_NOLOAD);
			break;
		      }
		  }
	      }
	  fclose (fp);
      }
      if (ph)
	{
	  void *(*get) (void) =
	    (void *(*)(void)) dlsym (ph, "punt_policy_l2_ops_get");
	  if (get)
	    pm->policy_ops = get ();
	  dlclose (ph);
	}
      /* 注意：此处只打 clib_warning（stderr），vlib_log_info 在 early init 时
         vlib_log 尚未初始化会静默丢失。 */
      clib_warning ("l2-punt: backfill policy_ops=%p", pm->policy_ops);
    }

  /*
   * IP 路由 CPU nexthop 上送（FWD_CPU / IP_EXCEPTION）：
   *   - 分配两个 vlib punt reason（FWD_CPU、IP_EXCEPTION），供 ip4-cpu-punt
   *     节点设置 b->punt_reason；
   *   - 把 "l2-punt-cpu-tx" 节点注册为这两个 reason 的 punt 消费者
   *     （punt-dispatch 按 reason 分发到这里，再送 vpp-sdk 客户端 socket）。
   * 注意：punt-policy 的 per-reason 配置（7=FWD_CPU、8=IP_EXCEPTION）由
   * ip4-cpu-punt 节点通过 policy_ops->admit(sw_if_index, 7/8, ...) 调用。
   */
  {
    vlib_punt_reason_t r_fwd = 0, r_exc = 0;
    vlib_punt_hdl_t hdl = vlib_punt_client_register ("l2-punt-cpu");

    if (hdl < 0)
      vlib_log_err (l2_punt_logger, "l2-punt: punt client register failed: %d",
		    hdl);
    else
      {
	int rv;

	rv = vlib_punt_reason_alloc (hdl, "FWD_CPU", NULL, NULL, &r_fwd,
				     0 /* VNET_PUNT_REASON_F_IP4_PACKET */, NULL);
	if (rv)
	  vlib_log_err (l2_punt_logger,
			"l2-punt: punt reason FWD_CPU alloc failed: %d", rv);
	rv = vlib_punt_reason_alloc (hdl, "IP_EXCEPTION", NULL, NULL,
				     &r_exc, 0 /* VNET_PUNT_REASON_F_IP4_PACKET */,
				     NULL);
	if (rv)
	  vlib_log_err (l2_punt_logger,
			"l2-punt: punt reason IP_EXCEPTION alloc failed: %d",
			rv);
	pm->cpu_punt_reason_fwd_cpu = r_fwd;
	pm->cpu_punt_reason_ip_exception = r_exc;
	pm->cpu_punt_tx_node_index =
	  vlib_get_node_by_name (vm, (u8 *) "l2-punt-cpu-tx") ?
	    vlib_get_node_by_name (vm, (u8 *) "l2-punt-cpu-tx")->index : ~0;
	if (r_fwd)
	  (void) vlib_punt_register (hdl, r_fwd, "l2-punt-cpu-tx");
	if (r_exc)
	  (void) vlib_punt_register (hdl, r_exc, "l2-punt-cpu-tx");
	vlib_log_info (l2_punt_logger,
		       "l2-punt: cpu punt reasons FWD_CPU=%u IP_EXCEPTION=%u "
		       "(tx node %s)",
		       r_fwd, r_exc,
		       pm->cpu_punt_tx_node_index != ~0 ? "l2-punt-cpu-tx" :
							   "MISSING");
      }
  }

  vlib_log_info (l2_punt_logger, "l2-punt plugin loaded (socket %s, policy %s)",
		 pm->server_fd >= 0 ? pm->server_path : "none",
		 pm->policy_ops ? "on" : "off");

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
