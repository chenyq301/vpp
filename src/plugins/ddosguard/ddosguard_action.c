/* SPDX-License-Identifier: Apache-2.0
 * ddosguard_action.c - 动作引擎占位
 *
 * 当前动作（ALERT/DROP/LIMIT/BLOCK/COPY_TO_CPU）的实现集中在
 * ddosguard_node.c 的快路径与 ddosguard_plugin.c 的规则安装逻辑中。
 * 本文件保留作为后续 SYN proxy / ACL 下沉等增强动作的落点。
 */
#include <vlib/vlib.h>
#include <ddosguard/ddosguard.h>

/* 供外部工具查询动作名（与 .api 枚举一致） */
u8 *
format_ddosguard_action (u8 *s, va_list *args)
{
  u8 a = va_arg (*args, u32);
  if (a == 0)
    return format (s, "none");
  if (a & DDOSGUARD_ACTION_ALERT)
    s = format (s, "alert");
  if (a & DDOSGUARD_ACTION_DROP)
    s = format (s, "+drop");
  if (a & DDOSGUARD_ACTION_BLOCK)
    s = format (s, "+block");
  if (a & DDOSGUARD_ACTION_LIMIT)
    s = format (s, "+limit");
  if (a & DDOSGUARD_ACTION_COPY_TO_CPU)
    s = format (s, "+copy");
  return s;
}
