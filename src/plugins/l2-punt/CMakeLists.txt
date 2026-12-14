# l2-punt - L2 控制报文上送插件
#
# 目标：为 STP/LACP/EAPOL/LLDP/PTP 提供 VPP 原生的 L2 上送通道。
# 挂载点：l2-input-nonip 弧（L2 模式下的非 IP 帧）。
#
# 下行复用 core PUNT_L2，不新造通道。

add_vpp_plugin(l2-punt
  SOURCES
  l2_punt.c
  l2_punt_plugin.c
  l2_punt_api.c
  l2_punt_cli.c
  l2_punt_node.c
  l2_punt_tx.c

  API_FILES
  l2_punt.api

  INSTALL_HEADERS
  l2_punt.h
)
