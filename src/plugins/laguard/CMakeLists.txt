# laguard - 经典网络攻击防护插件
# 与 src/plugins/policer 等对齐：API_FILES 触发 vapi 生成，
# INSTALL_HEADERS 让 laguard.h 进入安装树（SDK 不依赖，但运维工具可用）。
add_vpp_plugin(laguard
  SOURCES
  laguard_plugin.c
  laguard_frag.c
  laguard_action.c
  laguard_node.c
  laguard_cfg.c
  laguard_cli.c
  laguard_api.c

  MULTIARCH_SOURCES
  laguard_node.c
  laguard_action.c

  API_FILES
  laguard.api

  INSTALL_HEADERS
  laguard.h
)
