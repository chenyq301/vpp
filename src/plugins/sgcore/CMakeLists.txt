# sgcore - 统一源策略插件（P1）
# 设计：opencode/vpp-sdk/sgcore/01-方案设计.md（v0.5）
add_vpp_plugin(sgcore
  SOURCES
  sgcore_plugin.c
  sgcore_policy.c
  sgcore_node.c
  sgcore_api.c
  sgcore_cli.c

  API_FILES
  sgcore.api

  INSTALL_HEADERS
  sgcore.h
  sgcore_tables.h
)
