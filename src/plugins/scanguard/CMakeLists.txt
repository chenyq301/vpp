# scanguard - 扫描探测防护插件
# 对应设计：~/opencode/vpp-sdk/scanguard/01-方案设计.md（v1.4）、07-VPP-SDK接口设计.md（M1）
add_vpp_plugin(scanguard
  SOURCES
  scanguard_plugin.c
  scanguard_node.c
  scanguard_cli.c
  scanguard_cfg.c
  scanguard_api.c

  API_FILES
  scanguard.api

  INSTALL_HEADERS
  scanguard.h
)
