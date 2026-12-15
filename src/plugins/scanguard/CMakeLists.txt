# scanguard - 扫描探测防护插件（v3.4，P1）
# 设计：opencode/vpp-sdk/scanguard/01-方案设计.md（v3.4）、02-VPP-SDK接口设计.md（v3.4）
# 依赖：sgcore（DROP 裁决与 BLOCK 黑名单经 sgcore 导出函数；运行时解析，未加载时降级为 ALERT）
add_vpp_plugin(scanguard
  SOURCES
  scanguard_plugin.c
  scanguard_cfg.c
  scanguard_det.c
  scanguard_node.c
  scanguard_api.c
  scanguard_cli.c
  scanguard_agg.c

  API_FILES
  scanguard.api

  INSTALL_HEADERS
  scanguard.h
)
