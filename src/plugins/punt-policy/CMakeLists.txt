# punt-policy - CPU 协议栈保护（punt policer）
#
# 独立插件：按协议 reason（l2-punt 分类）做令牌桶限速、颜色/优先级、
# 超限 drop + 告警（携带告警原因 + 协议名）。
add_vpp_plugin(punt-policy
  SOURCES
  punt_policy_plugin.c
  punt_policy_rate.c
  punt_policy_cfg.c
  punt_policy_api.c
  punt_policy_cli.c

  API_FILES
  punt_policy.api

  INSTALL_HEADERS
  punt_policy.h

  # 导出 punt_policy_l2_ops_get 给 l2-punt 插件 dlsym（见 l2_punt_plugin.c）。
  LINK_FLAGS "-Wl,--export-dynamic"
)
