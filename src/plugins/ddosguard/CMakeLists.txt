# ddosguard - 抗 DoS/DDoS 插件
add_vpp_plugin(ddosguard
  SOURCES
  ddosguard_plugin.c
  ddosguard_node.c
  ddosguard_cfg.c
  ddosguard_action.c
  ddosguard_cli.c
  ddosguard_api.c

  MULTIARCH_SOURCES
  ddosguard_node.c

  API_FILES
  ddosguard.api

  INSTALL_HEADERS
  ddosguard.h
)
