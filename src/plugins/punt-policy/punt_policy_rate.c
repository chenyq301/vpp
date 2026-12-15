/*
 * Copyright (c) 2026
 * SPDX-License-Identifier: Apache-2.0
 *
 * punt_policy_rate.c - 令牌桶纯逻辑（不依赖 VPP 运行时，可单测）
 *
 * 算法：标准令牌桶。
 *   tokens += (now - last_update) * pps   （上限 burst）
 *   tokens >= 1 -> tokens -= 1，放行；否则限速。
 *   pps == 0 表示不限速；burst == 0 时取 max(pps,1)；
 *   首次使用（last_update == 0）满桶。
 *
 * 注意：now 单位为秒（clib_time_now(&clib_time)），f64 纳秒精度足够；
 * 多 worker 时调用方按线程传入独立桶（速率均分，见 punt_policy_plugin.c）。
 */
#include <vlib/vlib.h>
#include <punt-policy/punt_policy.h>

int
punt_policy_rate_allow (punt_policy_bucket_t * b, u32 pps, u32 burst,
			f64 now)
{
  f64 cap;

  if (!b)
    return 1;
  if (pps == 0)
    {
      b->passed++;
      b->last_update = now;
      return 1;
    }

  cap = (f64) (burst ? burst : (pps ? pps : 1));

  if (b->last_update == 0.0)
    {
      /* 首次使用：满桶。 */
      b->tokens = cap;
      b->last_update = now;
    }
  else if (now > b->last_update)
    {
      b->tokens += (now - b->last_update) * (f64) pps;
      if (b->tokens > cap)
	b->tokens = cap;
      b->last_update = now;
    }

  if (b->tokens >= 1.0)
    {
      b->tokens -= 1.0;
      b->passed++;
      return 1;
    }

  b->dropped++;
  return 0;
}
