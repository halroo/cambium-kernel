/* SPDX-License-Identifier: MIT */
#ifndef __INTEL_I915_PRIME_SELFTEST_H__
#define __INTEL_I915_PRIME_SELFTEST_H__

struct dma_buf;

/* Optional mock-device selftest in the i915 module; called from a user mm. */
int i915_mock_prime_mmap_ownership(struct dma_buf *foreign);

#endif
