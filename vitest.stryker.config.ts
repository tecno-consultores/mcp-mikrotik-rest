// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    pool: 'threads',
    poolOptions: {
      threads: {
        singleThread: true,
      },
    },
    isolate: false,
    include: ['tests/**/*.test.ts'],
    exclude: [
      'tests/integration/liveChrSelfTest.test.ts',
      'tests/integration/wave3RealWorldSuites.test.ts',
    ],
    testTimeout: 15000,
    hookTimeout: 15000,
  },
});
