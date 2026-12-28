import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["tests/**/*.test.mts"],
    testTimeout: 15_000,
  },
});
