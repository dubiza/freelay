import { applyD1Migrations } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { beforeEach } from "vitest";

declare global {
  namespace Cloudflare {
    interface Env {
      TEST_MIGRATIONS?: Parameters<typeof applyD1Migrations>[1];
    }
  }
}

beforeEach(async () => {
  if (!env.TEST_MIGRATIONS) {
    throw new Error("TEST_MIGRATIONS binding is missing in vitest.config.ts");
  }
  await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
});
