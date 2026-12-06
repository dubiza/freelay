import { defineConfig } from "vitest/config";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";

export default defineConfig(async () => {
  const migrations = await readD1Migrations("./migrations");
  return {
    test: {
      setupFiles: ["./test/setup.ts"],
    },
    plugins: [
      cloudflareTest({
        wrangler: { configPath: "./wrangler.jsonc" },
        miniflare: {
          bindings: {
            TEST_MIGRATIONS: migrations,
            OWNER_EMAIL: "owner@gmail.com",
            OWNER_DISPLAY_NAME: "",
            OWNER_REDACT_NAMES: "Alex Rivera,Alex",
            ADMIN_API_KEY: "test-admin-secret-key-0123456789abcdef",
            BITWARDEN_API_KEY: "test-bitwarden-create-only-key-012345",
            HMAC_SECRET: "",
          },
        },
      }),
    ],
  };
});
