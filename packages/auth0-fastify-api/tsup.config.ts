import { defineConfig } from "tsup";

export default defineConfig([
  {
    entry: [
      "src/index.ts",
      "src/api/index.ts",
    ],
    format: ["cjs", "esm"],
    dts: {
      compilerOptions: {
        // tsup always injects `baseUrl`, which TypeScript 6 flags as deprecated (TS5101).
        ignoreDeprecations: "6.0",
      },
    },
    sourcemap: true,
  },
]);