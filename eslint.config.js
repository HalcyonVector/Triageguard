import js from "@eslint/js";
import globals from "globals";

export default [
  { ignores: [".venv/**", "site/**"] },
  js.configs.recommended,
  {
    files: ["dashboard/js/**/*.js"],
    languageOptions: { ecmaVersion: 2023, sourceType: "module", globals: globals.browser },
    rules: {
      eqeqeq: ["error", "always", { null: "ignore" }],
      "no-var": "error",
      "prefer-const": "error",
      "max-lines": ["error", 500],
    },
  },
];
