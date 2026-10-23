import js from "@eslint/js";
import { defineConfig, globalIgnores } from "eslint/config";
import reactHooks from "eslint-plugin-react-hooks";
import globals from "globals";
import tseslint from "typescript-eslint";

export default defineConfig([
  globalIgnores(["dist", "src/api/schema.d.ts", "eslint.config.js"]),
  {
    files: ["**/*.{ts,tsx}"],
    extends: [js.configs.recommended, tseslint.configs.strictTypeChecked],
    languageOptions: {
      globals: globals.browser,
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    plugins: { "react-hooks": reactHooks },
    rules: {
      ...reactHooks.configs.recommended.rules,
      // Security rules for this project (docs/PLAN.md, "Security architecture"):
      // vulnerability descriptions, advisory titles and PoC links are untrusted
      // input and are only ever rendered as text.
      "no-restricted-syntax": [
        "error",
        {
          selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
          message: "Render untrusted text as text; never as HTML.",
        },
        {
          selector: "AssignmentExpression[left.property.name=/^(innerHTML|outerHTML)$/]",
          message: "Do not assign HTML strings to the DOM.",
        },
        {
          // e.g. cols={{ base: 1, sm: 3 }}: Mantine renders such props as a <style> element.
          selector: "JSXAttribute > JSXExpressionContainer > ObjectExpression > Property[key.name='base']",
          message: "Responsive Mantine props inject <style> elements, which the CSP (style-src 'self') blocks.",
        },
      ],
      "no-restricted-globals": [
        "error",
        { name: "localStorage", message: "Nothing sensitive goes into browser storage; the session lives in an HttpOnly cookie." },
        { name: "sessionStorage", message: "Nothing sensitive goes into browser storage; the session lives in an HttpOnly cookie." },
      ],
      "no-eval": "error",
      "no-implied-eval": "off",
      "@typescript-eslint/no-implied-eval": "error",
      "no-new-func": "error",
      "@typescript-eslint/restrict-template-expressions": ["error", { allowNumber: true }],
    },
  },
]);
