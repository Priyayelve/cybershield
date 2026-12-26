import typescript from "typescript-eslint";
export default [
  ...typescript.configs.recommended,
  { rules: { "no-debugger": "error", "no-constant-condition": "error" } },
];
