import { defineConfig } from 'vite-plus';

export default defineConfig({
  lint: {
    ignorePatterns: ['dist/**', 'node_modules/**', '**/*.config.*', '.husky/**'],
    plugins: ['unicorn', 'promise', 'import'],
    categories: {
      correctness: 'error',
      suspicious: 'warn',
      pedantic: 'off',
      perf: 'warn',
      style: 'off',
    },
    rules: {
      'unicorn/filename-case': 'off',
      'import/no-duplicates': 'error',
    },
  },
  fmt: {
    semi: true,
    singleQuote: true,
    trailingComma: 'all',
    printWidth: 100,
    tabWidth: 2,
    useTabs: false,
    arrowParens: 'always',
    bracketSpacing: true,
    endOfLine: 'lf',
    singleAttributePerLine: true,
    ignorePatterns: [
      'dist/**',
      'node_modules/**',
      'package-lock.json',
      '.husky/**',
      'CHANGELOG.md',
    ],
  },
  staged: {
    '*.{json,yaml,yml,md}': 'vp fmt --write',
    '*.{sh,txt}': 'bash tests/adversarial-test.sh',
  },
});
