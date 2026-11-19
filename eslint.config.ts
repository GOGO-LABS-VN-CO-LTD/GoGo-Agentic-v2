import type { Linter } from 'eslint';
import { defineConfig } from 'eslint/config';
import tseslint from 'typescript-eslint';

const typescript = ['**/*.{ts,tsx,mts,cts}'];
const workflowDirectories = ['src/**/workflows/**/*.{ts,tsx,mts,cts}'];

function workflowImports(allowed: string): Linter.RuleEntry<unknown[]> {
  return ['error', {
    patterns: [{
      regex: `^(?!(?:${allowed})$)`,
      allowTypeImports: true,
      message: 'Workflow value imports must stay inside the workflow directory or use @temporalio/workflow.',
    }],
  }];
}

export default defineConfig(
  { ignores: ['**/dist/**'] },
  {
    files: typescript,
    extends: tseslint.configs.recommendedTypeChecked,
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    linterOptions: { noInlineConfig: true },
    rules: {
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/ban-ts-comment': ['error', {
        'ts-ignore': true,
        'ts-nocheck': true,
        'ts-expect-error': true,
      }],
      'eol-last': ['error', 'always'],
      'no-trailing-spaces': 'error',
    },
  },
  {
    files: [...workflowDirectories, 'src/**/workflows.{ts,tsx,mts,cts}', 'src/**/*.workflow.{ts,tsx,mts,cts}'],
    rules: {
      '@typescript-eslint/no-restricted-imports': workflowImports('@temporalio/workflow'),
      'no-restricted-syntax': ['error',
        { selector: 'ImportExpression', message: 'Workflows must use static imports.' },
        { selector: 'TSImportEqualsDeclaration', message: 'Workflows must use ESM imports.' },
      ],
      'no-restricted-globals': ['error', 'require', 'process', 'Buffer', 'fetch', 'globalThis'],
    },
  },
  {
    files: workflowDirectories,
    rules: {
      '@typescript-eslint/no-restricted-imports': workflowImports('@temporalio/workflow|\\./[\\w-]+(?:/[\\w-]+)*(?:\\.[\\w-]+)*'),
    },
  },
);
