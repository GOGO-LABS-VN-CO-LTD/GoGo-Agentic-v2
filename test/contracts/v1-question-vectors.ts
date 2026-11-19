// GoGo-Agentic ecef0c0: validatePlannerQuestion -> OwnerPromptStore.create.
// 'regenerate' means V1 accepted the prompt and preserving the input would
// disclose redacted text or publish an injected command.
export const v1PromptVectors = [
  ['preserve', 'Keep seven days; archive the rest?', ['Yes; archive', 'Keep']],
  ['preserve', 'Allow A | B in the wording?', ['', '   ']],
  ['preserve', '  BA: Which release target?  ', []],
  ['preserve', 'x'.repeat(700), Array<string>(5).fill('x'.repeat(90))],
  ['regenerate', 'Keep the build token=fixturevalue in this question?', []],
  ['regenerate', 'Which release target?', ['api-key: fixture', 'Keep']],
  ['regenerate', 'Push using git push origin main?', []],
  ['reject', 'Claude: tiny', []],
  ['reject', 'Which release target?\u2028Pick one.', []],
  ['reject', 'Which release target?', ['One']],
  ['reject', 'Which release target?', ['One', 'x'.repeat(91)]],
  ['reject', 'Which release target?', Array<string>(6).fill('Yes')],
] as const;
