import { readFileSync } from 'node:fs';
import { inspect } from './trusted-admission/inspect.ts';
import { verifyReceipt } from './trusted-admission/verify.ts';

function readJson(file: string): unknown {
  return JSON.parse(readFileSync(file, 'utf8'));
}

if (import.meta.main) {
  try {
    const [command, ...args] = process.argv.slice(2);
    const [first, second, base, candidate, control] = args;
    let output: unknown;
    if (command === 'inspect' && args.length === 5 && first) {
      output = inspect(first, second, base, candidate, control);
    } else if (command === 'verify' && args.length === 2 && first && second) {
      output = verifyReceipt(readJson(first), readJson(second));
    } else {
      throw new Error([
        'Usage: node --import tsx tools/trusted-admission.ts',
        '  inspect <absolute-git-dir> <target> <target-tip-sha> <candidate-sha> <control-sha>',
        '  verify <trusted-context.json> <collected-evidence.json>',
      ].join('\n'));
    }
    console.log(JSON.stringify(output, null, 2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
