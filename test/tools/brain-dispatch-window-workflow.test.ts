import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from 'yaml';

// #143-a (S-147-03): pins the trust guards of the window measurement workflow (Astra ruling D2): a pull request
// only compiles without privileges; the guest runs only by dispatch from develop, after the manifest gate, and
// measures in a boot with no network device.
const text = readFileSync(new URL('../../.github/workflows/brain-dispatch-window.yml', import.meta.url), 'utf8');
type Step = { name?: string; uses?: string; run?: string; with?: Record<string, unknown> };
type Job = { if?: string; 'runs-on'?: unknown; steps: Step[]; permissions?: unknown };
const workflow = parse(text) as { on: Record<string, unknown>; permissions: unknown; jobs: Record<string, Job> };
const { compile, refuse, measure } = workflow.jobs as Record<'compile' | 'refuse' | 'measure', Job>;
const runs = (job: Job) => job.steps.map(step => step.run ?? '').join('\n');

void test('#143-a window workflow triggers: dispatch and path-filtered pull requests only', () => {
  assert.deepEqual(Object.keys(workflow.on).sort(), ['pull_request', 'workflow_dispatch']);
  assert.equal(workflow.on.workflow_dispatch, null, 'no dispatch inputs');
  assert.deepEqual((workflow.on.pull_request as { paths: string[] }).paths, ['native/brain-dispatch-window/**',
    'tools/brain-dispatch/**', 'tools/brain-dispatch-window-evidence.ts', '.github/workflows/brain-dispatch-window.yml']);
  assert.deepEqual(workflow.permissions, { contents: 'read' });
  assert.deepEqual(Object.keys(workflow.jobs), ['compile', 'refuse', 'measure']);
  for (const job of Object.values(workflow.jobs)) assert.equal(job.permissions, undefined, 'no job widens permissions');
  assert.doesNotMatch(text, /secrets\.|\$\{\{\s*secrets/);
});

void test('#143-a window workflow guards: compile on pull requests, measure only on a develop dispatch', () => {
  assert.equal(compile.if, "github.event_name == 'pull_request'");
  assert.equal(refuse.if, "github.event_name == 'workflow_dispatch' && github.ref != 'refs/heads/develop'");
  assert.equal(measure.if, "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/develop'");
  assert.match(runs(refuse), /exit 1$/m);
  // The pull-request job never elevates and never runs what it compiled.
  const commands = runs(compile).split('\n').filter(line => !/^\s*#/.test(line)).join('\n');
  assert.doesNotMatch(commands, /\bsudo\b|qemu|\.\/window\b|bpf_prog|kvm/i);
  assert.match(runs(compile), /gcc -fsyntax-only/);
  for (const job of [compile, measure]) {
    const checkout = job.steps.find(step => step.uses?.startsWith('actions/checkout@'));
    assert.equal(checkout?.with?.['persist-credentials'], false);
  }
  assert.equal(measure.steps.find(step => step.uses?.startsWith('actions/checkout@'))?.with?.ref, '${{ github.workflow_sha }}');
});

void test('#143-a window workflow: manifest gate before KVM, measuring boot without network', () => {
  const names = measure.steps.map(step => step.name ?? step.uses ?? '');
  const gate = names.indexOf('Require an approved manifest');
  assert.ok(gate >= 0 && gate < names.indexOf('Enable KVM and install QEMU') && gate < names.indexOf('Run the guest'));
  assert.match(measure.steps[gate]!.run ?? '', /npm ci --ignore-scripts[^\n]*\n\s*node tools\/brain-dispatch-window-evidence\.ts manifest /);
  const boot = measure.steps.find(step => step.name === 'Run the guest')?.run ?? '';
  assert.match(boot, /boot prepare \d+ -nic user,model=virtio-net-pci/);
  assert.match(boot, /boot window \d+ -nic none/);
  assert.match(boot, /tr -d '\\r'/, 'serial markers compared without CR');
  const bootCommands = boot.split('\n').filter(line => !/^\s*#/.test(line)).join('\n');
  assert.equal((bootCommands.match(/-nic /g) ?? []).length, 2, 'only the two boots choose a network setting');
});
