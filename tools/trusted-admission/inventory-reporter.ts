// #578: node:test reporter for the protected base measurement of deleted test files (retirement.ts gitBaseMeasurer).
interface TestEvent { type: string; data: { name?: unknown; nesting?: unknown; file?: unknown; skip?: unknown; todo?: unknown;
  details?: { type?: unknown } } }

export default async function* inventoryReporter(source: AsyncIterable<TestEvent>): AsyncGenerator<string> {
  for await (const { type, data } of source) {
    if (type !== 'test:pass' && type !== 'test:fail') continue;
    yield JSON.stringify({ outcome: type === 'test:pass' ? 'pass' : 'fail', name: data.name, nesting: data.nesting,
      file: data.file, suite: data.details?.type === 'suite', skip: data.skip !== undefined, todo: data.todo !== undefined }) + '\n';
  }
}
