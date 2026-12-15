// Load SQLite before the execution import graph so its Node 22 startup warning
// cannot add a line to the CLI diagnostic. Keep all other warnings enabled.
const emitWarning = Reflect.get(process, 'emitWarning');
try {
  process.emitWarning = new Proxy(emitWarning, {
    apply(target, receiver, args) {
      const [message, type] = args as unknown[];
      if (type === 'ExperimentalWarning' && message === 'SQLite is an experimental feature and might change at any time') return;
      Reflect.apply(target, receiver, args);
    },
  });
  process.getBuiltinModule('node:sqlite');
} finally {
  process.emitWarning = emitWarning;
}
