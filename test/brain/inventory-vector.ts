// Fixed v1 vector independently encoded with Python struct and uuid.
export const inventoryVector = [
  {
    environment_id: 'dev-fixture',
    caller_scope_id: 'organization|company|ws|app',
    brain_scope_id: 'organization|company||',
    brain_id: 'brain',
    generation: 9007199254740991,
    provider_instance: 'cognee',
    dataset_id: '12345678-9abc-4def-8123-456789abcdef',
    principal_id: 'z',
    actor_id: 'actor-b',
    credential_epoch: 256,
    grant_id: 'grant',
    grant_revision: 513,
    grant_epoch: 65536,
    provision_command_id: 'provision',
    provision_command_digest: 'abababababababababababababababababababababababababababababababab',
    native_subject_digest: '2121212121212121212121212121212121212121212121212121212121212121'
  },
  {
    environment_id: 'dev-fixture',
    caller_scope_id: 'organization|company|ws|app',
    brain_scope_id: 'organization|company||',
    brain_id: 'brain',
    generation: 9007199254740991,
    provider_instance: 'cognee',
    dataset_id: '12345678-9abc-4def-8123-456789abcdef',
    principal_id: 'worker-a',
    actor_id: 'actor-a',
    credential_epoch: 256,
    grant_id: 'grant',
    grant_revision: 513,
    grant_epoch: 65536,
    provision_command_id: 'provision',
    provision_command_digest: 'abababababababababababababababababababababababababababababababab',
    native_subject_digest: 'cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd'
  }
] as const;
export const inventoryHex =
  '676f676f2e627261696e2e66697273742d69737375616e63652d696e76656e746f72792e7631000000000b6465762d66' +
  '697874757265000000020000000b6465762d666978747572650000001b6f7267616e697a6174696f6e7c636f6d70616e' +
  '797c77737c617070000000166f7267616e697a6174696f6e7c636f6d70616e797c7c00000005627261696e001fffffff' +
  'ffffff00000006636f676e6565123456789abc4def8123456789abcdef000000017a000000076163746f722d62000000' +
  '0000000100000000056772616e74000000000000020100000000000100000000000970726f766973696f6eababababab' +
  'ababababababababababababababababababababababababababab212121212121212121212121212121212121212121' +
  '21212121212121212121210000000b6465762d666978747572650000001b6f7267616e697a6174696f6e7c636f6d7061' +
  '6e797c77737c617070000000166f7267616e697a6174696f6e7c636f6d70616e797c7c00000005627261696e001fffff' +
  'ffffffff00000006636f676e6565123456789abc4def8123456789abcdef00000008776f726b65722d61000000076163' +
  '746f722d610000000000000100000000056772616e74000000000000020100000000000100000000000970726f766973' +
  '696f6eababababababababababababababababababababababababababababababababcdcdcdcdcdcdcdcdcdcdcdcdcd' +
  'cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd';
export const inventoryHash = 'aec2fde65dcccf3705bdcdedfb5563ea92ebe4ad560ab942f3f6d246ef10d94c';
