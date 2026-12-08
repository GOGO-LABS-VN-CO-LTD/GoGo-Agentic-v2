import { execFile } from 'node:child_process';
import { constants } from 'node:fs';
import type { Stats } from 'node:fs';
import { access, lstat, realpath } from 'node:fs/promises';
import { dirname, sep } from 'node:path';

// Darwin sys/acl.h: list, search, readattr, readextattr, readsecurity, synchronize.
const readOnlyAclMask = (1n << 1n) | (1n << 3n) | (1n << 7n) | (1n << 9n) | (1n << 11n) | (1n << 20n);

// Read Darwin file security metadata directly. ls can report the same marker for an absent ACL and a read error.
const readDarwinAcl = `
module Darwin
  extend Fiddle::Importer
  dlload Fiddle.dlopen(nil)
  extern 'void* filesec_init()'
  extern 'int lstatx_np(const char*, void*, void*)'
  extern 'int filesec_query_property(void*, int, void*)'
  extern 'int filesec_get_property(void*, int, void*)'
  extern 'int acl_valid(void*)'
  extern 'int acl_get_entry(void*, int, void*)'
  extern 'int acl_get_tag_type(void*, void*)'
  extern 'int acl_get_permset_mask_np(void*, void*)'
end

FILESEC_ACL = 5
security = Darwin.filesec_init
abort if security.null?
# lstatx_np requires writable storage for struct stat, which fits in 1024 bytes on Darwin.
stat = Fiddle::Pointer.malloc(1024, Fiddle::RUBY_FREE)
present = Fiddle::Pointer.malloc(Fiddle::SIZEOF_INT, Fiddle::RUBY_FREE)
abort unless Darwin.lstatx_np(ARGV.fetch(0), stat, security).zero?
abort unless Darwin.filesec_query_property(security, FILESEC_ACL, present).zero?
exit if present[0, Fiddle::SIZEOF_INT].unpack1('i').zero?

pointer = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP, Fiddle::RUBY_FREE)
abort unless Darwin.filesec_get_property(security, FILESEC_ACL, pointer).zero?
acl = pointer.ptr
abort unless Darwin.acl_valid(acl).zero?
tag = Fiddle::Pointer.malloc(Fiddle::SIZEOF_INT, Fiddle::RUBY_FREE)
mask = Fiddle::Pointer.malloc(8, Fiddle::RUBY_FREE)
index = 0 # ACL_FIRST_ENTRY
while Darwin.acl_get_entry(acl, index, pointer).zero?
  entry = pointer.ptr
  abort unless Darwin.acl_get_tag_type(entry, tag).zero? && Darwin.acl_get_permset_mask_np(entry, mask).zero?
  puts "#{tag[0, Fiddle::SIZEOF_INT].unpack1('i')} #{mask[0, 8].unpack1('Q')}"
  index = -1 # ACL_NEXT_ENTRY
end
abort unless Fiddle.last_error == Errno::EINVAL::Errno # End of a validated ACL.
`;

async function requireCustodyAcl(path: string): Promise<void> {
  const listing = await new Promise<string>((resolve, reject) => {
    execFile('/usr/bin/ruby', ['--disable-gems', '-rfiddle/import', '-e', readDarwinAcl, '--', path],
      { env: { LC_ALL: 'C' }, timeout: 2_000 }, (error, stdout, stderr) => {
        if (error || stderr) reject(new Error('g5_path_custody_required'));
        else resolve(stdout);
      });
  });
  if (listing === '') return;
  for (const entry of listing.trimEnd().split('\n')) {
    // Darwin ACL_EXTENDED_ALLOW is 1 and ACL_EXTENDED_DENY is 2.
    const acl = /^([12]) (\d+)$/u.exec(entry);
    if (!acl || (acl[1] === '1' && (BigInt(acl[2]!) & ~readOnlyAclMask) !== 0n)) {
      throw new Error('g5_path_custody_required');
    }
  }
}

export async function requireHomeCustody(home: string) {
  if (await realpath(home) !== home) throw new Error('g5_path_custody_required');
  const chain = [home];
  for (let current = home; current !== sep;) {
    current = dirname(current);
    chain.unshift(current);
  }
  const directories = new Map<string, Stats>();
  for (const path of chain) {
    const stat = await lstat(path);
    if (!stat.isDirectory() || stat.uid !== 0 || (stat.mode & 0o022) !== 0) throw new Error('g5_path_custody_required');
    const writable = await access(path, constants.W_OK).then(() => true, (error: NodeJS.ErrnoException) => {
      if (error.code !== 'EACCES' && error.code !== 'EROFS') throw error;
      return false;
    });
    if (writable) throw new Error('g5_path_custody_required');
    await requireCustodyAcl(path);
    directories.set(path, stat);
  }
  return directories;
}
