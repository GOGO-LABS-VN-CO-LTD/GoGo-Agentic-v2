// I6d 5b-1 review (Astra, additional check; F-04): the owners the custody readers require, read from the kernel and the
// commissioning rule, never from a caller argument. A service's custody file belongs to this process's UID; the shared
// public config belongs to root. Production code never replaces these methods (a guard test fails on any reference
// outside the readers); only a unit test stands in for a file staged by another UID, or for root, with `t.mock.method`,
// because it cannot create such a file without root.
export const custodyOwner = {
  service: (): number | undefined => process.getuid?.(),
  publicConfig: (): number => 0,
};
