// A transport served in memory by handlers typed from the generated service descriptors, for
// tests and the demo (design/17 §2.5). Pages can't tell it from the real transport.
import { type ConnectRouter, createRouterTransport, type Transport } from "@connectrpc/connect";

/** A fake transport whose routes `register` adds. */
export function fakeTransport(register: (router: ConnectRouter) => void): Transport {
  return createRouterTransport(register);
}
