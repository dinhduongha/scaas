// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The tests' way to a wasm instance: the shipped package gives none, so the harness keeps the one its glue instantiates and
// may put other exports in front of it (a counted allocator). Test-only, never shipped.

/** Runs `load` (a glue's loader) with WebAssembly's constructors watched: the instance it made, once `load` is done.
 *  `seen(exports)` gives the exports the glue gets. */
export async function capture(load, seen = (e) => e) {
  const real = { Instance: WebAssembly.Instance, instantiate: WebAssembly.instantiate };
  let instance;
  const given = (i) => {
    instance = i;
    return { exports: seen(i.exports) };
  };
  WebAssembly.Instance = function (module, imports) {
    return given(new real.Instance(module, imports));
  };
  WebAssembly.instantiate = async (source, imports) => {
    const r = await real.instantiate(source, imports);
    return r instanceof real.Instance ? given(r) : { module: r.module, instance: given(r.instance) };
  };
  try {
    const result = await load();
    if (!instance) throw new Error("the glue made no instance");
    return { instance, result };
  } finally {
    Object.assign(WebAssembly, real);
  }
}

/** Whether `bytes` stand somewhere in the instance's linear memory now. */
export const inMemory = (instance, bytes) =>
  Buffer.from(instance.exports.memory.buffer).indexOf(Buffer.from(bytes)) !== -1;

/** Where `value` reaches the instance: the path of the first property that is the instance, its exports, one of them, its
 *  memory or a view of it; null when none does. */
export function alias(value, instance, path = "", seen = new Set()) {
  const { exports } = instance;
  const { memory } = exports;
  const buffer = ArrayBuffer.isView(value) ? value.buffer : value;
  if (
    value instanceof WebAssembly.Memory ||
    Object.values(exports).includes(value) ||
    [instance, exports, memory.buffer].includes(value) ||
    buffer === memory.buffer
  )
    return path || "itself";
  if (value === null || !["object", "function"].includes(typeof value) || seen.has(value)) return null;
  seen.add(value);
  if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) return null;
  for (const k of Reflect.ownKeys(value)) {
    const d = Object.getOwnPropertyDescriptor(value, k);
    const at = "value" in d ? alias(d.value, instance, `${path}.${String(k)}`, seen) : null;
    if (at) return at;
  }
  return null;
}
