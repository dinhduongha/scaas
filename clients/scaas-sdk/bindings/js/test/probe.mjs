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

/** How often `bytes` stand in the instance's linear memory now: its stack, its data and its heap. */
export function copies(instance, bytes) {
  const memory = Buffer.from(instance.exports.memory.buffer);
  let n = 0;
  for (let at = memory.indexOf(bytes); at !== -1; at = memory.indexOf(bytes, at + 1)) n++;
  return n;
}

/** Whether `bytes` stand somewhere in the instance's linear memory now. */
export const inMemory = (instance, bytes) => copies(instance, Buffer.from(bytes)) > 0;

/** The getters of the glue's classes, which throw on a prototype, no object of the class: wasm-bindgen's byte source, a number
 *  and the name of a stream's type. */
const PLAIN_GETTERS = [".prototype.autoAllocateChunkSize", ".prototype.type"];

/** Where `value` reaches the instance: the path of the first property that is the instance, its exports, one of them, its
 *  memory or a view of it; null when none does. A getter is asked on its object; one that throws is named too, what it
 *  gives being unknown, unless it is one of `PLAIN_GETTERS`. */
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
    const to = `${path}.${String(k)}`;
    let v = d.value;
    try {
      if (d.get) v = d.get.call(value);
    } catch {
      if (PLAIN_GETTERS.includes(to)) continue;
      return `${to} (its getter throws)`;
    }
    const at = alias(v, instance, to, seen);
    if (at) return at;
  }
  return null;
}
