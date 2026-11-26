export interface ClearcapWasmExports {
  memory: WebAssembly.Memory;
  clearcap_alloc: (len: number) => number;
  clearcap_dealloc: (ptr: number, len: number) => void;
  clearcap_dispatch: (ptr: number, len: number) => bigint;
}

export function dispatchWasmCommand<T>(
  exports: ClearcapWasmExports,
  command: Record<string, unknown>
): { data: T; elapsedMs: number } {
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const inputBytes = encoder.encode(JSON.stringify(command));

  const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
  const inPtr = exports.clearcap_alloc(inputBytes.length);

  try {
    const memIn = new Uint8Array(exports.memory.buffer, inPtr, inputBytes.length);
    memIn.set(inputBytes);

    const packed = exports.clearcap_dispatch(inPtr, inputBytes.length);
    const outPtr = Number(packed >> BigInt(32));
    const outLen = Number(packed & BigInt(0xffffffff));

    const outCopy = new Uint8Array(exports.memory.buffer, outPtr, outLen).slice();
    exports.clearcap_dealloc(outPtr, outLen);

    const elapsedMs = Math.max(
      0.05,
      Math.round(
        ((typeof performance !== "undefined" ? performance.now() : Date.now()) - t0) * 100
      ) / 100
    );

    const parsed = JSON.parse(decoder.decode(outCopy)) as T & { error?: string };
    if (parsed && typeof parsed === "object" && "error" in parsed && parsed.error) {
      throw new Error(parsed.error);
    }
    return { data: parsed, elapsedMs };
  } finally {
    exports.clearcap_dealloc(inPtr, inputBytes.length);
  }
}
