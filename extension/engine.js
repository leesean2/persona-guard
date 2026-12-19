"use strict";
// Loads the rule engine (engine.wasm, built from the server's own rule code by
// scripts/build-engine-wasm.sh) and scores a report body on this device (offline check). No network: the bytes
// come from the extension package (or from the test). Global `PGEngine` in the side panel,
// module in `node --test`.
(function (root) {
  async function create(bytes) {
    const { instance } = await WebAssembly.instantiate(bytes, {});
    const x = instance.exports;
    const enc = new TextEncoder(), dec = new TextDecoder();
    // `report` is a POST /reports body (lib.js buildCheck); `extra` may carry `iocs` and
    // `domain_checks` (see engine-wasm/src/lib.rs). Returns the assessment or throws.
    function evaluate(report, lang, now, extra) {
      const input = enc.encode(JSON.stringify(Object.assign({ lang: lang || "ko", now: (now || new Date()).toISOString(), report }, extra || {})));
      const ptr = x.pg_alloc(input.length);
      new Uint8Array(x.memory.buffer, ptr, input.length).set(input);
      const packed = x.pg_evaluate(ptr, input.length); // BigInt: out_ptr << 32 | out_len
      x.pg_free(ptr, input.length);
      const outPtr = Number(packed >> 32n), outLen = Number(packed & 0xffffffffn);
      const out = JSON.parse(dec.decode(new Uint8Array(x.memory.buffer, outPtr, outLen)));
      x.pg_free(outPtr, outLen);
      if (out.error) throw new Error(out.error);
      return out;
    }
    return { evaluate };
  }
  const api = { create };
  if (typeof module === "object" && module.exports) module.exports = api; else root.PGEngine = api;
})(typeof self !== "undefined" ? self : this);
