# Tensor-encoded shellcode

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

Static-evasion encoding: shellcode bytes → normalized floats → 16-bit
float tensor; the loader rebuilds a genuine `TensorFloat16Bit` and
reverses the normalization to recover the bytes. Reference flow:
github.com/Kaorrosi/TensorEncode-Shellcode (Defender 4.18.26100.4,
2026-12-08, static only — not a runtime-protection bypass).

Lab artifacts: `labs/loveletter/tools/tensor_encoder.cpp` (encoder),
`labs/loveletter/src/TensorLoader.{h,cpp}` (loader),
`labs/loveletter/tools/embed_tensor.py` (extract → encode → verify →
embed in one command).

## Mechanism

Encode: `buffer[i] / 255.0f` → `TensorFloat16Bit::CreateFromArray` →
`GetAsVectorView` → `XMConvertFloatToHalf`, 2 bytes per element.

Decode: halfs → `XMConvertHalfToFloat` → `TensorFloat16Bit::CreateFromArray`
→ `GetAsVectorView` → `× 255.0f`, `lroundf`, clamp 0..255 → `VirtualAlloc`
RW → `memcpy` → `VirtualProtect` PAGE_EXECUTE_READ → call.

The roundtrip is exact: 1/255 sits far above binary16's quantization
step near 1.0 (~0.0005), so every byte survives byte → half → byte.
Verified in python (`struct '<e'` unpack) and at runtime (decoded buffer
`memcmp`-identical to the assembled object).

## Verified result (2026-12-09, host)

192-byte PEB-walk demo payload → 384-byte tensor embedded as
`kTensorData[]`:

```
[loader] tensor decoded: 192 bytes (firstDiff=-1 tensor=00 orig=00)
[loader] self-inject: 192 bytes executed @ 0000027CAA8C0000
[loader] remote-inject: pid 3588 executed
```

Regenerate for a different payload:
`python tools/embed_tensor.py [obj] [encoder] [loader_src]` — refuses to
embed unless the roundtrip is byte-exact.

## Detection surface

- Static: no shellcode byte signature in the binary — the payload is a
  tensor of small floats. Claims of Defender static evasion are the
  reference's, not yet reproduced here (host AV is off).
- Runtime: unchanged — the decoded bytes still land in an unbacked
  RW→RX allocation and execute from there; EdrSim's Peregrine callstack
  check flags that exactly as before. Encoding buys static evasion only.

## Open questions

- Reproduce the static claim against a live Defender on the VM image
  (scan the embedded-tensor build vs the plain-bytes build).
- Larger payloads: tensor is 2× the shellcode size; fine for loaders,
  noticeable for staged blobs.
