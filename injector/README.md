# injector — public edition

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

This tree carries the bench sensor only:

- `src\EdrSim.cpp` — a miniature EDR (inline hooks on the syscall path, a thread-slot table, call-stack checks) that grades injection paths in the lab.
- `build.bat` → `build\EdrSim.dll`.

The manual-map injector engine (`Cs2Injector.exe`: `Injector`, `Driver`, `Interface`, the `SyscallKit` backend) and its satellites (`Payload`, `InternalEsp`, `D3dTarget`, `SyscallTest`) ship in the RIPwned subscriber edition (https://t.me/ripwned). `PROVENANCE.md` records where the lab's engine came from and what was rewritten.
