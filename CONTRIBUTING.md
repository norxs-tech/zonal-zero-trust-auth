# Contributing to norxs zonal-zero-trust-authenticator

norxs Technology LLC

Thank you for your interest in contributing. The rules below apply to every change.

## License Agreement

By submitting a pull request, you agree to two licenses for your contribution:

1. Everybody receives it under the **norxs Reference Implementation License v1.0** (see `LICENSE`).
2. norxs Technology LLC receives a perpetual, worldwide, irrevocable, royalty-free license to use,
   modify, sublicense and distribute it under other terms as well, including those of a commercial
   license.

You keep the copyright. Submit your own work only. If your employer holds rights to the code you
write, you need its permission first.

## Coding Standard

This project implements **AUTOSAR C++14**. Every contribution to `src/` and
`include/` **must** comply with all of the following constraints, checked
automatically by CI job `compliance-scan`:

| Constraint | Requirement |
|-----------|-------------|
| `try` / `catch` / `throw` | **0** occurrences |
| `new` / `delete` / `malloc` / `free` | **0** occurrences |
| `std::vector` / `std::map` / `std::string` | **0** occurrences |
| `std::shared_ptr` / `std::unique_ptr` | **0** occurrences |
| `std::mutex` / `lock_guard` | **0** occurrences |
| Dynamic containers | **Forbidden**, use `std::array` with compile-time N |
| Fixed-size buffers | **Required**: `constexpr std::size_t` for all sizes |
| Error propagation | **Return codes only**: `CryptoStatus`, `SpdmStatus`, `TlmStatus` |
| `[[nodiscard]]` | **Required** on all functions returning a status code |
| RTTI (`dynamic_cast`, `typeid`) | **Forbidden**: compile with `-fno-rtti` |

## Doxygen Header

Every new or modified `.hpp` / `.cpp` file **must** carry the complete
norxs Doxygen header (checked by the CI job `compliance-scan`):

```cpp
// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        [filename.hpp or filename.cpp]
 * @brief       [What the file does and what its user has to know]
 * @project     zonal-zero-trust-authenticator
 * @standards   AUTOSAR C++14, ISO/SAE 21434, UN R155, ISO 26262 ASIL D
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        Reference implementation, see "Status and limitations" in README.md.
 * =====================================================================================
 */
```

## Security & Safety Requirements

Before opening a pull request, confirm that:

1. **No new timing side-channels** are introduced in any comparison path
   involving cryptographic material. Comparisons over secret buffers run over the
   full length without an early exit.

2. **Secret material is zeroed** via a volatile byte-write loop on every exit
   path from a function that holds a session key, nonce, or derived key in a
   local variable.

3. **State transitions are checked.** Every function of a state machine begins with a
   check of the state and returns a status code when the call is not permitted in it.

4. **Loops are bounded** by a constant known at compile time.

5. **The threat analysis is up to date.** A new data flow or interface needs an entry
   in `docs/TARA.md` and `docs/TRACEABILITY.md`.

6. **Frames that are not authenticated stay without effect** on sessions, slots and
   the anomaly count of another node.

## Commit Message Convention

```
<type>: <short summary> (max 72 chars)

- [module or file]: [what changed and why]
```

Types: `feat` · `fix` · `docs` · `refactor` · `test` · `chore` · `style` · `perf`

## Pull Request Process

1. Fork the repository and create a feature branch from `main`.
2. Run the full test suite locally: `ctest --output-on-failure`.
3. Run `./scripts/autosar_scan.sh` and `python3 tools/generate_sbom.py`.
4. Fill in every section of the PR template.
5. At least one norxs-lab reviewer must approve before merge to `main`.

## Contact

For questions about the safety or cybersecurity architecture, contact
**norxs Technology LLC** directly via https://norxs.com.

Do **not** use GitHub Issues to report security vulnerabilities.

(c) 2026 norxs Technology LLC
