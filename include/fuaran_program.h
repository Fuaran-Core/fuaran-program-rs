/*
 * fuaran_program.h - the C ABI of fuaran-program's device recogniser (feature `ffi`).
 *
 * A sketch links the static library `embedded/` builds (libfuaran_program_device.a) and includes
 * this header. One call recognises one document as the device does: the syntax layer under the
 * device's declared limits, the no-null rule, then the `canonical-bytes` and `integer-only`
 * profiles (program wire specification section 10.8). A document it accepts is canonical bytes
 * carrying integers only, so the hash of the bytes received is the hash of the document.
 *
 * Memory contract. Input bytes are BORROWED for the duration of one call and never retained. Nothing
 * is returned in a library-owned buffer: a verdict is an integer and its class a static string, so
 * the caller frees nothing. On a bare-metal target the library allocates from a fixed arena it owns
 * (no heap), and every call gives back everything it allocated before it returns.
 *
 * Threading. One call at a time: the arena is not shared between concurrent calls.
 *
 * Panics. Every entry point is total over its input. A bare-metal image is built with
 * panic = "abort" and its own panic handler; a hosted build reports FUARAN_PROGRAM_PANIC instead
 * of unwinding across the boundary.
 */

#ifndef FUARAN_PROGRAM_H
#define FUARAN_PROGRAM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The ABI's version. A change to a symbol, a code or a constant moves it. */
#define FUARAN_PROGRAM_ABI_VERSION 1u

/* Verdict codes. */
#define FUARAN_PROGRAM_ACCEPTED 0
#define FUARAN_PROGRAM_MALFORMED_JSON 1
#define FUARAN_PROGRAM_NULL_MEMBER 2
#define FUARAN_PROGRAM_LIMIT_EXCEEDED 3 /* a declared limit: depth or document size */
#define FUARAN_PROGRAM_NON_CANONICAL_BYTES 4
#define FUARAN_PROGRAM_NON_INTEGER_NUMBER 5
#define FUARAN_PROGRAM_INVALID_ARGUMENT 6 /* null with a length, unknown rendering, not UTF-8 */
#define FUARAN_PROGRAM_PANIC 7            /* hosted builds only */

/* Renderings: which canonical member order the bytes are held to. */
#define FUARAN_PROGRAM_RENDERING_SORTED 0u   /* every document but a client effect */
#define FUARAN_PROGRAM_RENDERING_DECLARED 1u /* a client effect: declaration order */

uint32_t fuaran_program_abi_version(void);

/*
 * Recognise `len` bytes at `ptr` (null with len 0 is the empty input) and return a verdict code.
 */
int32_t fuaran_program_recognise(const uint8_t *ptr, size_t len, uint32_t rendering);

/* A verdict code's class ("accepted", "malformed-json", ...), static and NUL-terminated; NULL for
 * a code this ABI does not define. Never freed. */
const char *fuaran_program_verdict_class(int32_t code);

/* The device's declared limits. */
size_t fuaran_program_declared_depth(void);
size_t fuaran_program_declared_document_bytes(void);

/* The fixed arena: its size, and the most bytes any one call has held at once. Zero on a hosted
 * build, which has no arena. */
size_t fuaran_program_arena_capacity(void);
size_t fuaran_program_arena_high_water(void);

#ifdef __cplusplus
}
#endif

#endif /* FUARAN_PROGRAM_H */
