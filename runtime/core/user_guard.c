/*===-- runtime/core/user_guard.c - Default user guard hook ---------------===
 *
 * Runtime counterpart of the `-kagura-custom-guard` pass
 * (lib/Transforms/AntiAnalysis/CustomGuard.cpp).
 *
 * The pass inserts, at the entry and/or every return of each selected
 * function:
 *
 *     call void @kagura_user_guard(ptr <function name>)
 *
 * unless -kagura-guard-symbol names a different function, in which case the
 * application must provide that symbol itself (a missing definition surfaces
 * as an unresolved symbol at link time).
 *
 * The default implementation is a weak no-op so that instrumented binaries
 * link and run without a guard backend.  Applications attach their own
 * protection by defining a strong symbol with the same signature, which
 * overrides this one at link time:
 *
 *     void kagura_user_guard(const char *fn_name) {
 *         if (!my_integrity_ok(fn_name))
 *             kagura_on_tamper_detected();
 *     }
 *
 * Like kagura_telemetry_event, this runs on a hot path (up to one call per
 * function entry and return), so an override must be cheap and reentrant.
 * Linking successfully is not evidence that a guard is active: the default
 * does nothing on purpose.
 *
 *===----------------------------------------------------------------------===*/

#include "../internal.h"

KAGURA_WEAK
void kagura_user_guard(const char *fn_name) {
    (void)fn_name;
}
