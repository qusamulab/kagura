; The custom-guard pass injects a call to an application-supplied guard into
; selected functions, reusing the standard selection machinery and honouring
; the -kagura-guard-* placement / symbol / match options.

; Default: one call to the weak default symbol at entry, narrowed to pay_*.
; The name constant carries a kagura_ prefix so later passes skip it, and the
; guarded function is marked for the audit log. helper() must be left alone.
; RUN: %opt -load-pass-plugin=%kagura_plugin \
; RUN:     -passes='kagura-custom-guard,verify' -kagura-guard-match='pay_charge' \
; RUN:     -S %s | %FileCheck %s --check-prefix=ENTRY

; ENTRY: @kagura_guard_name = private unnamed_addr constant [11 x i8] c"pay_charge\00"
; ENTRY-LABEL: define i32 @pay_charge
; ENTRY: call void @kagura_user_guard(ptr @kagura_guard_name)
; ENTRY: %a = add i32 %x, 1
; ENTRY-LABEL: define void @helper
; ENTRY-NOT: call void @kagura_user_guard
; ENTRY: declare void @kagura_user_guard(ptr)

; "both" with a custom symbol: a call at entry and before the single return.
; RUN: %opt -load-pass-plugin=%kagura_plugin \
; RUN:     -passes='kagura-custom-guard,verify' -kagura-guard-inject=both \
; RUN:     -kagura-guard-symbol=app_guard -kagura-guard-match='pay_*' \
; RUN:     -S %s | %FileCheck %s --check-prefix=BOTH

; BOTH-LABEL: define i32 @pay_charge
; BOTH:      call void @app_guard(ptr @kagura_guard_name)
; BOTH:      %a = add i32 %x, 1
; BOTH-NEXT: call void @app_guard(ptr @kagura_guard_name)
; BOTH-NEXT: ret i32 %a

; The JSON policy drives the same thing: enabling the pass under "passes" and
; configuring it under the "guard" object. A bare "guard" object without the
; pass enabled does nothing.
; RUN: echo '{ "passes": { "custom_guard": true }, "guard": { "symbol": "policy_guard", "match": "pay_*" } }' > %t.policy.json
; RUN: %opt -load-pass-plugin=%kagura_plugin -kagura-config=%t.policy.json \
; RUN:      -kagura-config-strict -passes='default<O1>' -S %s \
; RUN:      | %FileCheck %s --check-prefix=POLICY

; POLICY: call void @policy_guard(ptr

; A return in a musttail sequence is left alone in "both"/"return" mode: the
; guard goes at entry only, never between the musttail call and its return.
; RUN: %opt -load-pass-plugin=%kagura_plugin \
; RUN:     -passes='kagura-custom-guard,verify' -kagura-guard-inject=both \
; RUN:     -kagura-guard-match='pay_forward' -S %s | %FileCheck %s --check-prefix=MTAIL

; MTAIL-LABEL: define i32 @pay_forward
; MTAIL:      call void @kagura_user_guard(ptr
; MTAIL:      %r = musttail call i32 @pay_charge
; MTAIL-NEXT: ret i32 %r

define i32 @pay_charge(i32 %x) {
entry:
  %a = add i32 %x, 1
  ret i32 %a
}

define void @helper() {
  ret void
}

define i32 @pay_forward(i32 %x) {
entry:
  %r = musttail call i32 @pay_charge(i32 %x)
  ret i32 %r
}
