declare i32 @next(i32)

define i32 @forward(i32 %n) {
entry:
  %a = add i32 %n, 1
  %b = xor i32 %a, 7
  %c = mul i32 %b, 3
  %d = add i32 %c, %n
  %e = and i32 %d, 255
  %f = mul i32 %e, %a
  %g = sub i32 %f, %b
  %r = musttail call i32 @next(i32 %g)
  ret i32 %r
}
