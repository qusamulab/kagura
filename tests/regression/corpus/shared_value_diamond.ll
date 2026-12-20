define i32 @diamond(i32 %a, i32 %b, i1 %choose) {
entry:
  %sum = add i32 %a, %b
  br i1 %choose, label %left, label %right
left:
  %l = mul i32 %sum, 3
  br label %exit
right:
  %r = xor i32 %sum, 7
  br label %exit
exit:
  %result = phi i32 [ %l, %left ], [ %r, %right ]
  ret i32 %result
}
