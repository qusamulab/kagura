@values = private constant [2 x i32] [i32 13, i32 23]

define i32 @read_value() {
entry:
  %a = load i32, ptr @values, !range !0
  %b = load i32, ptr getelementptr ([2 x i32], ptr @values, i64 0, i64 1)
  %total = add i32 %a, %b
  ret i32 %total
}

!0 = !{i32 0, i32 32}
