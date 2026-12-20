@word = private constant [17 x i8] c"sample-loop-word\00"

define ptr @choose(ptr %initial, i32 %count) {
entry:
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %next, %loop ]
  %p = phi ptr [ %initial, %entry ], [ @word, %loop ]
  %next = add i32 %i, 1
  %more = icmp slt i32 %next, %count
  br i1 %more, label %loop, label %done
done:
  ret ptr %p
}
