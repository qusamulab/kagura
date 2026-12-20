# Exercise kagura-opt flags directly and check markers in the transformed IR.
macro(kagura_add_tool_test TEST_NAME FLAG INPUT_FILE EXPECT_MARKER)
  add_test(NAME ${TEST_NAME}
    COMMAND ${CMAKE_COMMAND}
      -DKAGURA_OPT=$<TARGET_FILE:kagura-opt>
      -DFLAG=${FLAG}
      -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/lit/${INPUT_FILE}
      -DEXPECT=${EXPECT_MARKER}
      -P ${CMAKE_CURRENT_LIST_DIR}/run_tool_test.cmake
  )
endmacro()

kagura_add_tool_test(test_static_flattening
  kagura-fla control-flow-flattening.ll "switch i32")
kagura_add_tool_test(test_static_string_encryption
  kagura-str string-encryption.ll "@kagura_enc_")
# kagura-opt runs the default -O2 pipeline, which folds this input's opaque
# predicates back down, so there is no bogus-CF marker left to match on.  The
# assertion here is the weaker "the module survives the pass" — the stronger
# structural checks live in the lit suite, which needs a loadable module.
kagura_add_tool_test(test_static_bogus_cf
  kagura-bcf bogus-control-flow.ll "@classify")
kagura_add_tool_test(test_static_substitution
  kagura-sub substitution.ll "define i32 @arith")
