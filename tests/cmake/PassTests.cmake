# Compile C inputs at -O0 and -O2, run the selected pipeline and verify the IR.
macro(kagura_add_pass_test TEST_NAME PASS_PIPELINE SOURCE_FILE)
  add_test(NAME ${TEST_NAME}
    COMMAND ${CMAKE_COMMAND}
      -DCLANG=${LLVM_BIN}/clang
      -DOPT=${LLVM_BIN}/opt
      ${KAGURA_PASS_DRIVER}
      -DPASSES=${PASS_PIPELINE}
      -DSOURCE=${CMAKE_CURRENT_SOURCE_DIR}/pass-inputs/${SOURCE_FILE}
      -P ${CMAKE_CURRENT_LIST_DIR}/run_pass_test.cmake
  )
endmacro()

kagura_add_pass_test(test_string_encryption "kagura-str" string_test.c)
kagura_add_pass_test(test_flattening "function(kagura-fla)" control_flow_test.c)
kagura_add_pass_test(test_bogus_cf "function(kagura-bcf)" control_flow_test.c)
kagura_add_pass_test(test_substitution "function(kagura-sub)" arithmetic_test.c)
kagura_add_pass_test(test_cse_break "function(kagura-cse-break)" arithmetic_test.c)
kagura_add_pass_test(test_vm_vm "function(kagura-vm)" vm_test.c)
kagura_add_pass_test(test_indirect_branch "function(kagura-ibr)" indirect_branch_test.c)
kagura_add_pass_test(test_loop_transform "function(kagura-lt)" loop_test.c)
kagura_add_pass_test(test_pointer "function(kagura-bcf,kagura-sub,kagura-ibr,kagura-lt)" pointer_test.c)
kagura_add_pass_test(test_basic_block_reordering "function(kagura-bbr)" control_flow_test.c)
kagura_add_pass_test(test_basic_block_splitting "function(kagura-bbs)" arithmetic_test.c)
kagura_add_pass_test(test_dead_code_insertion "function(kagura-dci)" control_flow_test.c)
kagura_add_pass_test(test_symbol_visibility "kagura-sv" arithmetic_test.c)
kagura_add_pass_test(test_all_passes
  "kagura-str,kagura-fsplit,kagura-sv,function(kagura-bcf,kagura-sub,kagura-co,kagura-ibr,kagura-lt,kagura-bbr,kagura-bbs,kagura-dci)"
  combined_test.c)

kagura_add_pass_test(test_mvo
  "function(kagura-mvo)"
  arithmetic_test.c)
kagura_add_pass_test(test_honey
  "kagura-honey"
  arithmetic_test.c)
kagura_add_pass_test(test_wstr
  "kagura-wstr"
  string_test.c)
kagura_add_pass_test(test_str_aes
  "kagura-str-aes"
  string_test.c)
kagura_add_pass_test(test_string_split
  "kagura-string-split"
  string_test.c)
kagura_add_pass_test(test_global_enc
  "kagura-genc"
  arithmetic_test.c)
kagura_add_pass_test(test_call_indirection
  "kagura-ci"
  combined_test.c)
kagura_add_pass_test(test_function_split
  "kagura-fsplit"
  combined_test.c)
