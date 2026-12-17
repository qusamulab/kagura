# Test drivers share the LLVM toolchain selected by the parent project.
set(LLVM_BIN ${LLVM_TOOLS_BINARY_DIR})

# Driver tests compile and execute real programs in both plugin linkage modes.
if(KAGURA_BITCODE_TOOLS)
  find_package(Python3 COMPONENTS Interpreter REQUIRED)
  if(WIN32)
    set(KAGURA_DRIVER_SCRIPT ${CMAKE_BINARY_DIR}/bin/kagura.py)
  else()
    set(KAGURA_DRIVER_SCRIPT ${CMAKE_BINARY_DIR}/bin/kagura)
  endif()
  add_test(NAME compiler-driver
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tooling/test_driver.py
      --driver ${KAGURA_DRIVER_SCRIPT}
      --clang ${LLVM_BIN}/clang
      --kagura-opt $<TARGET_FILE:kagura-opt>
      --runtime $<TARGET_FILE:kagura_runtime> -v)
  set(KAGURA_NAMED_PIPELINE_ARGS)
  if(NOT KAGURA_PLUGIN_STATIC)
    set(KAGURA_NAMED_PIPELINE_ARGS --opt ${LLVM_BIN}/opt
      --plugin $<TARGET_FILE:KaguraObfuscator>)
  endif()
  add_test(NAME pipeline-contracts
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tooling/test_pipeline_contracts.py
      --tool $<TARGET_FILE:kagura-opt> ${KAGURA_NAMED_PIPELINE_ARGS} -v)
endif()

if(WIN32)
  add_executable(kagura_windows_checks runtime/windows_checks.c)
  target_link_libraries(kagura_windows_checks PRIVATE kagura_runtime)
  add_test(NAME runtime-windows-checks COMMAND kagura_windows_checks)
endif()

find_package(Threads REQUIRED)
add_executable(kagura_runtime_contracts runtime/contracts.cpp)
target_link_libraries(kagura_runtime_contracts PRIVATE kagura_runtime Threads::Threads)
add_test(NAME runtime-contracts COMMAND kagura_runtime_contracts)
set_tests_properties(runtime-contracts PROPERTIES TIMEOUT 30)

add_executable(kagura_random_contracts random_contracts.cpp
  ${PROJECT_SOURCE_DIR}/lib/Transforms/Options.cpp
  ${PROJECT_SOURCE_DIR}/lib/Transforms/Support/Random.cpp
  ${PROJECT_SOURCE_DIR}/lib/Transforms/Support/IRUtils.cpp)
llvm_update_compile_flags(kagura_random_contracts)
if(LLVM_LINK_LLVM_DYLIB)
  target_link_libraries(kagura_random_contracts PRIVATE LLVM)
else()
  llvm_map_components_to_libnames(KAGURA_RANDOM_TEST_LIBS Core Support TransformUtils)
  target_link_libraries(kagura_random_contracts PRIVATE ${KAGURA_RANDOM_TEST_LIBS})
endif()
add_test(NAME random-contracts COMMAND kagura_random_contracts)

# CTest dependencies order tests, not build targets. Build the binaries first
# and run only Kagura's tests, even when embedded with add_subdirectory().
add_custom_target(check-kagura
  COMMAND "${CMAKE_CTEST_COMMAND}" --output-on-failure --no-tests=error -C "$<CONFIG>"
  WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
  USES_TERMINAL
  VERBATIM
)
add_dependencies(check-kagura KaguraObfuscator kagura_runtime
                 kagura_runtime_contracts kagura_random_contracts)
if(KAGURA_BITCODE_TOOLS)
  add_dependencies(check-kagura kagura-opt)
endif()
if(WIN32)
  add_dependencies(check-kagura kagura_windows_checks)
endif()

# Runtime and random contracts also work without a pass driver.
if(KAGURA_PLUGIN_STATIC AND NOT KAGURA_BITCODE_TOOLS)
  add_test(NAME pass-tests-skipped-no-driver
    COMMAND ${CMAKE_COMMAND} -E echo
      "SKIPPED: static plugin tests require -DKAGURA_BITCODE_TOOLS=ON.")
  set_tests_properties(pass-tests-skipped-no-driver PROPERTIES
    SKIP_REGULAR_EXPRESSION "SKIPPED:")
  return()
endif()

# Static builds use kagura-opt in place of opt with a loadable plugin.
# The lit suite and regression corpus register explicit skips in this mode.
if(KAGURA_PLUGIN_STATIC)
  set(KAGURA_PASS_DRIVER -DKAGURA_OPT=$<TARGET_FILE:kagura-opt>)
else()
  set(KAGURA_PASS_DRIVER -DPLUGIN=$<TARGET_FILE:KaguraObfuscator>)
endif()

# ── kagura-opt CLI smoke tests (static builds only) ───────────────────────────
#
# These cover something no other test does: kagura-opt's own `-kagura-<flag>`
# command line, which is the supported entry point on platforms with no
# loadable module.  The marker is checked against the transformed IR so a
# silently-inert pass fails the test.
if(KAGURA_PLUGIN_STATIC)
  macro(kagura_add_tool_test TEST_NAME FLAG INPUT_FILE EXPECT_MARKER)
    add_test(NAME ${TEST_NAME}
      COMMAND ${CMAKE_COMMAND}
        -DKAGURA_OPT=$<TARGET_FILE:kagura-opt>
        -DFLAG=${FLAG}
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/lit/${INPUT_FILE}
        -DEXPECT=${EXPECT_MARKER}
        -P ${CMAKE_CURRENT_SOURCE_DIR}/run_tool_test.cmake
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
endif()

# Use opt --load-pass-plugin -passes= for testing, which works across all
# LLVM versions (avoids -mllvm cl::opt registration timing issues in LLVM 19).
# Each test: clang -O0/-O2 -emit-llvm → the pass driver → verify

# Helper macro: create a two-stage test (C → IR → passes)
macro(kagura_add_pass_test TEST_NAME PASS_PIPELINE SOURCE_FILE)
  add_test(NAME ${TEST_NAME}
    COMMAND ${CMAKE_COMMAND}
      -DCLANG=${LLVM_BIN}/clang
      -DOPT=${LLVM_BIN}/opt
      ${KAGURA_PASS_DRIVER}
      -DPASSES=${PASS_PIPELINE}
      -DSOURCE=${CMAKE_CURRENT_SOURCE_DIR}/pass-inputs/${SOURCE_FILE}
      -P ${CMAKE_CURRENT_SOURCE_DIR}/run_pass_test.cmake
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

include(cmake/LinkTests.cmake)
include(cmake/LitTests.cmake)
add_subdirectory(integration)
add_subdirectory(fuzz)
add_subdirectory(regression)
