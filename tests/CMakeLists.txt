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

add_executable(kagura_random_contracts support/random_contracts.cpp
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
  include(cmake/StaticToolTests.cmake)
else()
  set(KAGURA_PASS_DRIVER -DPLUGIN=$<TARGET_FILE:KaguraObfuscator>)
endif()

include(cmake/PassTests.cmake)
include(cmake/LinkTests.cmake)
include(cmake/LitTests.cmake)
add_subdirectory(integration)
add_subdirectory(fuzz)
add_subdirectory(regression)
