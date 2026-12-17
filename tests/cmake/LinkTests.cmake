# Link each registered pass against the runtime to catch missing symbols.
# Included from tests/CMakeLists.txt so the source and binary roots stay put.

set(KAGURA_LINK_SUBJECTS
  ${CMAKE_CURRENT_SOURCE_DIR}/pass-inputs/combined_test.c
  ${CMAKE_CURRENT_SOURCE_DIR}/pass-inputs/string_test.c
  ${CMAKE_CURRENT_SOURCE_DIR}/pass-inputs/control_flow_test.c
)

# The system libraries runtime/CMakeLists.txt links PRIVATE.
#
# For a static library CMake records those in INTERFACE_LINK_LIBRARIES wrapped
# in $<LINK_ONLY:>, so a consumer going through Kagura::kagura_runtime gets
# them. This driver invokes clang with the archive path directly, which is the
# point — it checks that the emitted calls resolve — so nothing propagates and
# the system libraries have to be named here. Without them link_kagura-bbcheck
# fails on Windows with an unresolved __imp_MapFileAndCheckSumA, which is
# imagehlp, not anything kagura emitted.
if(WIN32)
  set(KAGURA_LINK_SYSLIBS -lws2_32 -limagehlp -lbcrypt)
else()
  set(KAGURA_LINK_SYSLIBS "")
endif()

# Function-level passes must be wrapped in function(...) for opt; module-level
# passes are named directly. The registry already records which is which, so
# read the macro name alongside the CLI name rather than maintaining a list.
set(_registry "${PROJECT_SOURCE_DIR}/include/kagura/PassRegistry.def")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_registry}")
file(STRINGS "${_registry}"
     KAGURA_PASS_ROWS
     REGEX "^KAGURA_(FN|MOD)_PASS\\(")

foreach(_row IN LISTS KAGURA_PASS_ROWS)
  if(_row MATCHES "^KAGURA_(FN|MOD)_PASS\\([^\"]*\"(kagura-[a-z0-9-]+)\"")
    set(_kind ${CMAKE_MATCH_1})
    set(_cli  ${CMAKE_MATCH_2})
    if(_kind STREQUAL "FN")
      set(_pipeline "function(${_cli})")
    else()
      set(_pipeline "${_cli}")
    endif()
    add_test(NAME link_${_cli}
      COMMAND ${CMAKE_COMMAND}
        -DCLANG=${LLVM_BIN}/clang
        -DOPT=${LLVM_BIN}/opt
        ${KAGURA_PASS_DRIVER}
        -DRUNTIME=$<TARGET_FILE:kagura_runtime>
        -DPIPELINE=${_pipeline}
        -DLABEL=${_cli}
        "-DSOURCES=${KAGURA_LINK_SUBJECTS}"
        "-DSYSLIBS=${KAGURA_LINK_SYSLIBS}"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/run_link_test.cmake
    )
    set_tests_properties(link_${_cli} PROPERTIES LABELS link)
  else()
    message(FATAL_ERROR "Cannot register a link test for ${_row}")
  endif()
endforeach()

list(LENGTH KAGURA_PASS_ROWS _n_passes)
message(STATUS "[kagura] Registered ${_n_passes} link smoke tests from PassRegistry.def")
