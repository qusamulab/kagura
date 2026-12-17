# FileCheck and lit registration. Static builds can still check whether the
# FileCheck assertions would pass on untransformed input.

find_program(LIT_EXECUTABLE NAMES lit llvm-lit
  HINTS ${LLVM_TOOLS_BINARY_DIR} ${LLVM_BIN}
  DOC "LLVM lit test runner"
)

find_program(FILECHECK_EXECUTABLE NAMES FileCheck
  HINTS ${LLVM_TOOLS_BINARY_DIR}
  DOC "LLVM FileCheck"
)

if(KAGURA_PLUGIN_STATIC)
  # Visibly skipped, not silently absent: every RUN line in tests/lit spells
  # out `-load-pass-plugin=%kagura_plugin`, and opt cannot dlopen the static
  # archive this build produces.  Registering the skip means `ctest` reports it
  # rather than the suite just not being in the list.
  add_test(NAME lit-filecheck-skipped-static-plugin
    COMMAND ${CMAKE_COMMAND} -E echo
      "SKIPPED: the lit suite drives opt --load-pass-plugin, which needs a "
      "loadable module; this build links the passes into kagura-opt instead."
  )
  set_tests_properties(lit-filecheck-skipped-static-plugin PROPERTIES
    SKIP_REGULAR_EXPRESSION "SKIPPED:"
  )
elseif(LIT_EXECUTABLE AND FILECHECK_EXECUTABLE)
  set(KAGURA_PLUGIN_PATH $<TARGET_FILE:KaguraObfuscator>)

  # configure_file() expands @VAR@ but leaves $<TARGET_FILE:...> untouched, so
  # the plugin path has to go through file(GENERATE) afterwards.  Writing the
  # intermediate to a .in-stage name keeps the final lit.site.cfg.py the only
  # file lit ever sees.
  configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/lit/lit.site.cfg.py.in
    ${CMAKE_CURRENT_BINARY_DIR}/lit/lit.site.cfg.py.stage
    @ONLY
  )
  file(GENERATE
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/lit/lit.site.cfg.py
    INPUT  ${CMAKE_CURRENT_BINARY_DIR}/lit/lit.site.cfg.py.stage
  )

  # lit is pointed at the BUILD directory, which is where lit.site.cfg.py is
  # generated.  The site config sets test_source_root, so lit then walks the
  # source tree for the .ll files while keeping %t and Output/ under the build
  # tree.  Pointing lit at the source dir instead makes it load lit.cfg.py
  # without the generated substitutions and abort.
  add_test(NAME lit-filecheck
    COMMAND ${LIT_EXECUTABLE} -sv ${CMAKE_CURRENT_BINARY_DIR}/lit
    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
  )
elseif(KAGURA_REQUIRE_LIT)
  message(FATAL_ERROR
    "KAGURA_REQUIRE_LIT=ON but the FileCheck suite cannot be registered:\n"
    "  lit:       ${LIT_EXECUTABLE}\n"
    "  FileCheck: ${FILECHECK_EXECUTABLE}\n"
    "Install with: pip install lit   (FileCheck ships with LLVM)")
else()
  message(STATUS "lit or FileCheck not found — skipping FileCheck tests")
  message(STATUS "  Install with: pip install lit   (FileCheck ships with LLVM)")
endif()

# ── lit vacuity guard ─────────────────────────────────────────────────────────
#
# A FileCheck test whose CHECK lines are all satisfied by its own *input*
# asserts nothing.  Two of them were: basic-block-reordering.ll checked for
# `switch i32` / `ret i32` and loop-transform.ll for `br i1`, all of which the
# input already contained, so `opt -passes=verify` alone passed both — and BBR
# had no other structural test at all.
#
# This runs exactly that experiment over every tests/lit/*.ll and fails if any
# of them survives it.  It needs FileCheck but not the plugin, so it is
# registered in static-plugin builds too.
if(FILECHECK_EXECUTABLE)
  add_test(NAME lit-vacuity-guard
    COMMAND ${CMAKE_COMMAND}
      -DOPT=${LLVM_BIN}/opt
      -DFILECHECK=${FILECHECK_EXECUTABLE}
      -DLIT_DIR=${CMAKE_CURRENT_SOURCE_DIR}/lit
      -DWORKDIR=${CMAKE_CURRENT_BINARY_DIR}/vacuity
      -P ${CMAKE_CURRENT_SOURCE_DIR}/check_lit_vacuity.cmake
  )
endif()
