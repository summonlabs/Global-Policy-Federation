# Test executables. No TIMEOUT property is set anywhere: tests run to completion.

function(gpf_add_test target)
  add_executable(${target}
    ${target}.cpp
    test_main.cpp
    test_support.cpp)
  target_link_libraries(${target} PRIVATE gpf)
  target_include_directories(${target} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
  target_compile_features(${target} PRIVATE cxx_std_20)
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 /permissive- /Zc:__cplusplus /utf-8 /EHsc)
  else()
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  endif()
  # Extra arguments are positional inputs for the test, such as a helper binary path. The
  # generator expression resolves the artifact for single- and multi-configuration generators.
  add_test(NAME ${target} COMMAND $<TARGET_FILE:${target}> ${ARGN})
endfunction()

gpf_add_test(test_foundation)
gpf_add_test(test_policy)
gpf_add_test(test_authority)
gpf_add_test(test_effective)
gpf_add_test(test_protocol)
gpf_add_test(test_runtime)

# The durability suite drives a helper as a real, independent OS process.
add_executable(gpf_store_crash_helper store_crash_helper.cpp)
target_link_libraries(gpf_store_crash_helper PRIVATE gpf)
target_compile_features(gpf_store_crash_helper PRIVATE cxx_std_20)
if(MSVC)
  target_compile_options(gpf_store_crash_helper PRIVATE /W4 /permissive- /Zc:__cplusplus /utf-8 /EHsc)
else()
  target_compile_options(gpf_store_crash_helper PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
endif()
gpf_add_test(test_store "$<TARGET_FILE:gpf_store_crash_helper>")

# Package validation: install into a throwaway prefix and build the downstream consumer against
# that prefix only, running the same commands a downstream user would run.
add_test(
  NAME package_validation
  COMMAND "${CMAKE_COMMAND}"
          "-DGPF_SOURCE_DIR=${CMAKE_SOURCE_DIR}"
          "-DGPF_BUILD_DIR=${CMAKE_BINARY_DIR}"
          "-DGPF_WORK_DIR=${CMAKE_BINARY_DIR}/package-validation"
          "-DGPF_GENERATOR=${CMAKE_GENERATOR}"
          "-DGPF_CXX_COMPILER=${CMAKE_CXX_COMPILER}"
          "-DGPF_CXX_COMPILER_ID=${CMAKE_CXX_COMPILER_ID}"
          "-DGPF_CONFIG=$<CONFIG>"
          -P "${CMAKE_SOURCE_DIR}/cmake/ValidatePackage.cmake")
# The end-to-end suite drives the built executables as real, independent OS processes.
if(TARGET gpfctl)
  gpf_add_test(test_multiprocess
    "$<TARGET_FILE:gpfctl>"
    "$<TARGET_FILE:gpf-federation>"
    "$<TARGET_FILE:gpf-site>")
endif()

# The contract suites: one program per subject.
file(GLOB GPF_CONTRACT_SUITES CONFIGURE_DEPENDS RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}"
  "contract/test_contract_*.cpp")
foreach(suite IN LISTS GPF_CONTRACT_SUITES)
  get_filename_component(suite_name "${suite}" NAME_WE)
  if((suite_name MATCHES "^test_contract_(tool|cluster)" AND NOT TARGET gpfctl) OR
     (suite_name STREQUAL "test_contract_benchmark" AND NOT TARGET gpf_benchmarks))
    continue()
  endif()
  add_executable(${suite_name} ${suite} test_main.cpp test_support.cpp)
  target_link_libraries(${suite_name} PRIVATE gpf)
  target_include_directories(${suite_name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
  target_compile_features(${suite_name} PRIVATE cxx_std_20)
  target_compile_definitions(${suite_name} PRIVATE
    GPF_SOURCE_DIR="${PROJECT_SOURCE_DIR}"
    GPF_CRASH_HELPER_PATH="$<TARGET_FILE:gpf_store_crash_helper>")
  add_dependencies(${suite_name} gpf_store_crash_helper)
  if(TARGET gpfctl)
    target_compile_definitions(${suite_name} PRIVATE
      GPF_CTL_PATH="$<TARGET_FILE:gpfctl>"
      GPF_FEDERATION_PATH="$<TARGET_FILE:gpf-federation>"
      GPF_SITE_PATH="$<TARGET_FILE:gpf-site>")
    add_dependencies(${suite_name} gpfctl gpf-federation gpf-site)
  endif()
  if(TARGET gpf_benchmarks)
    target_compile_definitions(${suite_name} PRIVATE GPF_BENCHMARK_PATH="$<TARGET_FILE:gpf_benchmarks>")
    add_dependencies(${suite_name} gpf_benchmarks)
  endif()
  if(MSVC)
    target_compile_options(${suite_name} PRIVATE /W4 /permissive- /Zc:__cplusplus /utf-8 /EHsc)
    if(GPF_WARNINGS_AS_ERRORS)
      target_compile_options(${suite_name} PRIVATE /WX)
    endif()
  else()
    find_package(Threads REQUIRED)
    target_link_libraries(${suite_name} PRIVATE Threads::Threads)
    target_compile_options(${suite_name} PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
    if(GPF_WARNINGS_AS_ERRORS)
      target_compile_options(${suite_name} PRIVATE -Werror)
    endif()
  endif()
  if(WIN32)
    target_link_libraries(${suite_name} PRIVATE ws2_32)
  endif()
  add_test(NAME ${suite_name} COMMAND $<TARGET_FILE:${suite_name}>)
endforeach()
