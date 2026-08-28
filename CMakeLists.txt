cmake_minimum_required(VERSION 3.20)
project(SwitchGhost VERSION 0.6.0 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
option(SWITCHGHOST_BUILD_GUI "Build Qt GUI" ON)
option(SWITCHGHOST_BUILD_TESTS "Build regression tests" ON)

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED COMPONENTS Crypto)

add_library(switchghost_core
    src/core/PbxAudit.cpp
    src/core/AuditPipeline.cpp
    src/core/SipRegistrar.cpp
    src/core/SecurityAnalyzers.cpp
    src/core/PcapAnalyzer.cpp
    src/core/Baseline.cpp
    src/core/ExploitEngine.cpp
    src/core/LabHarness.cpp
)
target_include_directories(switchghost_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(switchghost_core PUBLIC Threads::Threads OpenSSL::Crypto)
target_compile_definitions(switchghost_core PUBLIC SWITCHGHOST_VERSION="${PROJECT_VERSION}")
if(MSVC)
    target_compile_options(switchghost_core PRIVATE /W4)
else()
    target_compile_options(switchghost_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(switchghost-cli src/cli/main.cpp)
target_link_libraries(switchghost-cli PRIVATE switchghost_core)

if(SWITCHGHOST_BUILD_GUI)
    find_package(Qt6 6.2 COMPONENTS Core Widgets Concurrent QUIET)
    if(Qt6_FOUND)
        add_executable(switchghost
            src/gui/main.cpp
            src/gui/MainWindow.cpp
            src/gui/MainWindow.h
        )
        target_include_directories(switchghost PRIVATE src/gui)
        target_link_libraries(switchghost PRIVATE switchghost_core Qt6::Core Qt6::Widgets Qt6::Concurrent)
        set_target_properties(switchghost PROPERTIES AUTOMOC ON)
    else()
        message(WARNING "Qt6 Core/Widgets/Concurrent not found; GUI target will not be built. Install Qt6 development packages or configure with -DSWITCHGHOST_BUILD_GUI=OFF.")
    endif()
endif()

if(SWITCHGHOST_BUILD_TESTS)
    enable_testing()
    add_executable(switchghost-core-test tests/core_test.cpp)
    target_link_libraries(switchghost-core-test PRIVATE switchghost_core)
    add_test(NAME switchghost-core-test COMMAND switchghost-core-test)
    set_tests_properties(switchghost-core-test PROPERTIES TIMEOUT 20)
endif()

include(GNUInstallDirs)
install(TARGETS switchghost-cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
if(TARGET switchghost)
    install(TARGETS switchghost RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
