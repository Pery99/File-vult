cmake_minimum_required(VERSION 3.20)
project(SecureVault LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

find_package(Qt6 REQUIRED COMPONENTS Core Widgets)

find_package(unofficial-sodium CONFIG QUIET)
if (NOT unofficial-sodium_FOUND)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(SODIUM REQUIRED libsodium)
endif()

add_executable(SecureVault
    src/main.cpp
    src/mainwindow.cpp
    src/crypto_utils.cpp
    src/vault_format.cpp
    src/vault_manager.cpp
    resources/icons.qrc
    include/mainwindow.h
    include/vault_manager.h
)

target_include_directories(SecureVault PRIVATE
    include
)

if (SODIUM_INCLUDE_DIRS)
    target_include_directories(SecureVault PRIVATE ${SODIUM_INCLUDE_DIRS})
endif()

target_link_libraries(SecureVault PRIVATE
    Qt6::Core
    Qt6::Widgets
)

if (unofficial-sodium_FOUND)
    target_link_libraries(SecureVault PRIVATE unofficial-sodium::sodium)
else()
    target_link_libraries(SecureVault PRIVATE ${SODIUM_LIBRARIES})
    target_compile_definitions(SecureVault PRIVATE ${SODIUM_CFLAGS_OTHER})
endif()

if (WIN32)
    if (CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        target_link_options(SecureVault PRIVATE -static-libgcc -static-libstdc++)
    endif()
endif()
