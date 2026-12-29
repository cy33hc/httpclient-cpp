
IF(MSVC OR NOT CMAKE_BUILD_TYPE MATCHES Coverage)

if(NOT VITA)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
endif()

# Locate libcURL
find_package(CURL REQUIRED)
include_directories(${CURL_INCLUDE_DIRS})

file(GLOB_RECURSE source_files ./*)
add_library(httpclient STATIC ${source_files})

if(VITA)
   # VitaSDK expects non-PIC/non-PIE code; keep the library free of GOT/PLT indirection.
   target_compile_options(httpclient PRIVATE -fno-pic -fno-pie)
endif()

# Install the public headers to <INSTALL_PREFIX>/include/httpclient
file(GLOB header_files ${CMAKE_CURRENT_SOURCE_DIR}/*.h)
install(FILES ${header_files} DESTINATION include/httpclient)

install(TARGETS httpclient)

ENDIF()
