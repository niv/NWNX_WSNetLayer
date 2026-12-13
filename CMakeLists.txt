find_package(libwebsockets)

if (libwebsockets_FOUND)
    add_plugin(WSNetLayer
        WSNetLayer.cpp
        Helpers.cpp
        ConnPool.cpp
        MessageWriter.cpp
        MessageReader.cpp
        MessageWire.cpp
    )
    # Debian's `websockets` target is the non-PIC static archive; a plugin .so needs the shared one.
    if (TARGET websockets_shared)
        target_link_libraries(WSNetLayer websockets_shared)
    else()
        target_link_libraries(WSNetLayer websockets)
    endif()
    target_include_directories(WSNetLayer PUBLIC ${LIBWEBSOCKETS_INCLUDE_DIRS})
endif()
