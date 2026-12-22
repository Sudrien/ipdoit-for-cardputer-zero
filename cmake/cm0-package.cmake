#
# SPDX-FileCopyrightText: 2026 M5Stack Technology CO LTD
#
# SPDX-License-Identifier: MIT
# Packaging and install layout for CardputerZero Debian builds.

include(GNUInstallDirs)

# Name shown by the launcher. A plain variable (not the template's cache entry) so a stale
# CMake cache cannot keep an old name; the Debian package name comes from PROJECT_NAME.
set(APP_DISPLAY_NAME "Ipdoit")
set(APP_DEBIAN_ARCHITECTURE "arm64" CACHE STRING "Debian package architecture")
# Deliberately a placeholder: the store rejects packages whose Maintainer is
# still a template/M5Stack identity, so set your own name and email here.
set(APP_MAINTAINER "Sudrien <_+github@sudrien.net>" CACHE STRING "Debian package maintainer")
set(APP_PACKAGE_DESCRIPTION "UFW firewall manager for CardputerZero" CACHE STRING "Debian package summary")
# Off: the launcher starts Ipdoit from its .desktop entry, and the store rejects packages
# whose bundled systemd service runs as root.
set(APP_INSTALL_SYSTEMD_SERVICE OFF CACHE BOOL "Install a systemd service file for embedded deployments" FORCE)

set(APP_GENERATED_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated/package")
configure_file(
    "${CMAKE_CURRENT_LIST_DIR}/templates/app.desktop.in"
    "${APP_GENERATED_DIR}/${PROJECT_NAME}.desktop"
    @ONLY
)

if(APP_INSTALL_SYSTEMD_SERVICE)
    configure_file(
        "${CMAKE_CURRENT_LIST_DIR}/templates/app.service.in"
        "${APP_GENERATED_DIR}/${PROJECT_NAME}.service"
        @ONLY
    )
endif()

install(TARGETS ${PROJECT_NAME}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

# Root helper: every privileged step, run with sudo by the app or by the dispatcher hook.
install(TARGETS ipdoit-helper
    # store rule: helpers live in usr/lib/<pkg>/
    RUNTIME DESTINATION "lib/ipdoit-for-cardputer-zero"
)

# NetworkManager dispatcher hook: re-syncs My network rules when the network changes.
# The store only allows files under usr/lib/<pkg>/, so it ships here, inactive. The user
# opts in by linking it into /etc/NetworkManager/dispatcher.d/ (see README); prerm
# removes that link. NetworkManager needs it root-owned, 0755.
install(PROGRAMS "${CMAKE_CURRENT_SOURCE_DIR}/packaging/NetworkManager/nm-dispatcher"
    DESTINATION "lib/ipdoit-for-cardputer-zero"
)
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/packaging/tmpfiles.d/ipdoit-for-cardputer-zero.conf"
    DESTINATION "lib/tmpfiles.d"
)

install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/config/ipdoit-for-cardputer-zero.conf"
    DESTINATION "/etc"
)

install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/assets/audio/"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/${APP_NAME}/audio"
    PATTERN ".DS_Store" EXCLUDE
)
install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/assets/fonts/"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/${APP_NAME}/fonts"
    PATTERN ".DS_Store" EXCLUDE
)
install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/assets/images/"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/${APP_NAME}/images"
    PATTERN ".DS_Store" EXCLUDE
)
install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/assets/images/"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/APPLaunch/share/images"
    FILES_MATCHING
    PATTERN "ipdoit-for-cardputer-zero*.png"
)

install(FILES "${APP_GENERATED_DIR}/${PROJECT_NAME}.desktop"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/APPLaunch/applications"
)

if(APP_INSTALL_SYSTEMD_SERVICE)
    install(FILES "${APP_GENERATED_DIR}/${PROJECT_NAME}.service"
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/systemd/system"
    )
endif()

install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/README.md"
    DESTINATION "${CMAKE_INSTALL_DOCDIR}"
)
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/assets/fonts/LICENSE.txt"
    DESTINATION "${CMAKE_INSTALL_DOCDIR}"
    RENAME "third-party-assets-license.txt"
)
# The licence texts of what is built in: the app's, which is the template's, and
# LVGL's. fmt, where it is the system's, has its own package's; fetched, it is built in.
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE"
    DESTINATION "${CMAKE_INSTALL_DOCDIR}"
    RENAME "LICENSE"
)
install(FILES "${LVGL_SOURCE_DIR}/LICENCE.txt"
    DESTINATION "${CMAKE_INSTALL_DOCDIR}"
    RENAME "lvgl-LICENCE.txt"
)
if(DEFINED fmt_SOURCE_DIR)
    file(GLOB _fmt_licence "${fmt_SOURCE_DIR}/LICENSE*")
    if(_fmt_licence)
        install(FILES ${_fmt_licence} DESTINATION "${CMAKE_INSTALL_DOCDIR}" RENAME "fmt-LICENSE")
    endif()
endif()

set(CPACK_GENERATOR "DEB")
set(CPACK_PACKAGING_INSTALL_PREFIX "/usr")
set(CPACK_OUTPUT_FILE_PREFIX "${CMAKE_CURRENT_SOURCE_DIR}/dist")
set(CPACK_PACKAGE_NAME "${APP_DISPLAY_NAME}")
set(CPACK_PACKAGE_VENDOR "${APP_MAINTAINER}")
set(CPACK_PACKAGE_CONTACT "${APP_MAINTAINER}")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "${APP_PACKAGE_DESCRIPTION}")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_FILE_NAME "${PROJECT_NAME}_v${PROJECT_VERSION}_${APP_DEBIAN_ARCHITECTURE}")
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/assets/fonts/LICENSE.txt")

# Keep the package name stable (app-builder.json package_name, upgrades) whatever the
# display name is.
set(APP_DEBIAN_PACKAGE_NAME "${PROJECT_NAME}")
set(CPACK_DEBIAN_PACKAGE_NAME "${APP_DEBIAN_PACKAGE_NAME}")
set(CPACK_DEBIAN_PACKAGE_VERSION "${PROJECT_VERSION}")
# A tag's suffix (v0.3.0-pre1), from the workflow: Debian version 0.3.0~pre1, which apt
# puts before 0.3.0.
set(APP_DEBIAN_PRERELEASE "" CACHE STRING "Debian prerelease suffix (pre1); empty for none")
if(APP_DEBIAN_PRERELEASE)
    string(APPEND CPACK_DEBIAN_PACKAGE_VERSION "~${APP_DEBIAN_PRERELEASE}")
endif()
set(CPACK_DEBIAN_PACKAGE_ARCHITECTURE "${APP_DEBIAN_ARCHITECTURE}")
set(CPACK_DEBIAN_PACKAGE_MAINTAINER "${APP_MAINTAINER}")
set(CPACK_DEBIAN_PACKAGE_SECTION "utils")
set(CPACK_DEBIAN_PACKAGE_PRIORITY "optional")
set(APP_DEBIAN_DEPENDS "libc6, libstdc++6, libgcc-s1, libfreetype6, libpng16-16, libjpeg62-turbo, zlib1g, ufw, sudo, iproute2")
if(FMT_INCLUDE_DIR AND FMT_LIBRARY)
    string(APPEND APP_DEBIAN_DEPENDS ", libfmt10")
endif()
# Chinese and Japanese: Noto Sans CJK, and AlibabaPuHuiTi, which no Debian
# package has: the launcher's, applaunch, does.
string(APPEND APP_DEBIAN_DEPENDS ", fonts-noto-cjk, applaunch")
set(CPACK_DEBIAN_PACKAGE_DEPENDS "${APP_DEBIAN_DEPENDS}")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS OFF)
set(CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION TRUE)

configure_file(
    "${CMAKE_CURRENT_LIST_DIR}/templates/conffiles.in"
    "${APP_GENERATED_DIR}/conffiles"
    @ONLY
)
set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
    "${APP_GENERATED_DIR}/conffiles"
    "${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/preinst"
    "${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/postinst"
    "${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/prerm"
    "${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/postrm"
)

include(CPack)
