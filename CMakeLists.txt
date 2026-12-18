cmake_minimum_required(VERSION 3.16)

project(sailfish-crypto-plugins
	VERSION 0.1
	DESCRIPTION "Plugins to use cryptography in emails or other parts.")

set(CMAKE_AUTOMOC ON)

set(CMAKE_INCLUDE_CURRENT_DIR ON)
set(CMAKE_CXX_STANDARD 11)

include(CTest)
include(FeatureSummary)
include(GNUInstallDirs)

find_package(PkgConfig REQUIRED)

set(QT_MIN_VERSION "5.6.0")
find_package(Qt5 ${QT_MIN_VERSION} COMPONENTS Core REQUIRED)

pkg_check_modules(SECRETS sailfishsecrets sailfishsecretspluginapi sailfishcrypto sailfishcryptopluginapi IMPORTED_TARGET REQUIRED)
pkg_check_modules(QMF QmfClient IMPORTED_TARGET REQUIRED)
pkg_check_modules(RNP librnp IMPORTED_TARGET REQUIRED)
pkg_check_modules(MLITE mlite5 IMPORTED_TARGET REQUIRED)

add_subdirectory(secrets)
add_subdirectory(qmf)
if(BUILD_TESTING)
	add_subdirectory(tests)
endif()

feature_summary(WHAT ALL FATAL_ON_MISSING_REQUIRED_PACKAGES)
