#
# xattrfix27 — iOS 27.0-27.2.1 free-developer 3-app-limit helper
#
# Single-feature app: scan /var/containers/Bundle/Application for sideloaded
# apps, report whether com.apple.installd.validatedByFreeProfile is present,
# and remove it on demand.
#
# Terminus (GPL-3.0) supplies kernel r/w + sandbox tokens on 27.0-27.2.1 so
# the app can reach /var/containers/Bundle/Application. No kernel writes are
# performed by this app; the only mutation is removexattr(2).
#
TARGET := iphone:clang:latest:15.0
ARCHS = arm64 arm64e
INSTALL_TARGET_PROCESSES = xattrfix27

include $(THEOS)/makefiles/common.mk

APPLICATION_NAME = xattrfix27

APP_FILES = XFAppDelegate.m XFKernel.m XFLog.m XFScanner.m XFScanViewController.m main.m
XATTRFIX_TERMINUS_OBJC = \
    terminus/krw/krw.m terminus/krw/krw_api.m terminus/krw/transport.m \
    terminus/krw/hwx_layout.m terminus/krw/target_profile.m \
    terminus/krw/libkrw_conformance.m terminus/krw/sandbox_token.m \
    terminus/third_party/libgrabkernel2/src/appledb.m \
    terminus/third_party/libgrabkernel2/src/grabkernel.m \
    terminus/third_party/libgrabkernel2/src/utils.m \
    terminus/third_party/partial/src/partial.m
APP_FILES += $(XATTRFIX_TERMINUS_OBJC) \
    terminus/kaslr/kaslr_slide.c terminus/kaslr/leak.c terminus/kpf/kpf.c
xattrfix27_FILES = $(APP_FILES)
xattrfix27_RESOURCE_FILES = layout/Info.plist

# Terminus is written for ARC; its grabkernel entry point is renamed so the
# symbol cannot collide with anything else in the image.
TERMINUS_INCLUDES = -I$(PWD)/terminus/krw -I$(PWD)/terminus/kaslr -I$(PWD)/terminus/kpf \
    -I$(PWD)/terminus/third_party/libgrabkernel2/include \
    -I$(PWD)/terminus/third_party/partial/include \
    -Dgrab_kernelcache=terminus_grab_kernelcache
$(foreach f,$(XATTRFIX_TERMINUS_OBJC),$(eval $(f)_CFLAGS = -fobjc-arc $(TERMINUS_INCLUDES)))
terminus/kaslr/kaslr_slide.c_CFLAGS = $(TERMINUS_INCLUDES)
terminus/kaslr/leak.c_CFLAGS = $(TERMINUS_INCLUDES)
terminus/kpf/kpf.c_CFLAGS = $(TERMINUS_INCLUDES)

# The HWX carriers live in the app binary's __HWX segment, read back through
# getsectiondata() at runtime. Section names are __<template without _template>.
TERMINUS_HWX = read read_h12 write_max write_exact6 zero zero_h12 zero_h18
xattrfix27_LDFLAGS += $(foreach t,$(TERMINUS_HWX),-Wl,-sectcreate,__HWX,__$(t),$(PWD)/terminus/resources/$(t)_template.hwx)
xattrfix27_LDFLAGS += -lcompression

# -Wno-format used to be here, and it silenced exactly the class of mistake that
# crashes an app: a %@ handed a non-object, or a placeholder count that does not
# match its arguments. Format strings are now checked in this project's own files
# only - the vendored Terminus sources keep their original flags, because making
# their warnings fatal would fail the build for code that is not ours.
APP_CFLAGS = -I$(PWD) -fobjc-arc \
    -Wno-unused-function -Wno-unused-variable -Wno-unused-but-set-variable \
    -Wno-incompatible-pointer-types -Wno-incompatible-pointer-types-discards-qualifiers \
    -Wno-deprecated-declarations -Wno-nonportable-include-path

XATTRFIX_OWN_FILES = XFAppDelegate.m XFKernel.m XFLog.m XFScanner.m \
    XFScanViewController.m main.m
# Warnings, not errors: the diagnostics are wanted in the build log, but turning
# them fatal would fail the build over a field the compiler merely guesses at.
$(foreach f,$(XATTRFIX_OWN_FILES),$(eval $(f)_CFLAGS += -Wformat -Wformat-security))
xattrfix27_CFLAGS = $(APP_CFLAGS)
xattrfix27_CCFLAGS = $(APP_CFLAGS)
xattrfix27_OBJCFLAGS = $(APP_CFLAGS)
xattrfix27_OBJCCFLAGS = $(APP_CFLAGS)

xattrfix27_FRAMEWORKS = UIKit Foundation CoreFoundation
xattrfix27_LIBRARIES = z sandbox
xattrfix27_INSTALL_PATH = /Applications

include $(THEOS_MAKE_PATH)/application.mk
