## OpenCA OCSPD Makefile - by Massimiliano Pala
## (c) 2005-2013 by OpenCA Labs and Massimiliano Pala
## All Rights Reserved

TOP = ..
-include $(TOP)/global-vars

sbin_PROGRAMS = ocspd

ocspd_SOURCES = \
	ocspd.c \
	core.c \
	threads.c \
	request.c \
	response.c \
	crl.c \
	config_toml.c \
	config_toml.h \
	tomlc17.c \
	tomlc17.h

EXTRA_DIST = \
	includes/*.h \
	tomlc17.LICENSE

dependency_cflags = @dependency_cflags@
dependency_libs = @dependency_libs@
sys_cflags = @sys_cflags@
sys_ldlibs = @sys_ldlibs@

ocspd_CPPFLAGS = -I. $(dependency_cflags) $(sys_cflags)
ocspd_LDADD = $(dependency_libs) $(sys_ldlibs)

