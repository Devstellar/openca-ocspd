## Process this file with automake to produce Makefile.in

TOP = ..

CHMOD = @CHMOD@

etc_prefix		= $(DESTDIR)${exec_prefix}/etc
lib_prefix		= $(DESTDIR)@libdir@
var_prefix		= $(DESTDIR)${exec_prefix}/var
doc_prefix		= $(DESTDIR)${datadir}/openca-prqpd

EXTRA_DIST = ocspd.xml.in ocspd.in ca.d/*.xml

install-data-local:
	@$(NORMAL_INSTALL)
	@set -e; \
	config="$(etc_prefix)/ocspd/ocspd.xml"; \
	if test -e "$$config" || test -L "$$config"; then \
		printf '%s\n' "Keeping existing OCSPD configuration in $(etc_prefix)/ocspd"; \
		exit 0; \
	fi; \
	$(MKDIR_P) "$(etc_prefix)/init.d" "$(etc_prefix)/ocspd/certs" \
		"$(etc_prefix)/ocspd/crls" "$(etc_prefix)/ocspd/private" \
		"$(etc_prefix)/ocspd/ca.d" "$(etc_prefix)/ocspd/pki/token.d" \
		"$(etc_prefix)/ocspd/pki/hsm.d" "$(etc_prefix)/ocspd/pki/profile.d"; \
	install_default () { \
		if test -e "$$2" || test -L "$$2"; then return 0; fi; \
		if test "$$3" = script; then \
			$(INSTALL_SCRIPT) "$$1" "$$2"; \
		else \
			$(INSTALL_DATA) "$$1" "$$2"; \
		fi; \
	}; \
	for file in *.xml; do \
		if test -f "$$file" && test "$$file" != ocspd.xml; then \
			install_default "$$file" "$(etc_prefix)/ocspd/$$file"; \
		fi; \
	done; \
	install_default ocspd "$(etc_prefix)/init.d/ocspd" script; \
	for file in token.d/*.xml; do \
		if test -f "$$file"; then \
			install_default "$$file" "$(etc_prefix)/ocspd/pki/token.d/$${file##*/}"; \
		fi; \
	done; \
	for file in "$(srcdir)"/hsm.d/*.xml; do \
		if test -f "$$file"; then \
			install_default "$$file" "$(etc_prefix)/ocspd/pki/hsm.d/$${file##*/}"; \
		fi; \
	done; \
	for file in "$(srcdir)"/ca.d/*.xml; do \
		if test -f "$$file"; then \
			install_default "$$file" "$(etc_prefix)/ocspd/ca.d/$${file##*/}"; \
		fi; \
	done; \
	install_default ocspd.xml "$$config"
