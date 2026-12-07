## Process this file with automake to produce Makefile.in

TOP = ..

CHMOD = @CHMOD@

etc_prefix		= $(DESTDIR)$(sysconfdir)
lib_prefix		= $(DESTDIR)@libdir@
var_prefix		= $(DESTDIR)$(localstatedir)
doc_prefix		= $(DESTDIR)${datadir}/openca-prqpd

EXTRA_DIST = ocspd.toml.in ocspd.xml.in ocspd.in ca.d/*.xml

install-data-local:
	@$(NORMAL_INSTALL)
	@set -e; \
	config="$(etc_prefix)/ocspd/ocspd.toml"; \
	legacy="$(etc_prefix)/ocspd/ocspd.xml"; \
	if test -e "$$config" || test -L "$$config"; then \
		printf '%s\n' "Keeping existing $$config. Skipping configuration installation."; \
		exit 0; \
	fi; \
	if test -e "$$legacy" || test -L "$$legacy"; then \
		printf '%s\n' "Keeping existing $$legacy. Skipping configuration installation."; \
		exit 0; \
	fi; \
	$(MKDIR_P) "$(etc_prefix)/ocspd/certs" "$(etc_prefix)/ocspd/crls" \
		"$(etc_prefix)/ocspd/private"; \
	temporary=$$(mktemp "$(etc_prefix)/ocspd/.ocspd.toml.XXXXXX"); \
	trap 'rm -f "$$temporary"' EXIT HUP INT TERM; \
	$(INSTALL_DATA) ocspd.toml "$$temporary"; \
	if ! ln "$$temporary" "$$config"; then \
		test -e "$$config" || test -L "$$config"; \
	fi
