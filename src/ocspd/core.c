/*
 * OCSP responder by Massimiliano Pala, OpenCA project.
 * Copyright (c) 2001 The OpenCA Project. All rights reserved.
 */

#include "general.h"

#include <errno.h>
#include <grp.h>
#include <netdb.h>
#include <pwd.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int ocspd_listen(const OCSPD_CONFIG *conf)
{
	struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
	struct addrinfo *addresses;
	int fd = -1;
	int error;

	error = getaddrinfo(conf->listen_host, conf->listen_port, &hints, &addresses);
	if (error != 0) {
		ocspd_log_err("Cannot resolve listen address %s:%s: %s",
			      conf->listen_host, conf->listen_port, gai_strerror(error));
		return -1;
	}

	for (struct addrinfo *addr = addresses; addr; addr = addr->ai_next) {
		int reuse = 1;

		fd = socket(addr->ai_family, addr->ai_socktype, addr->ai_protocol);
		if (fd < 0) continue;
		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
		if (bind(fd, addr->ai_addr, addr->ai_addrlen) == 0 &&
		    listen(fd, SOMAXCONN) == 0)
			break;

		error = errno;
		close(fd);
		fd = -1;
	}
	freeaddrinfo(addresses);
	if (fd < 0)
		ocspd_log_err("Cannot bind to %s:%s: %s", conf->listen_host, conf->listen_port,
			      error ? strerror(error) : "could not create listening socket");
	return fd;
}

int ocspd_drop_privileges(const OCSPD_CONFIG *conf)
{
	const struct passwd *account = getpwnam(conf->user);
	uid_t uid;
	const struct group *group;
	gid_t gid;

	if (!account) {
		ocspd_log_err("Cannot find user %s", conf->user);
		return 0;
	}
	uid = account->pw_uid;

	group = getgrnam(conf->group);
	if (!group) {
		ocspd_log_err("Cannot find group %s", conf->group);
		return 0;
	}
	gid = group->gr_gid;

	/* Resolve groups before entering the jail or dropping root privileges. */
	if (geteuid() == 0 && initgroups(conf->user, gid) < 0)
		goto fail;
	if (conf->chroot_dir &&
	    (chroot(conf->chroot_dir) < 0 || chdir("/") < 0))
		goto fail;
	if (setgid(gid) < 0 || setuid(uid) < 0)
		goto fail;
	return 1;

fail:
	ocspd_log_err("Cannot apply configured user, group or chroot: %s", strerror(errno));
	return 0;
}
