/*-
 * SPDX-License-Identifier: BSD-2-Clause-FreeBSD
 *
 * Copyright (c) 2026 Richard Kojedzinszky
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */

#include <sys/types.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <cam/scsi/scsi_all.h>
#include <cam/ctl/ctl.h>
#include <cam/ctl/ctl_io.h>
#include <cam/ctl/ctl_ioctl.h>

#include <algorithm>
#include <array>
#include <exception>
#include <list>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

#include "ctld.hh"
#include "control.hh"
#include "isns.hh"

struct arg {
	std::string_view name;
	std::string value;
};

struct client {
	int fd;
	char rbuf[16384];

	client(int fd_) : fd(fd_) { rbuf[0] = 0; }
	~client();

	void do_read(struct conf &config);
	void do_write(const char *fmt, ...);
	void close();

private:
	void auth_group_set(struct conf &config, std::string_view id, const std::vector<arg> &args);
	void auth_group_del(struct conf &config, std::string_view id, const std::vector<arg> &args);
	void lun_set(struct conf &config, std::string_view id, const std::vector<arg> &args);
	void lun_del(struct conf &config, std::string_view id, const std::vector<arg> &args);
	void target_add(struct conf &config, std::string_view id, const std::vector<arg> &args);
	void target_set_lun(struct conf &config, std::string_view id, const std::vector<arg> &args);
	void target_del(struct conf &config, std::string_view id, const std::vector<arg> &args);

	using command_func = void (client::*)(struct conf &, std::string_view, const std::vector<arg> &);
	static const std::map<std::string, command_func>& get_commands();
};

static std::map<int, std::unique_ptr<client>> clients;
static int control_fd = -1;
static struct sockaddr_un addr;
static int kqfd_control = -1;

static void client_new(int fd);

const std::map<std::string, client::command_func>& client::get_commands() {
	static const std::map<std::string, command_func> commands = {
		{"auth-group-set", &client::auth_group_set},
		{"auth-group-del", &client::auth_group_del},
		{"lun-set", &client::lun_set},
		{"lun-del", &client::lun_del},
		{"target-add", &client::target_add},
		{"target-set-lun", &client::target_set_lun},
		{"target-del", &client::target_del},
	};
	return commands;
}

static bool unquote(std::string_view src, std::string *dst);
static std::vector<std::string_view> split(std::string_view str, char delim);
static std::vector<std::string_view> split_exact(std::string_view str,
    char delim);
static std::string normalize_target_name(std::string_view name);

static bool
parse_unsigned_long(const std::string &str, unsigned long *value)
{
	size_t pos = 0;
	unsigned long parsed;

	if (str.empty() ||
	    str.find_first_not_of("0123456789") != std::string::npos)
		return (false);

	try {
		parsed = std::stoul(str, &pos);
	} catch (...) {
		return (false);
	}

	if (pos != str.size())
		return (false);

	*value = parsed;
	return (true);
}

static bool
parse_unsigned_long_long(const std::string &str, unsigned long long *value)
{
	size_t pos = 0;
	unsigned long long parsed;

	if (str.empty() ||
	    str.find_first_not_of("0123456789") != std::string::npos)
		return (false);

	try {
		parsed = std::stoull(str, &pos);
	} catch (...) {
		return (false);
	}

	if (pos != str.size())
		return (false);

	*value = parsed;
	return (true);
}

int
control_init(const char *sock, int kqfd)
{
	struct kevent kev;
	mode_t old_umask;

	memset(&addr, 0, sizeof(addr));
	addr.sun_len = sizeof(addr);
	addr.sun_family = AF_UNIX;

	kqfd_control = kqfd;
	control_fd = socket(PF_UNIX,
	    SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (control_fd == -1)
		return (-1);

	strlcpy(addr.sun_path, sock, sizeof(addr.sun_path));

	old_umask = umask(S_IRWXG | S_IRWXO | S_IXUSR);
	if (bind(control_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		int saved_errno = errno;

		umask(old_umask);
		close(control_fd);
		control_fd = -1;
		errno = saved_errno;
		return (-1);
	}
	umask(old_umask);

	if (listen(control_fd, 10) == -1) {
		close(control_fd);
		control_fd = -1;
		return (-1);
	}

	EV_SET(&kev, control_fd, EVFILT_READ, EV_ADD, 0, 0, nullptr);
	if (kevent(kqfd, &kev, 1, NULL, 0, NULL) == -1) {
		close(control_fd);
		control_fd = -1;
		return (-1);
	}

	return (0);
}

void
control_shutdown(void)
{
	if (control_fd >= 0) {
		close(control_fd);
		control_fd = -1;
		unlink(addr.sun_path);
	}

	clients.clear();
}

void
control_postfork(void)
{
	clients.clear();

	if (control_fd >= 0) {
		::close(control_fd);
		control_fd = -1;
	}
}

void
control_handle_kqueue(struct conf &config, struct kevent *kev)
{
	if (control_fd == -1)
		return;

	// All events we are listening for are READ events
	if (kev->filter != EVFILT_READ)
		return;

	if ((int)kev->ident == control_fd) {
		struct sockaddr_un cl_addr;
		socklen_t cl_addr_len = sizeof(cl_addr);
		int clfd;

		clfd = accept4(control_fd, (struct sockaddr *)&cl_addr,
		    &cl_addr_len, SOCK_NONBLOCK | SOCK_CLOEXEC);
		if (clfd < 0) {
			if (errno != EAGAIN && errno != EWOULDBLOCK &&
			    errno != EINTR)
				log_warn("accept");
			return;
		}
		client_new(clfd);
		return;
	}

	auto it = clients.find(kev->ident);
	if (it != clients.end()) {
		it->second->do_read(config);
		if (it->second->fd < 0)
			clients.erase(it);
	}
}

static void
client_new(int fd)
{
	struct kevent kev;
	auto cl = std::make_unique<client>(fd);

	EV_SET(&kev, fd, EVFILT_READ, EV_ADD, 0, 0, nullptr);
	if (kevent(kqfd_control, &kev, 1, NULL, 0, NULL) == -1) {
		log_warn("kevent");
		close(fd);
		return;
	}
	clients[fd] = std::move(cl);
}

client::~client()
{
	if (fd >= 0)
		::close(fd);
}

void
client::close()
{
	struct kevent kev;

	if (fd < 0)
		return;

	EV_SET(&kev, fd, EVFILT_READ, EV_DELETE, 0, 0, nullptr);
	kevent(kqfd_control, &kev, 1, NULL, 0, NULL);

	::close(fd);
	fd = -1;
}

static std::vector<std::string_view>
split(std::string_view str, char delim)
{
	std::vector<std::string_view> tokens;
	size_t start = 0;
	size_t end = str.find(delim);

	while (end != std::string_view::npos) {
		tokens.push_back(str.substr(start, end - start));
		start = end + 1;
		end = str.find(delim, start);
	}

	if (start < str.length())
		tokens.push_back(str.substr(start));

	return (tokens);
}

void
client::do_read(struct conf &config)
{
	int len = read(fd, rbuf, sizeof(rbuf) - 1);
	if (len < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK ||
		    errno == EINTR)
			return;
		close();
		return;
	}
	if (len == 0) {
		close();
		return;
	}

	rbuf[len] = '\0';
	std::string_view input(rbuf, len);

	while (!input.empty() && (input.back() == '\n' || input.back() == '\r'))
		input.remove_suffix(1);

	auto tokens = split(input, ' ');
	if (tokens.empty()) {
		do_write("EMPTY COMMAND");
		return;
	}

	std::string_view cmd = tokens[0];

	const auto& commands = get_commands();
	auto it = commands.find(std::string(cmd));
	if (it == commands.end()) {
		do_write("UNKNOWN COMMAND");
		return;
	}

	std::string id;
	if (tokens.size() > 1 && !unquote(tokens[1], &id)) {
		do_write("ERR: invalid percent encoding in id");
		return;
	}

	std::vector<arg> args;
	for (size_t i = 2; i < tokens.size(); i++) {
		auto eq_pos = tokens[i].find('=');
		arg a;
		if (eq_pos != std::string_view::npos) {
			a.name = tokens[i].substr(0, eq_pos);
			a.value = std::string(tokens[i].substr(eq_pos + 1));
		} else {
			a.name = tokens[i];
			a.value.clear();
		}
		args.push_back(std::move(a));
	}

	try {
		(this->*(it->second))(config, id, args);
	} catch (const std::exception &e) {
		log_warnx("control command failed: %s", e.what());
		do_write("ERR: internal error");
	} catch (...) {
		log_warnx("control command failed");
		do_write("ERR: internal error");
	}
}

void
client::do_write(const char *fmt, ...)
{
	va_list ap, ap_copy;
	int len;

	if (fd < 0)
		return;

	va_start(ap, fmt);
	va_copy(ap_copy, ap);
	len = vsnprintf(nullptr, 0, fmt, ap);
	va_end(ap);
	if (len < 0) {
		va_end(ap_copy);
		close();
		return;
	}

	std::string msg(static_cast<size_t>(len) + 1, '\0');
	len = vsnprintf(msg.data(), msg.size(), fmt, ap_copy);
	va_end(ap_copy);
	if (len < 0) {
		close();
		return;
	}

	msg.resize(static_cast<size_t>(len));
	msg.push_back('\n');

	if (send(fd, msg.data(), msg.size(), MSG_NOSIGNAL) !=
	    static_cast<ssize_t>(msg.size()))
		close();
}

static std::vector<std::string_view>
split_exact(std::string_view str, char delim)
{
	std::vector<std::string_view> tokens;
	size_t start = 0;

	for (;;) {
		size_t end = str.find(delim, start);
		if (end == std::string_view::npos) {
			tokens.push_back(str.substr(start));
			break;
		}
		tokens.push_back(str.substr(start, end - start));
		start = end + 1;
	}

	return tokens;
}

static int
hex_value(char ch)
{
	if (ch >= '0' && ch <= '9')
		return (ch - '0');
	if (ch >= 'a' && ch <= 'f')
		return (ch - 'a' + 10);
	if (ch >= 'A' && ch <= 'F')
		return (ch - 'A' + 10);
	return (-1);
}

static bool
unquote(std::string_view src, std::string *dst)
{
	std::string out;
	out.reserve(src.length());

	for (size_t i = 0; i < src.length(); i++) {
		char ch = src[i];
		if (ch == '%') {
			if (i + 2 >= src.length())
				return (false);
			int hi = hex_value(src[i + 1]);
			int lo = hex_value(src[i + 2]);
			if (hi < 0 || lo < 0)
				return (false);
			ch = static_cast<char>((hi << 4) | lo);
			i += 2;
		}
		if (ch == '\0')
			return (false);
		out.push_back(ch);
	}

	*dst = std::move(out);
	return (true);
}

static std::string
normalize_target_name(std::string_view name)
{
	std::string normalized(name);
	for (char &ch : normalized)
		ch = static_cast<char>(tolower(static_cast<unsigned char>(ch)));
	return (normalized);
}

static bool
is_builtin_auth_group(std::string_view name)
{
	return (name == "default" || name == "no-authentication" ||
	    name == "no-access");
}

static bool
is_dummy_target_port(const struct port *port)
{
	const auto *pgport = dynamic_cast<const portal_group_port *>(port);
	return (pgport != nullptr && pgport->is_dummy());
}

struct lun_map_op {
	struct port *port;
	uint32_t plun;
	uint32_t old_lun;
	uint32_t new_lun;
};

static bool
apply_lun_map_ops(const std::vector<lun_map_op> &ops)
{
	std::vector<lun_map_op> applied;
	applied.reserve(ops.size());

	for (const lun_map_op &op : ops) {
		if (op.old_lun == op.new_lun)
			continue;

		struct ctl_lun_map lm;
		lm.port = op.port->ctl_port();
		lm.plun = op.plun;
		lm.lun = op.new_lun;
		if (ioctl(ctl_fd, CTL_LUN_MAP, &lm) != 0) {
			log_warn("CTL_LUN_MAP ioctl failed for port %u lun %u",
			    lm.port, lm.plun);
			for (auto it = applied.rbegin(); it != applied.rend();
			    ++it) {
				struct ctl_lun_map rlm;
				rlm.port = it->port->ctl_port();
				rlm.plun = it->plun;
				rlm.lun = it->old_lun;
				if (ioctl(ctl_fd, CTL_LUN_MAP, &rlm) != 0)
					log_warn("failed to restore CTL_LUN_MAP "
					    "for port %u lun %u", rlm.port,
					    rlm.plun);
			}
			return (false);
		}
		applied.push_back(op);
	}

	return (true);
}

static auth_group_sp
find_or_create_default_auth_group(struct conf *conf)
{
	auto ag = conf->find_auth_group("default");
	if (!ag) {
		conf->add_auth_group("default");
		ag = conf->find_auth_group("default");
	}
	return (ag);
}

static bool
decode_auth_credentials(std::string_view raw, std::vector<std::string> *fields)
{
	std::vector<std::string_view> parts;
	std::string outer;

	if (raw.find(':') == std::string_view::npos) {
		/*
		 * Middleware form: the joined credential string is
		 * percent-encoded again, so the field separator appears as
		 * "%3A" in the raw value.  Decode the outer layer, split the
		 * fields, then decode each field.
		 */
		if (!unquote(raw, &outer))
			return (false);
		parts = split_exact(outer, ':');
	} else {
		/*
		 * Specification form: literal ':' separators, with each field
		 * percent-encoded once.
		 */
		parts = split_exact(raw, ':');
	}

	if (parts.size() != 2 && parts.size() != 4)
		return (false);

	fields->clear();
	fields->reserve(parts.size());
	for (std::string_view part : parts) {
		std::string decoded;
		if (!unquote(part, &decoded) || decoded.empty())
			return (false);
		fields->push_back(std::move(decoded));
	}

	return (true);
}

void
client::auth_group_set(struct conf &config, std::string_view id,
    const std::vector<arg> &args)
{
	static const char *help = "Usage: <id> [type=<type>] [auth=<credentials>]...";

	if (id.empty()) {
		do_write(help);
		return;
	}
	if (is_builtin_auth_group(id)) {
		do_write("ERR: cannot update built-in auth-group");
		return;
	}

	std::string id_str(id);
	auth_group validated(freebsd::stringf("auth-group \"%s\"",
	    id_str.c_str()));
	std::set<std::string_view> arg_seen;

	for (const auto &arg : args) {
		if (arg.name == "type") {
			if (!arg_seen.insert(arg.name).second) {
				do_write("ERR: duplicate arg: type");
				return;
			}
			std::string value;
			if (!unquote(arg.value, &value)) {
				do_write("ERR: invalid percent encoding in type");
				return;
			}
			if (value.empty() || !validated.set_type(value.c_str())) {
				do_write("ERR: invalid auth type");
				return;
			}
		} else if (arg.name == "auth") {
			std::vector<std::string> fields;
			if (!decode_auth_credentials(arg.value, &fields)) {
				do_write("ERR: invalid auth credentials");
				return;
			}
			bool ok;
			if (fields.size() == 2) {
				ok = validated.add_chap(fields[0].c_str(),
				    fields[1].c_str());
			} else {
				ok = validated.add_chap_mutual(fields[0].c_str(),
				    fields[1].c_str(), fields[2].c_str(),
				    fields[3].c_str());
			}
			if (!ok) {
				do_write("ERR: invalid auth credentials");
				return;
			}
		} else {
			do_write("ERR: unknown arg: %s",
			    std::string(arg.name).c_str());
			return;
		}
	}

	auto ag = config.find_auth_group(id);
	if (!ag) {
		if (config.add_auth_group(id_str.c_str()) == nullptr) {
			do_write("ERR: cannot create auth-group");
			return;
		}
		ag = config.find_auth_group(id);
		if (!ag) {
			do_write("ERR: cannot create auth-group");
			return;
		}
	}

	ag->control_replace(validated);
	do_write("OK");
}

void
client::auth_group_del(struct conf &config, std::string_view id,
    const std::vector<arg> &args)
{
	static const char *help = "Usage: <id>";

	if (id.empty()) {
		do_write(help);
		return;
	}
	if (!args.empty()) {
		do_write("ERR: unexpected arguments");
		return;
	}
	if (is_builtin_auth_group(id)) {
		do_write("ERR: cannot delete built-in auth-group");
		return;
	}

	if (!config.control_del_auth_group(id)) {
		do_write("OK - not found");
		return;
	}

	do_write("OK");
}

void
client::lun_set(struct conf &config, std::string_view id,
    const std::vector<arg> &args)
{
	static const char *help = "Usage: <id> [backend=<block|ramdisk>] [blocksize=<size>] [ctl-lun=<lun_id>] [device-id=<string>] [device-type=<type>] [option=<name>=<value>]... [path=<path>] [serial=<string>] [size=<size>]";

	if (id.empty()) {
		do_write(help);
		return;
	}

	auto newlun = std::make_unique<lun>(&config, id);
	std::set<std::string_view> arg_seen;

	auto reject_duplicate_arg = [&](std::string_view name) {
		if (!arg_seen.insert(name).second) {
			do_write("ERR: duplicate arg: %s",
			    std::string(name).c_str());
			return (true);
		}
		return (false);
	};

	for (const auto &arg : args) {
		if (arg.name == "backend") {
			if (reject_duplicate_arg(arg.name))
				return;
			std::string value;
			if (!unquote(arg.value, &value)) {
				do_write("ERR: invalid percent encoding in backend");
				return;
			}
			if (value != "block" && value != "ramdisk") {
				do_write("ERR: backend: invalid value");
				return;
			}
			if (!newlun->set_backend(value)) {
				do_write("ERR: backend: invalid value");
				return;
			}
		} else if (arg.name == "blocksize") {
			if (reject_duplicate_arg(arg.name))
				return;
			std::string raw;
			unsigned long value;
			if (!unquote(arg.value, &raw) ||
			    !parse_unsigned_long(raw, &value) ||
			    value == 0 || value > static_cast<unsigned long>(INT_MAX) ||
			    !newlun->set_blocksize(static_cast<size_t>(value))) {
				do_write("ERR: blocksize: invalid value");
				return;
			}
		} else if (arg.name == "ctl-lun") {
			if (reject_duplicate_arg(arg.name))
				return;
			std::string raw;
			unsigned long value;
			if (!unquote(arg.value, &raw) ||
			    !parse_unsigned_long(raw, &value) ||
			    value > static_cast<unsigned long>(INT_MAX) ||
			    !newlun->set_ctl_lun(static_cast<uint32_t>(value))) {
				do_write("ERR: ctl-lun: invalid value");
				return;
			}
		} else if (arg.name == "device-id") {
			if (reject_duplicate_arg(arg.name))
				return;
			std::string value;
			if (!unquote(arg.value, &value) ||
			    !newlun->set_device_id(value)) {
				do_write("ERR: device-id: invalid value");
				return;
			}
		} else if (arg.name == "device-type") {
			if (reject_duplicate_arg(arg.name))
				return;
			std::string value;
			if (!unquote(arg.value, &value) || value.empty() ||
			    !newlun->set_device_type(value.c_str())) {
				do_write("ERR: device-type: invalid value");
				return;
			}
		} else if (arg.name == "option") {
			auto eq_pos = arg.value.find('=');
			if (eq_pos == std::string::npos) {
				do_write("ERR: option: must specify name=value");
				return;
			}
			std::string opname, opvalue;
			if (!unquote(
			    std::string_view(arg.value).substr(0, eq_pos),
			    &opname) || opname.empty() ||
			    !unquote(
			    std::string_view(arg.value).substr(eq_pos + 1),
			    &opvalue)) {
				do_write("ERR: option: invalid value");
				return;
			}
			if (!newlun->add_option(opname.c_str(), opvalue.c_str())) {
				do_write("ERR: option: invalid value");
				return;
			}
		} else if (arg.name == "path") {
			if (reject_duplicate_arg(arg.name))
				return;
			std::string value;
			if (!unquote(arg.value, &value) ||
			    !newlun->set_path(value)) {
				do_write("ERR: path: invalid value");
				return;
			}
		} else if (arg.name == "serial") {
			if (reject_duplicate_arg(arg.name))
				return;
			std::string value;
			if (!unquote(arg.value, &value) ||
			    !newlun->set_serial(value)) {
				do_write("ERR: serial: invalid value");
				return;
			}
		} else if (arg.name == "size") {
			if (reject_duplicate_arg(arg.name))
				return;
			std::string raw;
			unsigned long long value;
			if (!unquote(arg.value, &raw) ||
			    !parse_unsigned_long_long(raw, &value) ||
			    !newlun->set_size(value)) {
				do_write("ERR: size: invalid value");
				return;
			}
		} else {
			do_write("ERR: unknown arg: %s",
			    std::string(arg.name).c_str());
			return;
		}
	}

	if (!newlun->verify()) {
		do_write("ERR: lun verification failed");
		return;
	}

	struct lun *oldlun = config.find_lun(id);
	if (oldlun == nullptr) {
		if (!newlun->kernel_add()) {
			do_write("ERR: failed to add lun");
			return;
		}
		struct lun *newptr = newlun.get();
		if (!config.control_insert_lun(newlun)) {
			if (newptr->ctl_lun() >= 0 && !newptr->kernel_remove())
				log_warnx("failed to roll back lun \"%s\"",
				    newptr->name());
			do_write("ERR: failed to add lun");
			return;
		}
		do_write("OK");
		return;
	}

	int old_id = oldlun->ctl_lun();
	bool recreate = old_id < 0 ||
	    newlun->ctl_lun() != old_id ||
	    newlun->control_requires_recreate(*oldlun);

	if (!recreate) {
		if (!newlun->kernel_modify()) {
			do_write("ERR: failed to modify lun");
			return;
		}
	} else {
		if (old_id >= 0 && !oldlun->kernel_remove()) {
			do_write("ERR: failed to remove lun");
			return;
		}
		if (!newlun->kernel_add()) {
			if (old_id >= 0 && !oldlun->kernel_add())
				log_warnx("failed to restore lun \"%s\"",
				    oldlun->name());
			do_write("ERR: failed to add lun");
			return;
		}

		int new_id = newlun->ctl_lun();
		if (new_id != old_id) {
			uint32_t from = old_id >= 0 ?
			    static_cast<uint32_t>(old_id) : UINT32_MAX;
			if (!config.control_map_lun(oldlun, from,
			    static_cast<uint32_t>(new_id))) {
				if (new_id >= 0 && !newlun->kernel_remove())
					log_warnx("failed to roll back lun "
					    "\"%s\"", newlun->name());
				if (old_id >= 0 && !oldlun->kernel_add())
					log_warnx("failed to restore lun "
					    "\"%s\"", oldlun->name());
				do_write("ERR: failed to update lun mappings");
				return;
			}
		}
	}

	*oldlun = std::move(*newlun);
	do_write("OK");
}

void
client::lun_del(struct conf &config, std::string_view id,
    const std::vector<arg> &args)
{
	static const char *help = "Usage: <id>";

	if (id.empty()) {
		do_write(help);
		return;
	}
	if (!args.empty()) {
		do_write("ERR: unexpected arguments");
		return;
	}

	struct lun *lun = config.find_lun(id);
	if (lun == nullptr) {
		do_write("OK - not found");
		return;
	}

	int old_id = lun->ctl_lun();
	if (old_id >= 0) {
		if (!config.control_map_lun(lun, static_cast<uint32_t>(old_id),
		    UINT32_MAX)) {
			do_write("ERR: failed to unmap lun");
			return;
		}
		if (!lun->kernel_remove()) {
			if (!config.control_map_lun(lun, UINT32_MAX,
			    static_cast<uint32_t>(old_id)))
				log_warnx("failed to restore lun mappings for "
				    "\"%s\"", lun->name());
			do_write("ERR: failed to remove lun");
			return;
		}
	}

	config.delete_target_luns(lun);
	if (!config.control_del_lun(lun))
		log_warnx("failed to delete lun \"%s\"", lun->name());

	do_write("OK");
}

void
client::target_add(struct conf &config, std::string_view id,
    const std::vector<arg> &args)
{
	static const char *help = "Usage: <id> [alias=<text>] [auth-group=<name>] [portal-group=<pgname>[:<agname>]]...";
	struct portal_group_arg {
		std::string name;
		std::string auth_name;
		bool has_auth;
	};

	if (id.empty()) {
		do_write(help);
		return;
	}

	std::string name = normalize_target_name(id);
	if (name.empty() || !valid_iscsi_name(name.c_str(), log_warnx)) {
		do_write("ERR: invalid target name");
		return;
	}
	if (config.find_target(name) != nullptr) {
		do_write("ERR: target already exists");
		return;
	}

	std::set<std::string_view> arg_seen;
	std::set<std::string> pg_seen;
	bool have_alias = false;
	bool have_auth = false;
	std::string alias;
	std::string auth_name;
	std::vector<portal_group_arg> pgs;

	for (const auto &arg : args) {
		if (arg.name == "alias") {
			if (!arg_seen.insert(arg.name).second) {
				do_write("ERR: duplicate arg: alias");
				return;
			}
			if (!unquote(arg.value, &alias)) {
				do_write("ERR: invalid percent encoding in alias");
				return;
			}
			have_alias = true;
		} else if (arg.name == "auth-group") {
			if (!arg_seen.insert(arg.name).second) {
				do_write("ERR: duplicate arg: auth-group");
				return;
			}
			if (!unquote(arg.value, &auth_name) ||
			    auth_name.empty()) {
				do_write("ERR: must specify auth-group");
				return;
			}
			have_auth = true;
		} else if (arg.name == "portal-group") {
			auto parts = split_exact(arg.value, ':');
			if (parts.empty() || parts.size() > 2) {
				do_write("ERR: invalid portal-group");
				return;
			}
			portal_group_arg pgarg;
			if (!unquote(parts[0], &pgarg.name) ||
			    pgarg.name.empty()) {
				do_write("ERR: invalid portal-group");
				return;
			}
			pgarg.has_auth = parts.size() == 2;
			if (pgarg.has_auth) {
				if (!unquote(parts[1], &pgarg.auth_name) ||
				    pgarg.auth_name.empty()) {
					do_write("ERR: invalid portal-group");
					return;
				}
			}
			if (!pg_seen.insert(pgarg.name).second) {
				do_write("ERR: duplicate portal-group: %s",
				    pgarg.name.c_str());
				return;
			}
			pgs.push_back(std::move(pgarg));
		} else {
			do_write("ERR: unknown arg: %s",
			    std::string(arg.name).c_str());
			return;
		}
	}

	if (!have_auth)
		auth_name = "default";
	if (config.find_auth_group(auth_name) == nullptr) {
		do_write("ERR: unknown auth-group: %s", auth_name.c_str());
		return;
	}
	if (pgs.empty()) {
		if (config.find_portal_group("default") == nullptr) {
			do_write("ERR: unknown portal-group: default");
			return;
		}
		pgs.push_back({"default", "", false});
	}
	for (const auto &pgarg : pgs) {
		if (config.find_portal_group(pgarg.name) == nullptr) {
			do_write("ERR: unknown portal-group: %s",
			    pgarg.name.c_str());
			return;
		}
		if (pgarg.has_auth &&
		    config.find_auth_group(pgarg.auth_name) == nullptr) {
			do_write("ERR: unknown auth-group: %s",
			    pgarg.auth_name.c_str());
			return;
		}
	}

	std::string old_primary = config.control_primary_target_name();
	struct target *tgt = config.add_target(name.c_str());
	if (tgt == nullptr) {
		do_write("ERR: error creating target");
		return;
	}

	bool failed = false;
	std::vector<struct port *> added_ports;

	if (have_alias && !tgt->set_alias(alias))
		failed = true;
	if (!failed && !tgt->set_auth_group(auth_name.c_str()))
		failed = true;
	if (!failed) {
		for (const auto &pgarg : pgs) {
			const char *ag = pgarg.has_auth ?
			    pgarg.auth_name.c_str() : nullptr;
			if (!tgt->add_portal_group(pgarg.name.c_str(), ag)) {
				failed = true;
				break;
			}
		}
	}
	if (!failed) {
		std::vector<struct port *> ports(tgt->ports().begin(),
		    tgt->ports().end());
		for (struct port *port : ports) {
			if (is_dummy_target_port(port))
				continue;
			if (!port->kernel_add()) {
				failed = true;
				break;
			}
			added_ports.push_back(port);
		}
	}

	if (failed) {
		for (auto it = added_ports.rbegin(); it != added_ports.rend();
		    ++it) {
			if (!(*it)->kernel_remove())
				log_warnx("failed to roll back port for target "
				    "\"%s\"", name.c_str());
		}
		std::vector<struct port *> ports(tgt->ports().begin(),
		    tgt->ports().end());
		for (struct port *port : ports)
			config.control_remove_port(port);
		config.control_del_target(name, false);
		do_write("ERR: failed to create target");
		return;
	}

	config.control_refresh_isns(old_primary);
	do_write("OK");
}

void
client::target_set_lun(struct conf &config, std::string_view id,
    const std::vector<arg> &args)
{
	static const char *help = "Usage: <id> [lun<index>=<lun-name>]...";

	if (id.empty()) {
		do_write(help);
		return;
	}

	std::string name = normalize_target_name(id);
	struct target *tgt = config.find_target(name);
	if (tgt == nullptr) {
		do_write("ERR: target not found");
		return;
	}

	std::array<struct lun *, MAX_LUNS> desired = {};
	std::array<bool, MAX_LUNS> seen = {};

	for (const auto &arg : args) {
		if (arg.name.size() <= 3 ||
		    arg.name.compare(0, 3, "lun") != 0) {
			do_write("ERR: unknown arg: %s",
			    std::string(arg.name).c_str());
			return;
		}
		std::string idx_str(arg.name.substr(3));
		unsigned long idx;
		if (!parse_unsigned_long(idx_str, &idx) || idx >= MAX_LUNS) {
			do_write("ERR: invalid lun index");
			return;
		}
		if (seen[idx]) {
			do_write("ERR: duplicate lun index");
			return;
		}
		seen[idx] = true;

		std::string lunname;
		if (!unquote(arg.value, &lunname)) {
			do_write("ERR: invalid percent encoding in lun name");
			return;
		}
		if (!lunname.empty()) {
			struct lun *lun = config.find_lun(lunname);
			if (lun == nullptr) {
				do_write("ERR: lun not found: %s",
				    lunname.c_str());
				return;
			}
			if (lun->ctl_lun() < 0) {
				do_write("ERR: lun not active: %s",
				    lunname.c_str());
				return;
			}
			desired[idx] = lun;
		}
	}

	std::vector<lun_map_op> ops;
	for (int idx = 0; idx < MAX_LUNS; idx++) {
		const struct lun *oldlun = tgt->lun(idx);
		uint32_t old_lun;
		if (oldlun == nullptr) {
			old_lun = UINT32_MAX;
		} else {
			if (oldlun->ctl_lun() < 0) {
				do_write("ERR: existing lun is not active");
				return;
			}
			old_lun = static_cast<uint32_t>(oldlun->ctl_lun());
		}
		uint32_t new_lun = desired[idx] == nullptr ? UINT32_MAX :
		    static_cast<uint32_t>(desired[idx]->ctl_lun());
		if (old_lun == new_lun)
			continue;
		for (struct port *port : tgt->ports()) {
			if (is_dummy_target_port(port))
				continue;
			ops.push_back({port, static_cast<uint32_t>(idx),
			    old_lun, new_lun});
		}
	}

	if (!apply_lun_map_ops(ops)) {
		do_write("ERR: failed to update lun mappings");
		return;
	}

	for (int idx = 0; idx < MAX_LUNS; idx++)
		tgt->control_set_lun(idx, desired[idx]);

	do_write("OK");
}

void
client::target_del(struct conf &config, std::string_view id,
    const std::vector<arg> &args)
{
	static const char *help = "Usage: <id>";

	if (id.empty()) {
		do_write(help);
		return;
	}
	if (!args.empty()) {
		do_write("ERR: unexpected arguments");
		return;
	}

	std::string name = normalize_target_name(id);
	struct target *tgt = config.find_target(name);
	if (tgt == nullptr) {
		do_write("OK - not found");
		return;
	}

	std::vector<struct port *> ports(tgt->ports().begin(),
	    tgt->ports().end());
	std::vector<struct port *> removed;

	for (struct port *port : ports) {
		if (is_dummy_target_port(port))
			continue;
		if (!port->kernel_remove()) {
			for (auto it = removed.rbegin(); it != removed.rend();
			    ++it) {
				if (!(*it)->kernel_add())
					log_warnx("failed to restore port for "
					    "target \"%s\"", name.c_str());
			}
			do_write("ERR: failed to remove port");
			return;
		}
		removed.push_back(port);
	}

	for (struct port *port : ports)
		config.control_remove_port(port);

	if (!config.control_del_target(name, true)) {
		do_write("ERR: failed to delete target");
		return;
	}

	do_write("OK");
}

// Additional methods defined in ctld.hh that require control-specific logic are implemented here.

void
auth_group::control_reset()
{
	ag_type = auth_type::UNKNOWN;
	ag_auths.clear();
	ag_host_names.clear();
	ag_host_addresses.clear();
	ag_initiator_names.clear();
	ag_initiator_portals.clear();
}

void
auth_group::control_replace(auth_group &other)
{
	ag_type = other.ag_type;
	ag_auths = std::move(other.ag_auths);
	ag_host_names = std::move(other.ag_host_names);
	ag_host_addresses = std::move(other.ag_host_addresses);
	ag_initiator_names = std::move(other.ag_initiator_names);
	ag_initiator_portals = std::move(other.ag_initiator_portals);
}

bool
conf::control_del_auth_group(std::string_view ag_name)
{
	auto it = conf_auth_groups.find(std::string(ag_name));
	if (it == conf_auth_groups.end())
		return (false);

	auto ag = it->second.get();

	for (auto &kv : conf_targets) {
		if (kv.second->auth_group() == ag)
			kv.second->control_reset_auth();
	}
	for (auto &kv : conf_controllers) {
		if (kv.second->auth_group() == ag)
			kv.second->control_reset_auth();
	}

	for (auto &kv : conf_ports) {
		if (kv.second->auth_group() == ag)
			kv.second->control_reset_auth_group();
	}

	for (auto &kv : conf_portal_groups) {
		if (kv.second->discovery_auth_group() == ag)
			kv.second->control_reset_discovery_auth_group();
	}
	for (auto &kv : conf_transport_groups) {
		if (kv.second->discovery_auth_group() == ag)
			kv.second->control_reset_discovery_auth_group();
	}

	conf_auth_groups.erase(it);
	return (true);
}

void
target::control_reset_auth()
{
	t_private_auth = false;
	t_auth_group = find_or_create_default_auth_group(t_conf);
}

void
portal_group::control_reset_discovery_auth_group()
{
	pg_discovery_auth_group = find_or_create_default_auth_group(pg_conf);
}

bool
conf::control_del_lun(struct lun *lun)
{
	for (auto it = conf_luns.begin(); it != conf_luns.end(); ++it) {
		if (it->second.get() == lun) {
			conf_luns.erase(it);
			return (true);
		}
	}
	return (false);
}

bool
conf::control_del_target(std::string_view target_name, bool refresh_isns)
{
	auto it = conf_targets.find(std::string(target_name));
	if (it == conf_targets.end())
		return (false);

	std::string old_primary;
	if (refresh_isns)
		old_primary = control_primary_target_name();

	struct target *tgt = it->second.get();
	if (conf_first_target == tgt)
		conf_first_target = nullptr;

	conf_targets.erase(it);

	if (conf_first_target == nullptr && !conf_targets.empty())
		conf_first_target = conf_targets.begin()->second.get();

	if (refresh_isns)
		control_refresh_isns(old_primary);

	return (true);
}

std::string
conf::control_primary_target_name() const
{
	if (conf_first_target == nullptr)
		return ("");
	return (conf_first_target->name());
}

void
conf::control_remove_port(struct port *port)
{
	for (auto it = conf_ports.begin(); it != conf_ports.end(); ++it) {
		if (it->second.get() == port) {
			port->clear_references();
			conf_ports.erase(it);
			return;
		}
	}
	port->clear_references();
}

bool
conf::control_insert_lun(std::unique_ptr<lun> &newlun)
{
	if (!newlun)
		return (false);

	std::string name(newlun->name());
	if (conf_luns.find(name) != conf_luns.end())
		return (false);

	auto pair = conf_luns.emplace(std::move(name), std::move(newlun));
	return (pair.second);
}

bool
conf::control_map_lun(struct lun *lun, uint32_t from_lun, uint32_t to_lun)
{
	if (lun == nullptr)
		return (false);
	if (from_lun == to_lun)
		return (true);

	std::vector<lun_map_op> ops;

	auto collect = [&](struct target *tgt) {
		for (int idx = 0; idx < MAX_LUNS; idx++) {
			if (tgt->lun(idx) != lun)
				continue;
			for (struct port *port : tgt->ports()) {
				if (is_dummy_target_port(port))
					continue;
				ops.push_back({port, static_cast<uint32_t>(idx),
				    from_lun, to_lun});
			}
		}
	};

	for (auto &kv : conf_targets)
		collect(kv.second.get());
	for (auto &kv : conf_controllers)
		collect(kv.second.get());

	return (apply_lun_map_ops(ops));
}

void
conf::control_refresh_isns(std::string_view old_primary)
{
	if (conf_isns.empty())
		return;

	char hostname[256];
	if (gethostname(hostname, sizeof(hostname)) != 0)
		log_err(1, "gethostname");

	std::string old_name(old_primary);
	for (auto &kv : conf_isns) {
		struct isns *server = &kv.second;
		bool deregister = !old_name.empty();
		bool reg = !conf_targets.empty() && !conf_portal_groups.empty();

		if (!deregister && !reg)
			continue;

		start_timer(conf_isns_timeout);
		freebsd::fd_up s = server->connect();
		if (!s) {
			stop_timer();
			continue;
		}

		if (deregister) {
			struct target *saved = conf_first_target;
			std::unique_ptr<target> old_target;
			if (saved == nullptr || old_name != saved->name()) {
				old_target = iscsi_make_target(this, old_name);
				conf_first_target = old_target.get();
			}
			struct isns_req req = isns_deregister_request(hostname);
			conf_first_target = saved;
			old_target.reset();
			server->send_request(s, std::move(req));
		}

		if (reg) {
			struct isns_req req = isns_register_request(hostname);
			server->send_request(s, std::move(req));
		}

		s.reset();
		stop_timer();
	}

	isns_schedule_update();
}

void
target::control_set_lun(int idx, struct lun *lun)
{
	if (idx < 0 || idx > MAX_LUNS - 1)
		return;

	t_luns[idx] = lun;
}

void
portal_group::control_remove_port(struct target *target)
{
	auto it = pg_ports.find(std::string(target->name()));
	if (it != pg_ports.end())
		pg_ports.erase(it);
}

bool
lun::control_requires_recreate(const struct lun &newlun) const
{
	if (changed(newlun))
		return (true);
	if (l_device_type != newlun.l_device_type)
		return (true);
	if (l_size != newlun.l_size && newlun.l_size == 0)
		return (true);
	return (false);
}
