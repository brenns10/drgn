// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * Standalone ctypes memory reader proof of concept; no libdrgn dependency.
 * Build: cc -shared -fPIC -O2 -o contrib/kcore_reader.so contrib/kcore_reader.c
 * Supports one native-endian ELF64 /proc/kcore target per loaded library,
 * with physical addresses in PT_LOAD headers (Linux >= 4.11).
 */
#define _FILE_OFFSET_BITS 64
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Private libdrgn layout, deliberately duplicated for this experiment only. */
struct drgn_error {
	int8_t _code;
	bool _needs_destroy;
	union {
		struct {
			int _errno;
			char *_path;
		};
		uint64_t _address;
	};
	char *_message;
	void *_python_exc;
};

/* DRGN_ERROR_FAULT == 10. Thread local so simultaneous reads are independent. */
static _Thread_local struct drgn_error read_error = {
	._code = 10,
	._message = "external /proc/kcore reader: memory read failed",
};
static int kcore_fd = -1;
static Elf64_Phdr *segments;
static size_t num_segments;

static int read_all(void *buf, size_t count, uint64_t offset)
{
	while (count) {
		if (offset > INT64_MAX) {
			errno = EOVERFLOW;
			return -1;
		}
		ssize_t n = pread(kcore_fd, buf,
				  count > SSIZE_MAX ? SSIZE_MAX : count, offset);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			if (!n)
				errno = EIO;
			return -1;
		}
		buf = (char *)buf + n;
		count -= n;
		offset += n;
	}
	return 0;
}

void kcore_close(void)
{
	if (kcore_fd >= 0)
		close(kcore_fd);
	kcore_fd = -1;
	free(segments);
	segments = NULL;
	num_segments = 0;
}

int kcore_open(const char *path)
{
	int saved_errno;

	if (kcore_fd >= 0) {
		errno = EBUSY;
		return -1;
	}
	kcore_fd = open(path, O_RDONLY | O_CLOEXEC);
	if (kcore_fd < 0)
		return -1;
	Elf64_Ehdr ehdr;
	if (read_all(&ehdr, sizeof(ehdr), 0))
		goto fail;
	const uint16_t one = 1;
	int encoding = *(const char *)&one ? ELFDATA2LSB : ELFDATA2MSB;
	if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) ||
	    ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
	    ehdr.e_ident[EI_DATA] != encoding || ehdr.e_type != ET_CORE ||
	    ehdr.e_phentsize != sizeof(Elf64_Phdr) ||
	    !ehdr.e_phnum || ehdr.e_phnum == PN_XNUM) {
		errno = EINVAL;
		goto fail;
	}
	segments = calloc(ehdr.e_phnum, sizeof(*segments));
	if (!segments)
		goto fail;
	if (read_all(segments, ehdr.e_phnum * sizeof(*segments), ehdr.e_phoff))
		goto fail;
	num_segments = ehdr.e_phnum;
	return 0;

fail:
	saved_errno = errno;
	kcore_close();
	errno = saved_errno;
	return -1;
}

struct drgn_error *kcore_read(void *buf, uint64_t address, size_t count,
			    uint64_t offset, void *arg, bool physical)
{
	(void)offset;
	(void)arg;
	while (count) {
		for (size_t i = 0; i < num_segments; i++) {
			const Elf64_Phdr *phdr = &segments[i];
			uint64_t base = physical ? phdr->p_paddr : phdr->p_vaddr;
			if (phdr->p_type != PT_LOAD ||
			    (physical && base == UINT64_MAX) || address < base ||
			    address - base >= phdr->p_filesz)
				continue;
			uint64_t delta = address - base;
			size_t n = count;
			if (n > phdr->p_filesz - delta)
				n = phdr->p_filesz - delta;
			if (phdr->p_offset > UINT64_MAX - delta ||
			    read_all(buf, n, phdr->p_offset + delta))
				goto fault;
			buf = (char *)buf + n;
			address += n;
			count -= n;
			goto next;
		}
		goto fault;
next:
		continue;
	}
	return NULL;

fault:
	read_error._address = address;
	return &read_error;
}
