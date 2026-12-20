// SPDX-License-Identifier: GPL-2.0+ OR Apache-2.0
/*
 * erofs_pax_repack.c — Userspace EROFS manifest walker, single-file extractor,
 * and lossless PAX-tar exporter built inside erofs-utils against liberofs.
 *
 * Subcommands:
 *   erofs-pax-repack manifest     <image.raw> <out.json>
 *   erofs-pax-repack to-pax       <image.raw> <out.tar>
 *   erofs-pax-repack extract-file <image.raw> <path_in_img> <out_file>
 */

#define _GNU_SOURCE
#include "config.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <openssl/evp.h>

#include "erofs/config.h"
#include "erofs/decompress.h"
#include "erofs/dir.h"
#include "erofs/inode.h"
#include "erofs/internal.h"
#include "erofs/io.h"
#include "erofs/xattr.h"
#include "../lib/liberofs_private.h"
#include "../lib/liberofs_uuid.h"

struct hardlink_node {
	erofs_nid_t nid;
	char *path;
	struct hardlink_node *next;
};

#define HL_BUCKETS 4096
static struct hardlink_node *hl_table[HL_BUCKETS];

static const char *hl_find(erofs_nid_t nid)
{
	struct hardlink_node *p = hl_table[nid % HL_BUCKETS];
	while (p) {
		if (p->nid == nid)
			return p->path;
		p = p->next;
	}
	return NULL;
}

static int hl_insert(erofs_nid_t nid, const char *path)
{
	struct hardlink_node *n = malloc(sizeof(*n));
	if (!n)
		return -ENOMEM;
	n->nid = nid;
	n->path = strdup(path);
	if (!n->path) {
		free(n);
		return -ENOMEM;
	}
	n->next = hl_table[nid % HL_BUCKETS];
	hl_table[nid % HL_BUCKETS] = n;
	return 0;
}

static void hl_free_all(void)
{
	for (int i = 0; i < HL_BUCKETS; i++) {
		struct hardlink_node *p = hl_table[i];
		while (p) {
			struct hardlink_node *next = p->next;
			free(p->path);
			free(p);
			p = next;
		}
		hl_table[i] = NULL;
	}
}

struct xattr_item {
	char *name;
	u8 *val;
	size_t len;
};

static int cmp_xattr(const void *a, const void *b)
{
	const struct xattr_item *xa = a;
	const struct xattr_item *xb = b;
	return strcmp(xa->name, xb->name);
}

static int collect_xattrs(struct erofs_inode *inode, struct xattr_item **out_items,
			  size_t *out_count)
{
	*out_items = NULL;
	*out_count = 0;
	ssize_t kllen = erofs_listxattr(inode, NULL, 0);
	if (kllen <= 0)
		return kllen < 0 ? (int)kllen : 0;

	char *keylst = malloc((size_t)kllen);
	if (!keylst)
		return -ENOMEM;

	ssize_t ret = erofs_listxattr(inode, keylst, (size_t)kllen);
	if (ret != kllen) {
		free(keylst);
		return -EINVAL;
	}

	size_t cap = 8, cnt = 0;
	struct xattr_item *items = calloc(cap, sizeof(*items));
	if (!items) {
		free(keylst);
		return -ENOMEM;
	}

	for (char *k = keylst; k < keylst + kllen; k += strlen(k) + 1) {
		ssize_t vsz = erofs_getxattr(inode, k, NULL, 0);
		if (vsz < 0) {
			ret = vsz;
			goto fail;
		}
		u8 *val = vsz > 0 ? malloc((size_t)vsz) : NULL;
		if (vsz > 0 && !val) {
			ret = -ENOMEM;
			goto fail;
		}
		if (vsz > 0) {
			ssize_t got = erofs_getxattr(inode, k, (char *)val, (size_t)vsz);
			if (got < 0) {
				free(val);
				ret = got;
				goto fail;
			}
			vsz = got;
		}
		if (cnt == cap) {
			cap *= 2;
			struct xattr_item *ni = realloc(items, cap * sizeof(*items));
			if (!ni) {
				free(val);
				ret = -ENOMEM;
				goto fail;
			}
			items = ni;
		}
		items[cnt].name = strdup(k);
		if (!items[cnt].name) {
			free(val);
			ret = -ENOMEM;
			goto fail;
		}
		items[cnt].val = val;
		items[cnt].len = (size_t)vsz;
		cnt++;
	}

	qsort(items, cnt, sizeof(*items), cmp_xattr);
	free(keylst);
	*out_items = items;
	*out_count = cnt;
	return 0;

fail:
	for (size_t i = 0; i < cnt; i++) {
		free(items[i].name);
		free(items[i].val);
	}
	free(items);
	free(keylst);
	return (int)ret;
}

static void free_xattrs(struct xattr_item *items, size_t count)
{
	for (size_t i = 0; i < count; i++) {
		free(items[i].name);
		free(items[i].val);
	}
	free(items);
}

static int write_all(int fd, const void *buf, size_t len)
{
	const u8 *p = buf;
	while (len > 0) {
		ssize_t n = write(fd, p, len);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

static u64 g_max_pcluster = 0;

static int read_inode_data(struct erofs_inode *inode, int outfd,
			   EVP_MD_CTX *digest, u8 **out_buf)
{
	struct erofs_map_blocks map = {
		.buf = __EROFS_BUF_INITIALIZER,
	};
	int ret = 0;
	bool compressed = erofs_inode_is_data_compressed(inode->datalayout);
	erofs_off_t pos = 0;
	u64 raw_size = 0, buffer_size = 0;
	char *raw = NULL, *buffer = NULL;
	u8 *mem = NULL;
	size_t mem_off = 0;

	if (out_buf) {
		mem = malloc((size_t)inode->i_size + 1);
		if (!mem)
			return -ENOMEM;
		mem[inode->i_size] = '\0';
	}

	while (pos < inode->i_size) {
		unsigned int alloc_rawsize;
		map.m_la = pos;
		ret = erofs_map_blocks(inode, &map, EROFS_GET_BLOCKS_FIEMAP);
		if (ret)
			goto out;

		if (map.m_la + map.m_llen > inode->i_size)
			map.m_llen = inode->i_size - map.m_la;

		if (compressed && (map.m_flags & EROFS_MAP_MAPPED) &&
		    !(map.m_flags & __EROFS_MAP_FRAGMENT) &&
		    map.m_plen > g_max_pcluster) {
			g_max_pcluster = map.m_plen;
		}

		pos += map.m_llen;

		if (!(map.m_flags & EROFS_MAP_MAPPED)) {
			static const u8 zeros[4096];
			u64 remain = map.m_llen;
			while (remain > 0) {
				u64 chunk = remain > sizeof(zeros) ? sizeof(zeros) : remain;
				if (digest)
					EVP_DigestUpdate(digest, zeros, (size_t)chunk);
				if (outfd >= 0) {
					ret = write_all(outfd, zeros, (size_t)chunk);
					if (ret)
						goto out;
				}
				if (mem) {
					memset(mem + mem_off, 0, (size_t)chunk);
					mem_off += (size_t)chunk;
				}
				remain -= chunk;
			}
			continue;
		}

		if (map.m_plen > Z_EROFS_PCLUSTER_MAX_SIZE)
			alloc_rawsize = Z_EROFS_PCLUSTER_MAX_SIZE;
		else
			alloc_rawsize = (unsigned int)map.m_plen;

		if (alloc_rawsize > raw_size) {
			char *nr = realloc(raw, alloc_rawsize);
			if (!nr) {
				ret = -ENOMEM;
				goto out;
			}
			raw = nr;
			raw_size = alloc_rawsize;
		}

		if (compressed) {
			if (map.m_llen > buffer_size) {
				char *nb = realloc(buffer, (size_t)map.m_llen);
				if (!nb) {
					ret = -ENOMEM;
					goto out;
				}
				buffer = nb;
				buffer_size = map.m_llen;
			}
			ret = z_erofs_read_one_data(inode, &map, raw, buffer, 0,
						    map.m_llen, false);
			if (ret)
				goto out;
			if (digest)
				EVP_DigestUpdate(digest, buffer, (size_t)map.m_llen);
			if (outfd >= 0) {
				ret = write_all(outfd, buffer, (size_t)map.m_llen);
				if (ret)
					goto out;
			}
			if (mem) {
				memcpy(mem + mem_off, buffer, (size_t)map.m_llen);
				mem_off += (size_t)map.m_llen;
			}
		} else {
			u64 p = 0;
			while (p < map.m_llen) {
				u64 chunk = map.m_llen - p;
				if (chunk > raw_size)
					chunk = raw_size;
				ret = erofs_read_one_data(inode, &map, raw, p, chunk);
				if (ret)
					goto out;
				if (digest)
					EVP_DigestUpdate(digest, raw, (size_t)chunk);
				if (outfd >= 0) {
					ret = write_all(outfd, raw, (size_t)chunk);
					if (ret)
						goto out;
				}
				if (mem) {
					memcpy(mem + mem_off, raw, (size_t)chunk);
					mem_off += (size_t)chunk;
				}
				p += chunk;
			}
		}
	}

out:
	erofs_put_metabuf(&map.buf);
	free(raw);
	free(buffer);
	if (ret) {
		free(mem);
		return ret;
	}
	if (out_buf)
		*out_buf = mem;
	return 0;
}

/* ---------- JSON escaping ---------- */
static void fprint_json_str(FILE *f, const char *s)
{
	fputc('"', f);
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		switch (*p) {
		case '"':  fputs("\\\"", f); break;
		case '\\': fputs("\\\\", f); break;
		case '\b': fputs("\\b", f); break;
		case '\f': fputs("\\f", f); break;
		case '\n': fputs("\\n", f); break;
		case '\r': fputs("\\r", f); break;
		case '\t': fputs("\\t", f); break;
		default:
			if (*p < 0x20)
				fprintf(f, "\\u%04x", *p);
			else
				fputc(*p, f);
		}
	}
	fputc('"', f);
}

static void fprint_hex(FILE *f, const u8 *buf, size_t len)
{
	static const char hex[] = "0123456789abcdef";
	fputc('"', f);
	for (size_t i = 0; i < len; i++) {
		fputc(hex[buf[i] >> 4], f);
		fputc(hex[buf[i] & 0xf], f);
	}
	fputc('"', f);
}

/* ---------- PAX tar writer ---------- */
struct pax_buf {
	u8 *data;
	size_t len;
	size_t cap;
};

static int pax_append(struct pax_buf *b, const void *src, size_t n)
{
	if (b->len + n > b->cap) {
		size_t nc = b->cap ? b->cap * 2 : 1024;
		while (nc < b->len + n)
			nc *= 2;
		u8 *nd = realloc(b->data, nc);
		if (!nd)
			return -ENOMEM;
		b->data = nd;
		b->cap = nc;
	}
	memcpy(b->data + b->len, src, n);
	b->len += n;
	return 0;
}

static int pax_add_record(struct pax_buf *b, const char *key, const u8 *val, size_t vlen)
{
	/* Format: "<len> <key>=<val>\n" where <len> includes itself. */
	size_t klen = strlen(key);
	size_t base = 1 + klen + 1 + vlen + 1; /* ' ' + key + '=' + val + '\n' */
	size_t digits = 1;
	while (1) {
		size_t total = digits + base;
		size_t actual_digits = 0;
		for (size_t t = total; t > 0; t /= 10)
			actual_digits++;
		if (actual_digits == digits)
			break;
		digits = actual_digits;
	}
	char hdr[32];
	int n = snprintf(hdr, sizeof(hdr), "%zu ", digits + base);
	if (pax_append(b, hdr, (size_t)n))
		return -ENOMEM;
	if (pax_append(b, key, klen))
		return -ENOMEM;
	if (pax_append(b, "=", 1))
		return -ENOMEM;
	if (vlen > 0 && pax_append(b, val, vlen))
		return -ENOMEM;
	return pax_append(b, "\n", 1);
}

static int pax_add_str(struct pax_buf *b, const char *key, const char *val)
{
	return pax_add_record(b, key, (const u8 *)val, strlen(val));
}

static void write_octal(char *dst, size_t width, u64 val)
{
	memset(dst, '0', width - 1);
	dst[width - 1] = '\0';
	for (size_t i = width - 1; i > 0; i--) {
		dst[i - 1] = (char)('0' + (val & 7));
		val >>= 3;
	}
}

static int write_ustar_header(int fd, const char *name, char typeflag,
			      u32 mode, u32 uid, u32 gid, u64 size, u64 mtime,
			      const char *linkname, u32 devmaj, u32 devmin)
{
	u8 blk[512];
	memset(blk, 0, sizeof(blk));

	/* Truncate name/linkname in USTAR header; full values go in PAX header. */
	strncpy((char *)blk + 0, name, 100);
	write_octal((char *)blk + 100, 8, mode & 07777);
	write_octal((char *)blk + 108, 8, uid > 07777777 ? 0 : uid);
	write_octal((char *)blk + 116, 8, gid > 07777777 ? 0 : gid);
	write_octal((char *)blk + 124, 12, size > 077777777777ULL ? 0 : size);
	write_octal((char *)blk + 136, 12, mtime > 077777777777ULL ? 0 : mtime);
	memset(blk + 148, ' ', 8);
	blk[156] = (u8)typeflag;
	if (linkname)
		strncpy((char *)blk + 157, linkname, 100);
	memcpy(blk + 257, "ustar", 6);
	memcpy(blk + 263, "00", 2);
	write_octal((char *)blk + 329, 8, devmaj);
	write_octal((char *)blk + 337, 8, devmin);

	unsigned int sum = 0;
	for (int i = 0; i < 512; i++)
		sum += blk[i];
	snprintf((char *)blk + 148, 8, "%06o", sum);
	blk[154] = '\0';
	blk[155] = ' ';

	return write_all(fd, blk, 512);
}

static int pad_tar_512(int fd, u64 size)
{
	u64 rem = size % 512;
	if (!rem)
		return 0;
	static const u8 zeros[512];
	return write_all(fd, zeros, (size_t)(512 - rem));
}

/* ---------- Walk context ---------- */
enum run_mode {
	MODE_MANIFEST,
	MODE_TO_PAX,
};

struct walk_ctx {
	enum run_mode mode;
	FILE *json_out;
	bool json_first;
	int tar_fd;
	char pathbuf[PATH_MAX];
	size_t pathlen;
};

static struct walk_ctx g_walk;

static int walk_inode(erofs_nid_t nid);

static int walk_dirent_cb(struct erofs_dir_context *dctx)
{
	if (dctx->dot_dotdot)
		return 0;

	size_t prev = g_walk.pathlen;
	if (prev + dctx->de_namelen + 2 >= sizeof(g_walk.pathbuf))
		return -ENAMETOOLONG;

	if (prev == 0 || g_walk.pathbuf[prev - 1] != '/')
		g_walk.pathbuf[g_walk.pathlen++] = '/';
	memcpy(g_walk.pathbuf + g_walk.pathlen, dctx->dname, dctx->de_namelen);
	g_walk.pathlen += dctx->de_namelen;
	g_walk.pathbuf[g_walk.pathlen] = '\0';

	int ret = walk_inode(dctx->de_nid);
	g_walk.pathlen = prev;
	g_walk.pathbuf[prev] = '\0';
	return ret;
}

static int emit_manifest_entry(struct erofs_inode *inode, const char *path)
{
	struct xattr_item *xattrs = NULL;
	size_t xcnt = 0;
	int ret = collect_xattrs(inode, &xattrs, &xcnt);
	if (ret)
		return ret;

	const char *type_str = "other";
	u8 sha[32];
	bool has_sha = false;
	u8 *symlink_buf = NULL;
	const char *hl_first = NULL;

	switch (inode->i_mode & S_IFMT) {
	case S_IFDIR: type_str = "dir"; break;
	case S_IFREG: type_str = "reg"; break;
	case S_IFLNK: type_str = "lnk"; break;
	case S_IFCHR: type_str = "chr"; break;
	case S_IFBLK: type_str = "blk"; break;
	case S_IFIFO: type_str = "fifo"; break;
	case S_IFSOCK: type_str = "sock"; break;
	}

	if (S_ISREG(inode->i_mode)) {
		if (inode->i_nlink > 1) {
			hl_first = hl_find(inode->nid);
			if (!hl_first)
				hl_insert(inode->nid, path);
		}
		EVP_MD_CTX *md = EVP_MD_CTX_new();
		if (!md || EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1) {
			EVP_MD_CTX_free(md);
			free_xattrs(xattrs, xcnt);
			return -ENOMEM;
		}
		ret = read_inode_data(inode, -1, md, NULL);
		if (ret) {
			EVP_MD_CTX_free(md);
			free_xattrs(xattrs, xcnt);
			return ret;
		}
		unsigned int sha_len = 0;
		EVP_DigestFinal_ex(md, sha, &sha_len);
		EVP_MD_CTX_free(md);
		has_sha = true;
	} else if (S_ISLNK(inode->i_mode)) {
		ret = read_inode_data(inode, -1, NULL, &symlink_buf);
		if (ret) {
			free_xattrs(xattrs, xcnt);
			return ret;
		}
	}

	FILE *f = g_walk.json_out;
	if (!g_walk.json_first)
		fputs(",\n", f);
	g_walk.json_first = false;

	fputs("    {", f);
	fputs("\"path\":", f); fprint_json_str(f, path);
	fprintf(f, ",\"nid\":%" PRIu64, (u64)inode->nid);
	fputs(",\"type\":", f); fprint_json_str(f, type_str);
	fprintf(f, ",\"mode\":%u,\"uid\":%u,\"gid\":%u",
		(unsigned)(inode->i_mode & 07777), inode->i_uid, inode->i_gid);
	fprintf(f, ",\"mtime\":%" PRIu64 ",\"mtime_nsec\":%u",
		(u64)inode->i_mtime, inode->i_mtime_nsec);
	fprintf(f, ",\"nlink\":%u,\"size\":%" PRIu64,
		inode->i_nlink, (u64)inode->i_size);
	if (S_ISCHR(inode->i_mode) || S_ISBLK(inode->i_mode)) {
		fprintf(f, ",\"rdev_major\":%u,\"rdev_minor\":%u",
			major(inode->u.i_rdev), minor(inode->u.i_rdev));
	}
	if (has_sha) {
		fputs(",\"sha256\":", f);
		fprint_hex(f, sha, 32);
	}
	if (symlink_buf) {
		fputs(",\"symlink\":", f);
		fprint_json_str(f, (const char *)symlink_buf);
	}
	if (hl_first) {
		fputs(",\"hardlink_of\":", f);
		fprint_json_str(f, hl_first);
	}
	fputs(",\"xattrs\":[", f);
	for (size_t i = 0; i < xcnt; i++) {
		if (i > 0)
			fputc(',', f);
		fputc('[', f);
		fprint_json_str(f, xattrs[i].name);
		fputc(',', f);
		fprint_hex(f, xattrs[i].val, xattrs[i].len);
		fputc(']', f);
	}
	fputs("]}", f);

	free(symlink_buf);
	free_xattrs(xattrs, xcnt);
	return 0;
}

static int emit_pax_entry(struct erofs_inode *inode, const char *abs_path)
{
	/* Relative tar path: root "/" becomes ".", "/foo/bar" becomes "foo/bar". */
	const char *rel = (strcmp(abs_path, "/") == 0) ? "." : abs_path + 1;

	struct xattr_item *xattrs = NULL;
	size_t xcnt = 0;
	int ret = collect_xattrs(inode, &xattrs, &xcnt);
	if (ret)
		return ret;

	struct pax_buf pb = {0};
	char tmp[64];
	u8 *symlink_buf = NULL;
	char typeflag = '0';
	u64 payload_size = 0;
	const char *linkname = NULL;
	u32 devmaj = 0, devmin = 0;

	const char *hl_first = NULL;
	if (!S_ISDIR(inode->i_mode) && inode->i_nlink > 1) {
		hl_first = hl_find(inode->nid);
		if (!hl_first)
			hl_insert(inode->nid, rel);
	}

	if (hl_first) {
		typeflag = '1';
		linkname = hl_first;
		payload_size = 0;
	} else {
		switch (inode->i_mode & S_IFMT) {
		case S_IFDIR:
			typeflag = '5';
			payload_size = 0;
			break;
		case S_IFREG:
			typeflag = '0';
			payload_size = inode->i_size;
			break;
		case S_IFLNK:
			typeflag = '2';
			ret = read_inode_data(inode, -1, NULL, &symlink_buf);
			if (ret)
				goto out;
			linkname = (const char *)symlink_buf;
			payload_size = 0;
			break;
		case S_IFCHR:
			typeflag = '3';
			devmaj = major(inode->u.i_rdev);
			devmin = minor(inode->u.i_rdev);
			break;
		case S_IFBLK:
			typeflag = '4';
			devmaj = major(inode->u.i_rdev);
			devmin = minor(inode->u.i_rdev);
			break;
		case S_IFIFO:
			typeflag = '6';
			break;
		default:
			/* Skip sockets (tar cannot store them). */
			goto out;
		}
	}

	/* Build PAX extended header with exact path, linkpath, uid, gid, mtime, size, and ALL xattrs. */
	if (pax_add_str(&pb, "path", rel)) { ret = -ENOMEM; goto out; }
	if (linkname && pax_add_str(&pb, "linkpath", linkname)) { ret = -ENOMEM; goto out; }
	snprintf(tmp, sizeof(tmp), "%u", inode->i_uid);
	if (pax_add_str(&pb, "uid", tmp)) { ret = -ENOMEM; goto out; }
	snprintf(tmp, sizeof(tmp), "%u", inode->i_gid);
	if (pax_add_str(&pb, "gid", tmp)) { ret = -ENOMEM; goto out; }
	if (inode->i_mtime_nsec)
		snprintf(tmp, sizeof(tmp), "%" PRIu64 ".%09u", (u64)inode->i_mtime, inode->i_mtime_nsec);
	else
		snprintf(tmp, sizeof(tmp), "%" PRIu64, (u64)inode->i_mtime);
	if (pax_add_str(&pb, "mtime", tmp)) { ret = -ENOMEM; goto out; }
	if (payload_size > 077777777777ULL) {
		snprintf(tmp, sizeof(tmp), "%" PRIu64, payload_size);
		if (pax_add_str(&pb, "size", tmp)) { ret = -ENOMEM; goto out; }
	}
	for (size_t i = 0; i < xcnt; i++) {
		char xkey[512];
		snprintf(xkey, sizeof(xkey), "SCHILY.xattr.%s", xattrs[i].name);
		if (pax_add_record(&pb, xkey, xattrs[i].val, xattrs[i].len)) {
			ret = -ENOMEM;
			goto out;
		}
	}

	/* Emit PAX header record ('x'). */
	ret = write_ustar_header(g_walk.tar_fd, "PaxHeaders", 'x', 0644, 0, 0,
				 pb.len, inode->i_mtime, NULL, 0, 0);
	if (ret)
		goto out;
	ret = write_all(g_walk.tar_fd, pb.data, pb.len);
	if (ret)
		goto out;
	ret = pad_tar_512(g_walk.tar_fd, pb.len);
	if (ret)
		goto out;

	/* Emit entry header. */
	ret = write_ustar_header(g_walk.tar_fd, rel, typeflag, inode->i_mode,
				 inode->i_uid, inode->i_gid, payload_size,
				 inode->i_mtime, linkname, devmaj, devmin);
	if (ret)
		goto out;

	if (typeflag == '0' && payload_size > 0) {
		ret = read_inode_data(inode, g_walk.tar_fd, NULL, NULL);
		if (ret)
			goto out;
		ret = pad_tar_512(g_walk.tar_fd, payload_size);
		if (ret)
			goto out;
	}

out:
	free(pb.data);
	free(symlink_buf);
	free_xattrs(xattrs, xcnt);
	return ret;
}

static int walk_inode(erofs_nid_t nid)
{
	struct erofs_inode inode = { .sbi = &g_sbi, .nid = nid };
	int ret = erofs_read_inode_from_disk(&inode);
	if (ret)
		return ret;

	const char *path = g_walk.pathlen ? g_walk.pathbuf : "/";
	if (g_walk.mode == MODE_MANIFEST)
		ret = emit_manifest_entry(&inode, path);
	else
		ret = emit_pax_entry(&inode, path);
	if (ret)
		return ret;

	if (S_ISDIR(inode.i_mode)) {
		struct erofs_dir_context dctx = {
			.dir = &inode,
			.cb = walk_dirent_cb,
		};
		ret = erofs_iterate_dir(&dctx, false);
	}
	return ret;
}

static int open_erofs(const char *img_path)
{
	erofs_init_configure();
	cfg.c_dbg_lvl = -1;
	int err = erofs_dev_open(&g_sbi, img_path, O_RDONLY);
	if (err)
		return err;
	err = erofs_read_superblock(&g_sbi);
	if (err) {
		erofs_dev_close(&g_sbi);
		return err;
	}
	if (erofs_sb_has_fragments(&g_sbi) && g_sbi.packed_nid > 0) {
		err = erofs_packedfile_init(&g_sbi, false);
		if (err) {
			erofs_put_super(&g_sbi);
			erofs_dev_close(&g_sbi);
			return err;
		}
	}
	return 0;
}

static void close_erofs(void)
{
	erofs_put_super(&g_sbi);
	erofs_dev_close(&g_sbi);
	erofs_exit_configure();
}

static int cmd_manifest(const char *img_path, const char *out_path)
{
	int err = open_erofs(img_path);
	if (err) {
		fprintf(stderr, "open_erofs failed: %d\n", err);
		return 1;
	}
	FILE *f = fopen(out_path, "wb");
	if (!f) {
		perror("fopen");
		close_erofs();
		return 1;
	}

	char uuid_str[37];
	erofs_uuid_unparse_lower(g_sbi.uuid, uuid_str);

	/* First emit entries into a temporary file so we also know max_pcluster for superblock. */
	FILE *tmp = tmpfile();
	if (!tmp) {
		perror("tmpfile");
		fclose(f);
		close_erofs();
		return 1;
	}

	memset(&g_walk, 0, sizeof(g_walk));
	g_walk.mode = MODE_MANIFEST;
	g_walk.json_out = tmp;
	g_walk.json_first = true;
	g_walk.pathbuf[0] = '/';
	g_walk.pathbuf[1] = '\0';
	g_walk.pathlen = 1;
	g_max_pcluster = 0;

	err = walk_inode(g_sbi.root_nid);
	hl_free_all();

	if (err) {
		fprintf(stderr, "walk_inode failed: %d\n", err);
		fclose(tmp);
		fclose(f);
		close_erofs();
		return 1;
	}

	fprintf(f, "{\n  \"superblock\": {\n");
	fprintf(f, "    \"blksz\": %u,\n", erofs_blksiz(&g_sbi));
	fprintf(f, "    \"feature_compat\": %u,\n", g_sbi.feature_compat);
	fprintf(f, "    \"feature_incompat\": %u,\n", g_sbi.feature_incompat);
	fprintf(f, "    \"build_time\": %" PRIu64 ",\n", (u64)(g_sbi.epoch + g_sbi.build_time));
	fprintf(f, "    \"uuid\": \"%s\",\n", uuid_str);
	fprintf(f, "    \"available_compr_algs\": %u,\n", g_sbi.available_compr_algs);
	fprintf(f, "    \"max_pcluster\": %" PRIu64 "\n", g_max_pcluster);
	fprintf(f, "  },\n  \"entries\": [\n");

	rewind(tmp);
	char buf[8192];
	size_t n;
	while ((n = fread(buf, 1, sizeof(buf), tmp)) > 0)
		fwrite(buf, 1, n, f);
	fprintf(f, "\n  ]\n}\n");

	fclose(tmp);
	fclose(f);
	close_erofs();
	return 0;
}

static int cmd_to_pax(const char *img_path, const char *out_path)
{
	int err = open_erofs(img_path);
	if (err) {
		fprintf(stderr, "open_erofs failed: %d\n", err);
		return 1;
	}
	int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		perror("open");
		close_erofs();
		return 1;
	}

	memset(&g_walk, 0, sizeof(g_walk));
	g_walk.mode = MODE_TO_PAX;
	g_walk.tar_fd = fd;
	g_walk.pathbuf[0] = '/';
	g_walk.pathbuf[1] = '\0';
	g_walk.pathlen = 1;

	err = walk_inode(g_sbi.root_nid);
	hl_free_all();

	if (!err) {
		static const u8 eof_blocks[1024];
		err = write_all(fd, eof_blocks, sizeof(eof_blocks));
	}
	close(fd);
	close_erofs();
	if (err) {
		fprintf(stderr, "to-pax failed: %d\n", err);
		return 1;
	}
	return 0;
}

static int cmd_extract_file(const char *img_path, const char *inner_path, const char *out_path)
{
	int err = open_erofs(img_path);
	if (err) {
		fprintf(stderr, "open_erofs failed: %d\n", err);
		return 1;
	}
	struct erofs_inode inode = { .sbi = &g_sbi };
	err = erofs_ilookup(inner_path, &inode);
	if (err) {
		fprintf(stderr, "erofs_ilookup(%s) failed: %d\n", inner_path, err);
		close_erofs();
		return 2;
	}
	int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		perror("open");
		close_erofs();
		return 1;
	}
	err = read_inode_data(&inode, fd, NULL, NULL);
	close(fd);
	close_erofs();
	if (err) {
		fprintf(stderr, "read_inode_data(%s) failed: %d\n", inner_path, err);
		return 1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (argc == 4 && strcmp(argv[1], "manifest") == 0)
		return cmd_manifest(argv[2], argv[3]);
	if (argc == 4 && strcmp(argv[1], "to-pax") == 0)
		return cmd_to_pax(argv[2], argv[3]);
	if (argc == 5 && strcmp(argv[1], "extract-file") == 0)
		return cmd_extract_file(argv[2], argv[3], argv[4]);

	fprintf(stderr,
		"Usage:\n"
		"  %s manifest <img.raw> <out.json>\n"
		"  %s to-pax <img.raw> <out.tar>\n"
		"  %s extract-file <img.raw> <path_in_img> <out_file>\n",
		argv[0], argv[0], argv[0]);
	return 2;
}
