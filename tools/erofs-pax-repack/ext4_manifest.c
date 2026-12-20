// SPDX-License-Identifier: GPL-2.0+ OR Apache-2.0
/*
 * ext4_manifest.c — Userspace ext2/ext4 manifest walker & single-file extractor
 * linked against libext2fs + OpenSSL. Emits the exact same JSON schema as
 * erofs-pax-repack so verify-tree-diff works identically on ext4 and EROFS.
 *
 * Subcommands:
 *   ext4-manifest manifest     <image.raw> <out.json>
 *   ext4-manifest extract-file <image.raw> <path_in_img> <out_file>
 */

#define _GNU_SOURCE
#include <errno.h>
#include <ext2fs/ext2fs.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <openssl/evp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <uuid/uuid.h>

struct hl_node {
	ext2_ino_t ino;
	char *path;
	struct hl_node *next;
};
#define HL_BUCKETS 4096
static struct hl_node *hl_tab[HL_BUCKETS];

static const char *hl_find(ext2_ino_t ino)
{
	for (struct hl_node *p = hl_tab[ino % HL_BUCKETS]; p; p = p->next)
		if (p->ino == ino)
			return p->path;
	return NULL;
}

static void hl_insert(ext2_ino_t ino, const char *path)
{
	struct hl_node *n = malloc(sizeof(*n));
	if (!n) return;
	n->ino = ino;
	n->path = strdup(path);
	n->next = hl_tab[ino % HL_BUCKETS];
	hl_tab[ino % HL_BUCKETS] = n;
}

struct xa_item {
	char *name;
	unsigned char *val;
	size_t len;
};

struct xa_list {
	struct xa_item *items;
	size_t count;
	size_t cap;
};

static int cmp_xa(const void *a, const void *b)
{
	return strcmp(((const struct xa_item *)a)->name, ((const struct xa_item *)b)->name);
}

static int xa_cb(char *name, char *value, size_t value_len, void *data)
{
	struct xa_list *xl = data;
	if (xl->count == xl->cap) {
		xl->cap = xl->cap ? xl->cap * 2 : 8;
		xl->items = realloc(xl->items, xl->cap * sizeof(*xl->items));
	}
	xl->items[xl->count].name = strdup(name);
	xl->items[xl->count].val = value_len ? malloc(value_len) : NULL;
	if (value_len)
		memcpy(xl->items[xl->count].val, value, value_len);
	xl->items[xl->count].len = value_len;
	xl->count++;
	return 0;
}

static void fprint_json_str(FILE *f, const char *s)
{
	fputc('"', f);
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		switch (*p) {
		case '"':  fputs("\\\"", f); break;
		case '\\': fputs("\\\\", f); break;
		case '\n': fputs("\\n", f); break;
		case '\r': fputs("\\r", f); break;
		case '\t': fputs("\\t", f); break;
		default:
			if (*p < 0x20) fprintf(f, "\\u%04x", *p);
			else fputc(*p, f);
		}
	}
	fputc('"', f);
}

static void fprint_hex(FILE *f, const unsigned char *b, size_t len)
{
	static const char hex[] = "0123456789abcdef";
	fputc('"', f);
	for (size_t i = 0; i < len; i++) {
		fputc(hex[b[i] >> 4], f);
		fputc(hex[b[i] & 0xf], f);
	}
	fputc('"', f);
}

static ext2_filsys g_fs;
static FILE *g_out;
static bool g_first = true;

static int hash_or_extract_file(ext2_ino_t ino, uint64_t size, int outfd, unsigned char sha_out[32])
{
	ext2_file_t efile;
	errcode_t rc = ext2fs_file_open(g_fs, ino, 0, &efile);
	if (rc) return -1;

	EVP_MD_CTX *md = NULL;
	if (sha_out) {
		md = EVP_MD_CTX_new();
		EVP_DigestInit_ex(md, EVP_sha256(), NULL);
	}

	unsigned char buf[65536];
	uint64_t rem = size;
	while (rem > 0) {
		unsigned int want = rem > sizeof(buf) ? (unsigned int)sizeof(buf) : (unsigned int)rem;
		unsigned int got = 0;
		rc = ext2fs_file_read(efile, buf, want, &got);
		if (rc || got == 0) {
			if (md) EVP_MD_CTX_free(md);
			ext2fs_file_close(efile);
			return -1;
		}
		if (md) EVP_DigestUpdate(md, buf, got);
		if (outfd >= 0) {
			size_t off = 0;
			while (off < got) {
				ssize_t w = write(outfd, buf + off, got - off);
				if (w <= 0) {
					if (md) EVP_MD_CTX_free(md);
					ext2fs_file_close(efile);
					return -1;
				}
				off += (size_t)w;
			}
		}
		rem -= got;
	}
	if (md) {
		unsigned int slen = 0;
		EVP_DigestFinal_ex(md, sha_out, &slen);
		EVP_MD_CTX_free(md);
	}
	ext2fs_file_close(efile);
	return 0;
}

static int walk_inode(ext2_ino_t ino, const char *path);

struct dir_walk_ctx {
	const char *parent_path;
	int err;
};

static int dir_cb(struct ext2_dir_entry *de, int offset, int blocksize, char *buf, void *priv)
{
	(void)offset; (void)blocksize; (void)buf;
	struct dir_walk_ctx *ctx = priv;
	int nlen = ext2fs_dirent_name_len(de);
	if (de->inode == 0) return 0;
	if ((nlen == 1 && de->name[0] == '.') ||
	    (nlen == 2 && de->name[0] == '.' && de->name[1] == '.'))
		return 0;

	char child[PATH_MAX];
	if (strcmp(ctx->parent_path, "/") == 0)
		snprintf(child, sizeof(child), "/%.*s", nlen, de->name);
	else
		snprintf(child, sizeof(child), "%s/%.*s", ctx->parent_path, nlen, de->name);

	if (walk_inode(de->inode, child) != 0) {
		ctx->err = 1;
		return DIRENT_ABORT;
	}
	return 0;
}

static int walk_inode(ext2_ino_t ino, const char *path)
{
	struct ext2_inode_large inode;
	memset(&inode, 0, sizeof(inode));
	if (ext2fs_read_inode_full(g_fs, ino, (struct ext2_inode *)&inode, sizeof(inode)))
		return -1;

	const char *type_str = "other";
	switch (inode.i_mode & S_IFMT) {
	case S_IFDIR: type_str = "dir"; break;
	case S_IFREG: type_str = "reg"; break;
	case S_IFLNK: type_str = "lnk"; break;
	case S_IFCHR: type_str = "chr"; break;
	case S_IFBLK: type_str = "blk"; break;
	case S_IFIFO: type_str = "fifo"; break;
	case S_IFSOCK: type_str = "sock"; break;
	}

	uint64_t size = EXT2_I_SIZE((struct ext2_inode *)&inode);
	uint32_t uid = inode.i_uid | ((uint32_t)inode.osd2.linux2.l_i_uid_high << 16);
	uint32_t gid = inode.i_gid | ((uint32_t)inode.osd2.linux2.l_i_gid_high << 16);
	uint64_t mtime = inode.i_mtime;
	uint32_t mtime_nsec = 0;
	if (EXT2_INODE_SIZE(g_fs->super) > EXT2_GOOD_OLD_INODE_SIZE &&
	    inode.i_extra_isize >= offsetof(struct ext2_inode_large, i_mtime_extra) + sizeof(inode.i_mtime_extra) - EXT2_GOOD_OLD_INODE_SIZE) {
		mtime |= ((uint64_t)(inode.i_mtime_extra & 0x3)) << 32;
		mtime_nsec = inode.i_mtime_extra >> 2;
	}

	unsigned char sha[32];
	bool has_sha = false;
	char *symlink_target = NULL;
	const char *hl_first = NULL;

	if (S_ISREG(inode.i_mode)) {
		if (inode.i_links_count > 1) {
			hl_first = hl_find(ino);
			if (!hl_first) hl_insert(ino, path);
		}
		if (hash_or_extract_file(ino, size, -1, sha) != 0)
			return -1;
		has_sha = true;
	} else if (S_ISLNK(inode.i_mode)) {
		symlink_target = calloc(1, size + 1);
		if (ext2fs_is_fast_symlink((struct ext2_inode *)&inode)) {
			memcpy(symlink_target, inode.i_block, size);
		} else {
			ext2_file_t efile;
			if (ext2fs_file_open(g_fs, ino, 0, &efile) == 0) {
				unsigned int got = 0;
				ext2fs_file_read(efile, symlink_target, (unsigned int)size, &got);
				ext2fs_file_close(efile);
			}
		}
	}

	struct xa_list xl = {0};
	struct ext2_xattr_handle *xh = NULL;
	if (ext2fs_xattrs_open(g_fs, ino, &xh) == 0) {
		if (ext2fs_xattrs_read(xh) == 0)
			ext2fs_xattrs_iterate(xh, xa_cb, &xl);
		ext2fs_xattrs_close(&xh);
	}
	if (xl.count > 1)
		qsort(xl.items, xl.count, sizeof(*xl.items), cmp_xa);

	if (!g_first) fputs(",\n", g_out);
	g_first = false;

	fputs("    {\"path\":", g_out); fprint_json_str(g_out, path);
	fprintf(g_out, ",\"nid\":%u,\"type\":", (unsigned)ino);
	fprint_json_str(g_out, type_str);
	fprintf(g_out, ",\"mode\":%u,\"uid\":%u,\"gid\":%u,\"mtime\":%" PRIu64 ",\"mtime_nsec\":%u,\"nlink\":%u,\"size\":%" PRIu64,
		(unsigned)(inode.i_mode & 07777), uid, gid, mtime, mtime_nsec,
		(unsigned)inode.i_links_count, size);
	if (has_sha) { fputs(",\"sha256\":", g_out); fprint_hex(g_out, sha, 32); }
	if (symlink_target) { fputs(",\"symlink\":", g_out); fprint_json_str(g_out, symlink_target); }
	if (hl_first) { fputs(",\"hardlink_of\":", g_out); fprint_json_str(g_out, hl_first); }
	fputs(",\"xattrs\":[", g_out);
	for (size_t i = 0; i < xl.count; i++) {
		if (i > 0) fputc(',', g_out);
		fputc('[', g_out);
		fprint_json_str(g_out, xl.items[i].name);
		fputc(',', g_out);
		fprint_hex(g_out, xl.items[i].val, xl.items[i].len);
		fputc(']', g_out);
		free(xl.items[i].name);
		free(xl.items[i].val);
	}
	free(xl.items);
	free(symlink_target);
	fputs("]}", g_out);

	if (S_ISDIR(inode.i_mode)) {
		struct dir_walk_ctx dctx = { .parent_path = path, .err = 0 };
		if (ext2fs_dir_iterate(g_fs, ino, 0, NULL, dir_cb, &dctx) != 0 || dctx.err)
			return -1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (argc == 4 && strcmp(argv[1], "manifest") == 0) {
		if (ext2fs_open(argv[2], 0, 0, 0, unix_io_manager, &g_fs)) {
			fprintf(stderr, "ext2fs_open failed: %s\n", argv[2]);
			return 1;
		}
		g_out = fopen(argv[3], "wb");
		if (!g_out) { perror("fopen"); ext2fs_close(g_fs); return 1; }

		char uuid_str[37];
		uuid_unparse_lower(g_fs->super->s_uuid, uuid_str);
		fprintf(g_out, "{\n  \"superblock\": {\n");
		fprintf(g_out, "    \"fs_type\": \"ext4\",\n");
		fprintf(g_out, "    \"blksz\": %u,\n", g_fs->blocksize);
		fprintf(g_out, "    \"feature_compat\": %u,\n", g_fs->super->s_feature_compat);
		fprintf(g_out, "    \"feature_incompat\": %u,\n", g_fs->super->s_feature_incompat);
		fprintf(g_out, "    \"feature_ro_compat\": %u,\n", g_fs->super->s_feature_ro_compat);
		fprintf(g_out, "    \"build_time\": %u,\n", g_fs->super->s_mkfs_time ? g_fs->super->s_mkfs_time : g_fs->super->s_wtime);
		fprintf(g_out, "    \"uuid\": \"%s\"\n", uuid_str);
		fprintf(g_out, "  },\n  \"entries\": [\n");

		int ret = walk_inode(EXT2_ROOT_INO, "/");
		fprintf(g_out, "\n  ]\n}\n");
		fclose(g_out);
		ext2fs_close(g_fs);
		return ret ? 1 : 0;
	}

	if (argc == 5 && strcmp(argv[1], "extract-file") == 0) {
		if (ext2fs_open(argv[2], 0, 0, 0, unix_io_manager, &g_fs)) {
			fprintf(stderr, "ext2fs_open failed: %s\n", argv[2]);
			return 1;
		}
		ext2_ino_t ino = 0;
		if (ext2fs_namei(g_fs, EXT2_ROOT_INO, EXT2_ROOT_INO, argv[3], &ino)) {
			ext2fs_close(g_fs);
			return 2;
		}
		struct ext2_inode inode;
		if (ext2fs_read_inode(g_fs, ino, &inode)) {
			ext2fs_close(g_fs);
			return 1;
		}
		int fd = open(argv[4], O_WRONLY | O_CREAT | O_TRUNC, 0644);
		if (fd < 0) { perror("open"); ext2fs_close(g_fs); return 1; }
		int ret = hash_or_extract_file(ino, EXT2_I_SIZE(&inode), fd, NULL);
		close(fd);
		ext2fs_close(g_fs);
		return ret ? 1 : 0;
	}

	fprintf(stderr, "Usage: %s manifest <img.raw> <out.json> | extract-file <img.raw> <path> <out>\n", argv[0]);
	return 2;
}
