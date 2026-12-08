#define FUSE_USE_VERSION 312

#include <fuse_lowlevel.h>

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

#define ROOT_INO 1
#define FILE_INO 2
#define TEST_FILE "testfile"
#define FILE_CAPACITY (64U * 1024U * 1024U)

struct test_fs {
	char *data;
	pthread_mutex_t lock;
	atomic_ulong requests;
	atomic_ulong uring_requests;
};

static void note_request(fuse_req_t req, const char *operation)
{
	struct test_fs *fs = fuse_req_userdata(req);
	unsigned long request_number = atomic_fetch_add(&fs->requests, 1) + 1;
	bool is_uring = fuse_req_is_uring(req);

	if (is_uring)
		atomic_fetch_add(&fs->uring_requests, 1);
	if (request_number <= 20)
		fprintf(stderr, "%s: request=%lu over_io_uring=%s\n", operation,
			request_number, is_uring ? "yes" : "no");
}

static void fill_stat(fuse_ino_t ino, struct stat *stbuf)
{
	memset(stbuf, 0, sizeof(*stbuf));
	stbuf->st_ino = ino;
	stbuf->st_uid = getuid();
	stbuf->st_gid = getgid();
	stbuf->st_blksize = 4096;

	if (ino == ROOT_INO) {
		stbuf->st_mode = S_IFDIR | 0755;
		stbuf->st_nlink = 2;
	} else {
		stbuf->st_mode = S_IFREG | 0644;
		stbuf->st_nlink = 1;
		stbuf->st_size = FILE_CAPACITY;
		stbuf->st_blocks = FILE_CAPACITY / 512;
	}
}

static void test_init(void *userdata, struct fuse_conn_info *conn)
{
	(void)userdata;
	fprintf(stderr, "init: kernel capable=0x%llx want=0x%llx io_uring_capable=%s\n",
		(unsigned long long)conn->capable, (unsigned long long)conn->want,
		(conn->capable & FUSE_CAP_OVER_IO_URING) ? "yes" : "no");
}

static void test_destroy(void *userdata)
{
	struct test_fs *fs = userdata;

	fprintf(stderr, "summary: requests=%lu over_io_uring=%lu\n",
		atomic_load(&fs->requests), atomic_load(&fs->uring_requests));
	pthread_mutex_destroy(&fs->lock);
	free(fs->data);
	free(fs);
}

static void test_lookup(fuse_req_t req, fuse_ino_t parent, const char *name)
{
	struct fuse_entry_param entry = {0};

	note_request(req, "lookup");
	if (parent != ROOT_INO || strcmp(name, TEST_FILE) != 0) {
		fuse_reply_err(req, ENOENT);
		return;
	}

	entry.ino = FILE_INO;
	entry.attr_timeout = 1.0;
	entry.entry_timeout = 1.0;
	fill_stat(FILE_INO, &entry.attr);
	fuse_reply_entry(req, &entry);
}

static void test_getattr(fuse_req_t req, fuse_ino_t ino,
			 const struct fuse_file_info *fi)
{
	struct stat stbuf;

	(void)fi;
	note_request(req, "getattr");
	if (ino != ROOT_INO && ino != FILE_INO) {
		fuse_reply_err(req, ENOENT);
		return;
	}

	fill_stat(ino, &stbuf);
	fuse_reply_attr(req, &stbuf, 1.0);
}

static void test_readdir(fuse_req_t req, fuse_ino_t ino, size_t size,
			 off_t off, struct fuse_file_info *fi)
{
	char *buffer;
	struct stat stbuf;
	size_t used = 0;

	(void)fi;
	note_request(req, "readdir");
	if (ino != ROOT_INO) {
		fuse_reply_err(req, ENOTDIR);
		return;
	}

	buffer = calloc(1, size);
	if (buffer == NULL) {
		fuse_reply_err(req, ENOMEM);
		return;
	}
	if (off == 0) {
		fill_stat(ROOT_INO, &stbuf);
		used += fuse_add_direntry(req, buffer + used, size - used, ".", &stbuf, 1);
		used += fuse_add_direntry(req, buffer + used, size - used, "..", &stbuf, 2);
		fill_stat(FILE_INO, &stbuf);
		used += fuse_add_direntry(req, buffer + used, size - used, TEST_FILE, &stbuf, 3);
	}
	fuse_reply_buf(req, buffer, used);
	free(buffer);
}

static void test_open(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi)
{
	note_request(req, "open");
	if (ino != FILE_INO) {
		fuse_reply_err(req, EISDIR);
		return;
	}
	fi->direct_io = 0;
	fuse_reply_open(req, fi);
}

static void test_read(fuse_req_t req, fuse_ino_t ino, size_t size, off_t off,
		      struct fuse_file_info *fi)
{
	struct test_fs *fs = fuse_req_userdata(req);

	(void)fi;
	note_request(req, "read");
	if (ino != FILE_INO || off < 0 || (uint64_t)off >= FILE_CAPACITY) {
		fuse_reply_buf(req, NULL, 0);
		return;
	}
	if (size > FILE_CAPACITY - (size_t)off)
		size = FILE_CAPACITY - (size_t)off;

	pthread_mutex_lock(&fs->lock);
	fuse_reply_buf(req, fs->data + off, size);
	pthread_mutex_unlock(&fs->lock);
}

static void test_write(fuse_req_t req, fuse_ino_t ino, const char *buffer,
		       size_t size, off_t off, struct fuse_file_info *fi)
{
	struct test_fs *fs = fuse_req_userdata(req);

	(void)fi;
	note_request(req, "write");
	if (ino != FILE_INO || off < 0 || (uint64_t)off >= FILE_CAPACITY) {
		fuse_reply_err(req, ENOSPC);
		return;
	}
	if (size > FILE_CAPACITY - (size_t)off)
		size = FILE_CAPACITY - (size_t)off;

	pthread_mutex_lock(&fs->lock);
	memcpy(fs->data + off, buffer, size);
	pthread_mutex_unlock(&fs->lock);
	fuse_reply_write(req, size);
}

static void test_release(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi)
{
	(void)ino;
	(void)fi;
	note_request(req, "release");
	fuse_reply_err(req, 0);
}

static const struct fuse_lowlevel_ops test_ops = {
	.init = test_init,
	.destroy = test_destroy,
	.lookup = test_lookup,
	.getattr = test_getattr,
	.readdir = test_readdir,
	.open = test_open,
	.read = test_read,
	.write = test_write,
	.release = test_release,
};

int main(int argc, char *argv[])
{
	struct fuse_args args = FUSE_ARGS_INIT(argc, argv);
	struct fuse_cmdline_opts opts = {0};
	struct fuse_session *session;
	struct test_fs *fs;
	int result;

	fs = calloc(1, sizeof(*fs));
	if (fs == NULL)
		return EXIT_FAILURE;
	fs->data = calloc(1, FILE_CAPACITY);
	if (fs->data == NULL) {
		free(fs);
		return EXIT_FAILURE;
	}
	pthread_mutex_init(&fs->lock, NULL);

	if (fuse_parse_cmdline(&args, &opts) != 0 || opts.mountpoint == NULL) {
		fprintf(stderr, "usage: %s [-f] -o io_uring <mountpoint>\n", argv[0]);
		result = EXIT_FAILURE;
		goto out_free_fs;
	}
	session = fuse_session_new(&args, &test_ops, sizeof(test_ops), fs);
	if (session == NULL) {
		result = EXIT_FAILURE;
		goto out_free_opts;
	}
	if (fuse_session_mount(session, opts.mountpoint) != 0) {
		result = EXIT_FAILURE;
		goto out_destroy_session;
	}
	if (fuse_daemonize(opts.foreground) != 0) {
		result = EXIT_FAILURE;
		goto out_unmount;
	}
	if (fuse_set_signal_handlers(session) != 0) {
		result = EXIT_FAILURE;
		goto out_unmount;
	}

	result = fuse_session_loop(session);
	fuse_remove_signal_handlers(session);

out_unmount:
	fuse_session_unmount(session);
out_destroy_session:
	fuse_session_destroy(session);
out_free_opts:
	free(opts.mountpoint);
	fuse_opt_free_args(&args);
	return result == 0 ? EXIT_SUCCESS : EXIT_FAILURE;

out_free_fs:
	free(opts.mountpoint);
	fuse_opt_free_args(&args);
	pthread_mutex_destroy(&fs->lock);
	free(fs->data);
	free(fs);
	return result;
}
