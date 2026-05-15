/*
 * Written by mark.tinguely@oracle.com
 * A temporary program that does a XFS bulkstat walk of a filesystem
 * (default is the / filesystem). This opens and closes all active inodes
 * and can be used to clean up all leaked unlinked inodes in the filesystem
 * and recover missing space.
 *
 * Exadata likes to reboot by issueing the command:
 *  # echo b > /proc/sysrq-trigger
 * which does not do an orderly shutdown of XFS and leaks unlinked files.
 *
 * The permanent solution is to upgrade to UEK7/u3 version
 * kernel-uek-5.15.0-312.187.5.3.el8uek.x86_64
 *
 * compile: cc xfs-exabyte-iuref.c xfs-exabyte-iuref
 * usage: xfs-exabyte-iuref (mount point optional)
 */
#include <linux/types.h>
#include <bits/types.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

typedef __u16	__bitwise	__le16;
typedef __u32	__bitwise	__le32;
typedef __u64	__bitwise	__le64;
/*
 * Assume our work machines do not have xfsprog-devel package installed.
 * Structures returned from ioctl XFS_IOC_FSBULKSTAT
 */
typedef struct xfs_bstime {
	long		tv_sec;		/* seconds		*/
	short		tv_nsec;	/* and nanoseconds	*/
} xfs_bstime_t;

struct xfs_bstat {
	__u64		bs_ino;		/* inode number			*/
	__u16		bs_mode;	/* type and mode		*/
	__u16		bs_nlink;	/* number of links		*/
	__u32		bs_uid;		/* user id			*/
	__u32		bs_gid;		/* group id			*/
	__u32		bs_rdev;	/* device value			*/
	__s32		bs_blksize;	/* block size			*/
	__s64		bs_size;	/* file size			*/
	xfs_bstime_t	bs_atime;	/* access time			*/
	xfs_bstime_t	bs_mtime;	/* modify time			*/
	xfs_bstime_t	bs_ctime;	/* inode change time		*/
	int64_t		bs_blocks;	/* number of blocks		*/
	__u32		bs_xflags;	/* extended flags		*/
	__s32		bs_extsize;	/* extent size			*/
	__s32		bs_extents;	/* number of extents		*/
	__u32		bs_gen;		/* generation count		*/
	__u16		bs_projid_lo;	/* lower part of project id	*/
#define bs_projid	bs_projid_lo	/* (previously just bs_projid)  */
	__u16		bs_forkoff;	/* inode fork offset in bytes	*/
	__u16		bs_projid_hi;	/* higher part of project id	*/
	int16_t bs_sick;		/* sick inode metadata		*/
	int16_t bs_checked;		/* checked inode metadata	*/
	unsigned char	bs_pad[2];	/* pad space, unused		*/
	__u32		bs_cowextsize;  /* cow extent size		*/
	__u32		bs_dmevmask;	/* DMIG event mask		*/
	__u16		bs_dmstate;	/* DMIG state info		*/
	__u16		bs_aextents;	/* attribute number of extents  */
};

/* New bulkstat structure that reports v5 features and fixes padding issues */
struct xfs_bulkstat {
	int64_t bs_ino;		/* inode number			*/
	int64_t bs_size;	/* file size			*/

	int64_t bs_blocks;	/* number of blocks		*/
	int64_t bs_xflags;	/* extended flags		*/

	int64_t	bs_atime;	/* access time, seconds		*/
	int64_t	bs_mtime;	/* modify time, seconds		*/

	int64_t	bs_ctime;	/* inode change time, seconds	*/
	int64_t	bs_btime;	/* creation time, seconds	*/

	int32_t bs_gen;		/* generation count		*/
	int32_t bs_uid;		/* user id			*/
	int32_t bs_gid;		/* group id			*/
	int32_t bs_projectid;	/* project id			*/

	int32_t bs_atime_nsec;  /* access time, nanoseconds	*/
	int32_t bs_mtime_nsec;  /* modify time, nanoseconds	*/
	int32_t bs_ctime_nsec;  /* inode change time, nanoseconds */
	int32_t bs_btime_nsec;  /* creation time, nanoseconds	*/

	int32_t bs_blksize;	/* block size			*/
	int32_t bs_rdev;	/* device value			*/
	int32_t bs_cowextsize_blks; /* cow extent size hint, blocks */
	int32_t bs_extsize_blks; /* extent size hint, blocks	*/

	int32_t bs_nlink;	/* number of links		*/
	int32_t bs_extents;	/* 32-bit data fork extent counter */
	int32_t bs_aextents;	/* attribute number of extents  */
	int16_t bs_version;	/* structure version		*/
	int16_t bs_forkoff;	/* inode fork offset in bytes	*/

	int16_t bs_sick;	/* sick inode metadata		*/
	int16_t bs_checked;	/* checked inode metadata	*/
	int16_t bs_mode;	/* type and mode		*/
	int16_t bs_pad2;	/* zeroed			*/
	int64_t bs_extents64;	/* 64-bit data fork extent counter */

	int64_t bs_pad[6];	/* zeroed			*/
	};

#define XFS_BULKSTAT_VERSION_V1 (1)
#define XFS_BULKSTAT_VERSION_V5 (5)

/*
 * The user-level BulkStat Request interface structure.
 */
struct xfs_fsop_bulkreq {
	__u64		*lastip;	/* last inode # pointer	*/
	__s32		icount;		/* count of entries in buffer	*/
	void		*ubuffer;	/* user buffer for inode desc. */
	__s32		*ocount;	/* output count pointer	*/
};

#define XFS_IOC_FSBULKSTAT		_IOWR('X', 101, struct xfs_fsop_bulkreq)


int
main(int argc, char **argv)
{
	struct xfs_fsop_bulkreq bulkreq;
	struct xfs_bstat	*t;
	__u64			last = 0;
	char			*fname;
	int			fsfd;
	int			bitems = 1024;
	int			err;
	int			total = 0;
	__s32			count;

	/* optionally specify the filsystem mount point */
	if (argc < 2)
		fname = "/";
	else
		fname = argv[1];

	fsfd = open(fname, O_RDONLY);
	if (fsfd < 0) {
		perror(fname);
		exit(1);
	}

	t = malloc(bitems * sizeof(struct xfs_bstat));


	bulkreq.lastip  = &last;
	bulkreq.icount  = bitems;
	bulkreq.ubuffer = t;
	bulkreq.ocount  = &count;

	/* bulkstat all inodes starting at inode 0 */
	while ((err = ioctl(fsfd, XFS_IOC_FSBULKSTAT, &bulkreq)) == 0) {
		if (count == 0)
			break;
		total += count;
	}

	if (fsfd)
		close(fsfd);

	printf("total inodes on %s found %d err %d\n", fname, total, err);

	return err;
}
