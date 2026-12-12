/* xset: apply the contents of BLOBFILE as the security.ima xattr onto FILE.
 *
 * cpio initramfs archives cannot preserve extended attributes, so the IMA
 * appraisal blobs (imasig) are shipped as regular files and re-applied to the
 * rootfs at boot, before the IMA enforcement policy is loaded.  This helper
 * reads a raw blob and writes it with setxattr(2), then verifies it stuck with
 * getxattr(2).  It is statically linked and has no dependencies beyond libc.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc != 3) {
		fprintf(stderr, "usage: %s FILE BLOBFILE\n", argv[0]);
		return 2;
	}
	const char *path = argv[1];
	const char *blobfile = argv[2];

	int fd = open(blobfile, O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "xset: open blob %s: %s\n", blobfile, strerror(errno));
		return 1;
	}
	struct stat st;
	if (fstat(fd, &st) < 0) {
		fprintf(stderr, "xset: fstat blob: %s\n", strerror(errno));
		close(fd);
		return 1;
	}
	size_t len = (size_t)st.st_size;
	if (len == 0 || len > 65536) {
		fprintf(stderr, "xset: bad blob size %zu\n", len);
		close(fd);
		return 1;
	}
	unsigned char *buf = malloc(len);
	if (!buf) {
		fprintf(stderr, "xset: oom\n");
		close(fd);
		return 1;
	}
	size_t off = 0;
	while (off < len) {
		ssize_t n = read(fd, buf + off, len - off);
		if (n <= 0) {
			fprintf(stderr, "xset: short read\n");
			free(buf);
			close(fd);
			return 1;
		}
		off += (size_t)n;
	}
	close(fd);

	if (setxattr(path, "security.ima", buf, len, 0) < 0) {
		fprintf(stderr, "xset: setxattr(%s, security.ima): %s (errno=%d)\n",
			path, strerror(errno), errno);
		free(buf);
		return 1;
	}
	ssize_t got = getxattr(path, "security.ima", NULL, 0);
	if (got != (ssize_t)len) {
		fprintf(stderr, "xset: getxattr size mismatch %zd != %zu\n", got, len);
		free(buf);
		return 1;
	}
	printf("xset: applied %zu-byte security.ima to %s\n", len, path);
	free(buf);
	return 0;
}
