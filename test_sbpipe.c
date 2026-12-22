#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <stddef.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define DEV0 "/dev/sbpipe0"
#define DEV1 "/dev/sbpipe1"
#define PKT_MAGIC 0x53425050U
#define MAX_SEQ_TRACK (200000000ULL)

struct sbpipe_pkt {
	uint32_t magic;
	uint32_t writer_id;
	uint64_t seq;
	uint8_t payload[44];
	uint32_t csum;
};

_Static_assert(sizeof(struct sbpipe_pkt) == 64, "sbpipe_pkt must be 64 bytes");

static uint64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static size_t read_capacity(void)
{
	FILE *f = fopen("/sys/module/sbpipe/parameters/capacity", "r");
	unsigned long cap = 4096;
	if (f) {
		if (fscanf(f, "%lu", &cap) != 1)
			cap = 4096;
		fclose(f);
	}
	return (size_t)cap;
}

static uint32_t pkt_checksum(const struct sbpipe_pkt *p)
{
	const uint8_t *b = (const uint8_t *)p;
	uint32_t h = 2166136261U;
	for (size_t i = 0; i < offsetof(struct sbpipe_pkt, csum); i++) {
		h ^= b[i];
		h *= 16777619U;
	}
	return h;
}

static void make_pkt(struct sbpipe_pkt *p, uint32_t wid, uint64_t seq)
{
	p->magic = PKT_MAGIC;
	p->writer_id = wid;
	p->seq = seq;
	for (size_t i = 0; i < sizeof(p->payload); i++)
		p->payload[i] = (uint8_t)((wid * 31U + seq * 17U + i * 7U) & 0xffU);
	p->csum = pkt_checksum(p);
}

static int verify_pkt(const struct sbpipe_pkt *p, uint32_t nwriters)
{
	if (p->magic != PKT_MAGIC)
		return -1;
	if (p->writer_id >= nwriters)
		return -2;
	if (p->csum != pkt_checksum(p))
		return -3;
	for (size_t i = 0; i < sizeof(p->payload); i++) {
		uint8_t exp = (uint8_t)((p->writer_id * 31U + p->seq * 17U + i * 7U) & 0xffU);
		if (p->payload[i] != exp)
			return -4;
	}
	return 0;
}

static int write_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t off = 0;
	while (off < len) {
		ssize_t r = write(fd, p + off, len - off);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		off += (size_t)r;
	}
	return 0;
}

static int read_exact(int fd, void *buf, size_t len)
{
	uint8_t *p = (uint8_t *)buf;
	size_t off = 0;
	while (off < len) {
		ssize_t r = read(fd, p + off, len - off);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (r == 0)
			return 1; /* unexpected EOF */
		off += (size_t)r;
	}
	return 0;
}

static void drain_nb(int fd)
{
	uint8_t buf[1024];
	while (read(fd, buf, sizeof(buf)) > 0) {
	}
}

/* ---------- TC02: Device isolation ---------- */
static int tc02_isolation(void)
{
	int f0 = open(DEV0, O_RDWR | O_NONBLOCK);
	int f1 = open(DEV1, O_RDWR | O_NONBLOCK);
	const char *m0 = "DEV0_ISOLATED";
	const char *m1 = "DEV1_DIFFERENT_MSG";
	char b0[64] = {0}, b1[64] = {0};
	int rc = -1;

	if (f0 < 0 || f1 < 0) {
		perror("TC02 open");
		goto out;
	}
	drain_nb(f0);
	drain_nb(f1);

	if (write(f0, m0, strlen(m0)) != (ssize_t)strlen(m0) ||
	    write(f1, m1, strlen(m1)) != (ssize_t)strlen(m1)) {
		fprintf(stderr, "TC02 write failed\n");
		goto out;
	}

	if (read(f1, b1, sizeof(b1)) != (ssize_t)strlen(m1) ||
	    strcmp(b1, m1) != 0) {
		fprintf(stderr, "TC02 dev1 mismatch\n");
		goto out;
	}
	if (read(f1, b1, sizeof(b1)) != -1 || errno != EAGAIN) {
		fprintf(stderr, "TC02 dev1 expected EAGAIN\n");
		goto out;
	}
	if (read(f0, b0, sizeof(b0)) != (ssize_t)strlen(m0) ||
	    strcmp(b0, m0) != 0) {
		fprintf(stderr, "TC02 dev0 mismatch\n");
		goto out;
	}
	close(f0);
	close(f1);

	/* Writer count isolation: dev0 EOF while dev1 still has writer */
	f0 = open(DEV0, O_RDONLY | O_NONBLOCK);
	f1 = open(DEV1, O_RDWR | O_NONBLOCK);
	if (f0 < 0 || f1 < 0)
		goto out;
	if (read(f0, b0, sizeof(b0)) != 0) {
		fprintf(stderr, "TC02 dev0 expected EOF\n");
		goto out;
	}
	if (read(f1, b1, sizeof(b1)) != -1 || errno != EAGAIN) {
		fprintf(stderr, "TC02 dev1 writer affected by dev0\n");
		goto out;
	}
	rc = 0;
out:
	if (f0 >= 0) close(f0);
	if (f1 >= 0) close(f1);
	return rc;
}

/* ---------- TC03: FIFO and wrap-around ---------- */
static int tc03_fifo_wrap(void)
{
	size_t cap = read_capacity();
	int fd = open(DEV0, O_RDWR | O_NONBLOCK);
	size_t pre = cap - 1096;
	size_t len = 2500;
	uint8_t *wbuf = malloc(pre > len ? pre : len);
	uint8_t *rbuf = malloc(pre > len ? pre : len);
	size_t chunks[] = { 1, 7, 73, 127, 511, 64, 255 };
	size_t off = 0, ci = 0;
	int rc = -1;

	if (fd < 0 || !wbuf || !rbuf)
		goto out;
	drain_nb(fd);

	memset(wbuf, 0xAA, pre);
	if (write_all(fd, wbuf, pre) || read_exact(fd, rbuf, pre)) {
		fprintf(stderr, "TC03 prime wrap failed\n");
		goto out;
	}

	for (size_t i = 0; i < len; i++)
		wbuf[i] = (uint8_t)((i * 37U + 13U) & 0xffU);
	if (write_all(fd, wbuf, len)) {
		fprintf(stderr, "TC03 wrap write failed\n");
		goto out;
	}

	while (off < len) {
		size_t want = chunks[ci++ % (sizeof(chunks) / sizeof(chunks[0]))];
		if (want > len - off)
			want = len - off;
		ssize_t r = read(fd, rbuf + off, want);
		if (r <= 0) {
			fprintf(stderr, "TC03 short/err read=%zd errno=%d\n", r, errno);
			goto out;
		}
		off += (size_t)r;
	}
	if (memcmp(wbuf, rbuf, len) != 0) {
		fprintf(stderr, "TC03 FIFO data mismatch\n");
		goto out;
	}
	if (read(fd, rbuf, 16) != -1 || errno != EAGAIN) {
		fprintf(stderr, "TC03 buffer not empty after full read\n");
		goto out;
	}
	rc = 0;
out:
	free(wbuf);
	free(rbuf);
	if (fd >= 0) close(fd);
	return rc;
}

/* ---------- TC04: Blocking read ---------- */
struct delay_arg {
	int fd;
	int delay_ms;
	const char *msg;
	size_t len;
};

static void *delayed_writer(void *arg)
{
	struct delay_arg *a = (struct delay_arg *)arg;
	usleep((useconds_t)a->delay_ms * 1000U);
	write_all(a->fd, a->msg, a->len);
	return NULL;
}

static int tc04_blocking_read(void)
{
	int rfd = open(DEV0, O_RDONLY);
	int wfd = open(DEV0, O_WRONLY);
	const char *msg = "WAKE_READ_OK";
	char buf[64] = {0};
	struct delay_arg da = { wfd, 250, msg, strlen(msg) };
	pthread_t th;
	uint64_t t0, t1;
	ssize_t r;

	if (rfd < 0 || wfd < 0) {
		if (rfd >= 0) close(rfd);
		if (wfd >= 0) close(wfd);
		return -1;
	}
	pthread_create(&th, NULL, delayed_writer, &da);
	t0 = now_ms();
	r = read(rfd, buf, sizeof(buf));
	t1 = now_ms();
	pthread_join(th, NULL);
	close(rfd);
	close(wfd);

	if (r != (ssize_t)strlen(msg) || strcmp(buf, msg) != 0 || (t1 - t0) < 200) {
		fprintf(stderr, "TC04 fail r=%zd dt=%llu\n", r, (unsigned long long)(t1 - t0));
		return -1;
	}
	return 0;
}

/* ---------- TC05: EOF when no writer ---------- */
static void *delayed_closer(void *arg)
{
	int *fdp = (int *)arg;
	usleep(250000);
	close(*fdp);
	*fdp = -1;
	return NULL;
}

static int tc05_eof(void)
{
	char buf[128];
	uint8_t data[100];
	int rfd, wfd;
	pthread_t th;
	uint64_t t0, t1;
	ssize_t r;

	/* (a) No writer ever opened */
	rfd = open(DEV0, O_RDONLY);
	if (rfd < 0) return -1;
	r = read(rfd, buf, sizeof(buf));
	close(rfd);
	if (r != 0) {
		fprintf(stderr, "TC05a expected 0, got %zd\n", r);
		return -1;
	}

	/* (b) Drain remaining data then EOF */
	wfd = open(DEV0, O_WRONLY);
	rfd = open(DEV0, O_RDONLY);
	memset(data, 0x5A, sizeof(data));
	if (write_all(wfd, data, sizeof(data))) {
		close(wfd);
		close(rfd);
		return -1;
	}
	close(wfd);
	if (read_exact(rfd, buf, sizeof(data)) || memcmp(buf, data, sizeof(data)) != 0) {
		fprintf(stderr, "TC05b drain failed\n");
		close(rfd);
		return -1;
	}
	r = read(rfd, buf, sizeof(buf));
	close(rfd);
	if (r != 0) {
		fprintf(stderr, "TC05b expected EOF after drain, got %zd\n", r);
		return -1;
	}

	/* (c) Blocking read wakes with EOF when last writer closes */
	wfd = open(DEV0, O_WRONLY);
	rfd = open(DEV0, O_RDONLY);
	pthread_create(&th, NULL, delayed_closer, &wfd);
	t0 = now_ms();
	r = read(rfd, buf, sizeof(buf));
	t1 = now_ms();
	pthread_join(th, NULL);
	close(rfd);
	if (r != 0 || (t1 - t0) < 200) {
		fprintf(stderr, "TC05c fail r=%zd dt=%llu\n", r, (unsigned long long)(t1 - t0));
		return -1;
	}
	return 0;
}

/* ---------- TC06: Blocking write when full ---------- */
struct drain_arg {
	int rfd;
	int delay_ms;
	size_t total;
	uint8_t *out;
	int ok;
};

static void *delayed_drainer(void *arg)
{
	struct drain_arg *a = (struct drain_arg *)arg;
	usleep((useconds_t)a->delay_ms * 1000U);
	a->ok = (read_exact(a->rfd, a->out, a->total) == 0);
	return NULL;
}

static int tc06_blocking_write(void)
{
	size_t cap = read_capacity();
	size_t extra = 512;
	uint8_t *full = malloc(cap);
	uint8_t *ext = malloc(extra);
	uint8_t *got = malloc(cap + extra);
	int rfd = open(DEV0, O_RDONLY);
	int wfd = open(DEV0, O_WRONLY);
	struct drain_arg da = { rfd, 250, cap + extra, got, 0 };
	pthread_t th;
	uint64_t t0, t1;
	ssize_t w;
	int rc = -1;

	if (!full || !ext || !got || rfd < 0 || wfd < 0)
		goto out;
	for (size_t i = 0; i < cap; i++) full[i] = (uint8_t)(i & 0xffU);
	for (size_t i = 0; i < extra; i++) ext[i] = (uint8_t)(0xffU - (i & 0xffU));

	if (write_all(wfd, full, cap))
		goto out;
	pthread_create(&th, NULL, delayed_drainer, &da);
	t0 = now_ms();
	w = write(wfd, ext, extra);
	t1 = now_ms();
	pthread_join(th, NULL);

	if (w != (ssize_t)extra || (t1 - t0) < 200 || !da.ok ||
	    memcmp(got, full, cap) != 0 || memcmp(got + cap, ext, extra) != 0) {
		fprintf(stderr, "TC06 fail w=%zd dt=%llu ok=%d\n",
			w, (unsigned long long)(t1 - t0), da.ok);
		goto out;
	}
	rc = 0;
out:
	free(full);
	free(ext);
	free(got);
	if (rfd >= 0) close(rfd);
	if (wfd >= 0) close(wfd);
	return rc;
}

/* ---------- TC07: Atomic write <= 64 bytes ---------- */
struct tc07_writer_arg {
	uint32_t id;
	uint64_t count;
	int fail;
};

static void *tc07_writer(void *arg)
{
	struct tc07_writer_arg *a = (struct tc07_writer_arg *)arg;
	int fd = open(DEV0, O_WRONLY);
	struct sbpipe_pkt p;
	if (fd < 0) {
		a->fail = 1;
		return NULL;
	}
	for (uint64_t s = 0; s < a->count; s++) {
		make_pkt(&p, a->id, s);
		ssize_t w = write(fd, &p, sizeof(p));
		if (w != (ssize_t)sizeof(p)) {
			fprintf(stderr, "TC07 w%u write=%zd errno=%d\n", a->id, w, errno);
			a->fail = 1;
			break;
		}
	}
	close(fd);
	return NULL;
}

static int tc07_atomic_write(void)
{
	size_t cap = read_capacity();
	size_t fill_len = cap - 30;
	uint8_t *fill = malloc(fill_len);
	uint8_t *got = malloc(fill_len + 64);
	struct sbpipe_pkt pkt;
	int rfd = open(DEV0, O_RDONLY | O_NONBLOCK);
	int wfd = open(DEV0, O_WRONLY | O_NONBLOCK);
	int rc = -1;

	if (!fill || !got || rfd < 0 || wfd < 0)
		goto out;
	memset(fill, 0xCC, fill_len);
	make_pkt(&pkt, 0, 999);

	/* TC07a: O_NONBLOCK 64-byte write when only 30 bytes free -> EAGAIN, no partial write */
	if (write_all(wfd, fill, fill_len))
		goto out;
	if (write(wfd, &pkt, 64) != -1 || errno != EAGAIN) {
		fprintf(stderr, "TC07a expected EAGAIN for 64B atomic write with 30B free\n");
		goto out;
	}
	if (read_exact(rfd, got, fill_len) || memcmp(got, fill, fill_len) != 0) {
		fprintf(stderr, "TC07a filler corrupted\n");
		goto out;
	}
	if (read(rfd, got, 16) != -1 || errno != EAGAIN) {
		fprintf(stderr, "TC07a partial bytes leaked into buffer\n");
		goto out;
	}
	close(rfd);
	close(wfd);

	/* TC07b: Blocking 64-byte write with only 30 bytes free waits and writes atomically */
	rfd = open(DEV0, O_RDONLY);
	wfd = open(DEV0, O_WRONLY);
	if (write_all(wfd, fill, fill_len))
		goto out;
	struct drain_arg da = { rfd, 250, fill_len + 64, got, 0 };
	pthread_t dth;
	pthread_create(&dth, NULL, delayed_drainer, &da);
	uint64_t t0 = now_ms();
	ssize_t w = write(wfd, &pkt, 64);
	uint64_t t1 = now_ms();
	pthread_join(dth, NULL);
	close(rfd);
	close(wfd);
	rfd = wfd = -1;
	if (w != 64 || (t1 - t0) < 200 || !da.ok ||
	    memcmp(got, fill, fill_len) != 0 || memcmp(got + fill_len, &pkt, 64) != 0) {
		fprintf(stderr, "TC07b fail w=%zd dt=%llu ok=%d\n",
			w, (unsigned long long)(t1 - t0), da.ok);
		goto out;
	}

	/* TC07c: 6 concurrent writers x 2000 x 64B packets, 1 reader */
	const uint32_t nw = 6;
	const uint64_t per_w = 2000;
	rfd = open(DEV0, O_RDONLY);
	struct tc07_writer_arg wa[6];
	pthread_t wth[6];
	for (uint32_t i = 0; i < nw; i++) {
		wa[i].id = i;
		wa[i].count = per_w;
		wa[i].fail = 0;
		pthread_create(&wth[i], NULL, tc07_writer, &wa[i]);
	}

	uint64_t next_seq[6] = {0};
	uint64_t total = 0;
	for (;;) {
		struct sbpipe_pkt rp;
		ssize_t r = read(rfd, &rp, sizeof(rp));
		if (r == 0)
			break;
		if (r != (ssize_t)sizeof(rp)) {
			fprintf(stderr, "TC07c torn read=%zd errno=%d\n", r, errno);
			goto join_err;
		}
		int v = verify_pkt(&rp, nw);
		if (v != 0) {
			fprintf(stderr, "TC07c corrupted pkt err=%d magic=0x%x wid=%u seq=%" PRIu64 "\n",
				v, rp.magic, rp.writer_id, rp.seq);
			goto join_err;
		}
		if (rp.seq != next_seq[rp.writer_id]) {
			fprintf(stderr, "TC07c out-of-order/dup/loss w=%u got=%" PRIu64 " exp=%" PRIu64 "\n",
				rp.writer_id, rp.seq, next_seq[rp.writer_id]);
			goto join_err;
		}
		next_seq[rp.writer_id]++;
		total++;
	}
	for (uint32_t i = 0; i < nw; i++)
		pthread_join(wth[i], NULL);
	for (uint32_t i = 0; i < nw; i++) {
		if (wa[i].fail || next_seq[i] != per_w) {
			fprintf(stderr, "TC07c w=%u fail=%d recv=%" PRIu64 "\n",
				i, wa[i].fail, next_seq[i]);
			goto out;
		}
	}
	if (total != nw * per_w)
		goto out;
	rc = 0;
	goto out;

join_err:
	close(rfd);
	rfd = -1;
	for (uint32_t i = 0; i < nw; i++)
		pthread_join(wth[i], NULL);
out:
	free(fill);
	free(got);
	if (rfd >= 0) close(rfd);
	if (wfd >= 0) close(wfd);
	return rc;
}

/* ---------- TC08: O_NONBLOCK incl. concurrent blocking reader ---------- */
static volatile sig_atomic_t g_sig_count = 0;
static void sigalrm_handler(int sig)
{
	(void)sig;
	g_sig_count++;
}

static void *blocking_reader_thread(void *arg)
{
	int fd = *(int *)arg;
	char buf[16];
	ssize_t r = read(fd, buf, sizeof(buf));
	(void)r;
	return NULL;
}

static int tc08_nonblock(void)
{
	size_t cap = read_capacity();
	uint8_t *full = malloc(cap);
	char buf[16];
	int rfd = open(DEV0, O_RDONLY | O_NONBLOCK);
	int wfd = open(DEV0, O_WRONLY | O_NONBLOCK);
	int r_blk = open(DEV0, O_RDONLY);
	pthread_t th;
	struct sigaction sa, old;
	struct itimerval it = {0};
	int rc = -1;

	if (!full || rfd < 0 || wfd < 0 || r_blk < 0)
		goto out;
	memset(full, 0x33, cap);

	/* TC08a: empty + writer open */
	if (read(rfd, buf, sizeof(buf)) != -1 || errno != EAGAIN) {
		fprintf(stderr, "TC08a expected EAGAIN\n");
		goto out;
	}

	/* TC08b: regression test — blocking reader asleep MUST NOT block O_NONBLOCK reader */
	pthread_create(&th, NULL, blocking_reader_thread, &r_blk);
	usleep(100000);

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sigalrm_handler;
	sigaction(SIGALRM, &sa, &old);
	it.it_value.tv_sec = 2;
	setitimer(ITIMER_REAL, &it, NULL);

	uint64_t t0 = now_ms();
	ssize_t r = read(rfd, buf, sizeof(buf));
	int saved_err = errno;
	uint64_t t1 = now_ms();

	it.it_value.tv_sec = 0;
	setitimer(ITIMER_REAL, &it, NULL);
	sigaction(SIGALRM, &old, NULL);

	close(wfd);
	wfd = -1;
	pthread_join(th, NULL);

	if (r != -1 || saved_err != EAGAIN || (t1 - t0) > 100) {
		fprintf(stderr, "TC08b fail r=%zd errno=%d dt=%llu\n",
			r, saved_err, (unsigned long long)(t1 - t0));
		goto out;
	}

	/* TC08c: full buffer -> write returns EAGAIN */
	wfd = open(DEV0, O_WRONLY | O_NONBLOCK);
	if (write_all(wfd, full, cap))
		goto out;
	if (write(wfd, "X", 1) != -1 || errno != EAGAIN) {
		fprintf(stderr, "TC08c expected EAGAIN when full\n");
		goto out;
	}
	drain_nb(rfd);
	rc = 0;
out:
	free(full);
	if (rfd >= 0) close(rfd);
	if (wfd >= 0) close(wfd);
	if (r_blk >= 0) close(r_blk);
	return rc;
}

/* ---------- TC09: Signal interruption (-ERESTARTSYS) ---------- */
static void arm_timer_ms(int ms)
{
	struct itimerval it;
	memset(&it, 0, sizeof(it));
	it.it_value.tv_sec = ms / 1000;
	it.it_value.tv_usec = (ms % 1000) * 1000;
	setitimer(ITIMER_REAL, &it, NULL);
}

static int tc09_signals(void)
{
	size_t cap = read_capacity();
	uint8_t *full = malloc(cap);
	uint8_t *got = malloc(cap + 64);
	int rfd = open(DEV0, O_RDONLY);
	int wfd = open(DEV0, O_WRONLY);
	struct sigaction sa, old;
	char buf[64];
	int rc = -1;

	if (!full || !got || rfd < 0 || wfd < 0)
		goto out;
	memset(full, 0x42, cap);

	/* Part 1: Without SA_RESTART -> EINTR */
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sigalrm_handler;
	sigaction(SIGALRM, &sa, &old);

	g_sig_count = 0;
	arm_timer_ms(200);
	ssize_t r = read(rfd, buf, sizeof(buf));
	int e1 = errno;
	arm_timer_ms(0);
	if (r != -1 || e1 != EINTR || g_sig_count < 1) {
		fprintf(stderr, "TC09a read fail r=%zd errno=%d sig=%d\n", r, e1, (int)g_sig_count);
		sigaction(SIGALRM, &old, NULL);
		goto out;
	}

	if (write_all(wfd, full, cap)) {
		sigaction(SIGALRM, &old, NULL);
		goto out;
	}
	g_sig_count = 0;
	arm_timer_ms(200);
	ssize_t w = write(wfd, "Z", 1);
	int e2 = errno;
	arm_timer_ms(0);
	if (w != -1 || e2 != EINTR || g_sig_count < 1) {
		fprintf(stderr, "TC09b write fail w=%zd errno=%d sig=%d\n", w, e2, (int)g_sig_count);
		sigaction(SIGALRM, &old, NULL);
		goto out;
	}
	if (read_exact(rfd, got, cap)) {
		sigaction(SIGALRM, &old, NULL);
		goto out;
	}

	/* Part 2: With SA_RESTART -> proves kernel returned -ERESTARTSYS */
	sa.sa_flags = SA_RESTART;
	sigaction(SIGALRM, &sa, NULL);

	const char *msg = "RESTART_OK";
	struct delay_arg dw = { wfd, 350, msg, strlen(msg) };
	pthread_t th;
	g_sig_count = 0;
	pthread_create(&th, NULL, delayed_writer, &dw);
	arm_timer_ms(150);
	r = read(rfd, buf, sizeof(buf));
	arm_timer_ms(0);
	pthread_join(th, NULL);
	if (r != (ssize_t)strlen(msg) || memcmp(buf, msg, strlen(msg)) != 0 || g_sig_count < 1) {
		fprintf(stderr, "TC09c SA_RESTART read fail r=%zd sig=%d\n", r, (int)g_sig_count);
		sigaction(SIGALRM, &old, NULL);
		goto out;
	}

	if (write_all(wfd, full, cap)) {
		sigaction(SIGALRM, &old, NULL);
		goto out;
	}
	struct drain_arg da = { rfd, 350, cap + 64, got, 0 };
	g_sig_count = 0;
	pthread_create(&th, NULL, delayed_drainer, &da);
	arm_timer_ms(150);
	memset(buf, 0x77, 64);
	w = write(wfd, buf, 64);
	arm_timer_ms(0);
	pthread_join(th, NULL);
	sigaction(SIGALRM, &old, NULL);
	if (w != 64 || !da.ok || g_sig_count < 1) {
		fprintf(stderr, "TC09d SA_RESTART write fail w=%zd ok=%d sig=%d\n",
			w, da.ok, (int)g_sig_count);
		goto out;
	}
	rc = 0;
out:
	free(full);
	free(got);
	if (rfd >= 0) close(rfd);
	if (wfd >= 0) close(wfd);
	return rc;
}

/* ---------- TC10: Invalid user pointer ---------- */
static int tc10_efault(void)
{
	int fd = open(DEV0, O_RDWR | O_NONBLOCK);
	const char *pat = "INTACT_BUFFER_DATA_1234567890_ABCDEFGH";
	size_t plen = strlen(pat);
	char check[128] = {0};
	void *bad_page = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	int rc = -1;

	if (fd < 0 || bad_page == MAP_FAILED)
		goto out;
	drain_nb(fd);

	/* Bad write on empty buffer */
	void *volatile null_buf = NULL;
	if (write(fd, null_buf, 32) != -1 || errno != EFAULT) {
		fprintf(stderr, "TC10 write(NULL) fail\n");
		goto out;
	}
	if (write(fd, bad_page, 32) != -1 || errno != EFAULT) {
		fprintf(stderr, "TC10 write(PROT_NONE) fail\n");
		goto out;
	}
	if (read(fd, check, sizeof(check)) != -1 || errno != EAGAIN) {
		fprintf(stderr, "TC10 empty buffer modified after bad write\n");
		goto out;
	}

	/* Fill known pattern, test bad reads & bad writes, verify unchanged */
	if (write(fd, pat, plen) != (ssize_t)plen)
		goto out;
	if (read(fd, null_buf, plen) != -1 || errno != EFAULT) {
		fprintf(stderr, "TC10 read(NULL) fail\n");
		goto out;
	}
	if (read(fd, bad_page, plen) != -1 || errno != EFAULT) {
		fprintf(stderr, "TC10 read(PROT_NONE) fail\n");
		goto out;
	}
#ifdef __x86_64__
	if (read(fd, (void *)0xffffffff81000000UL, 16) != -1 || errno != EFAULT) {
		fprintf(stderr, "TC10 read(kernel_addr) fail\n");
		goto out;
	}
#endif
	if (write(fd, bad_page, 16) != -1 || errno != EFAULT) {
		fprintf(stderr, "TC10 write(PROT_NONE) with data fail\n");
		goto out;
	}
	if (read(fd, check, sizeof(check)) != (ssize_t)plen ||
	    memcmp(check, pat, plen) != 0) {
		fprintf(stderr, "TC10 buffer changed after EFAULT\n");
		goto out;
	}
	if (read(fd, check, sizeof(check)) != -1 || errno != EAGAIN) {
		fprintf(stderr, "TC10 extra bytes appeared after EFAULT\n");
		goto out;
	}
	rc = 0;
out:
	if (bad_page != MAP_FAILED) munmap(bad_page, 4096);
	if (fd >= 0) close(fd);
	return rc;
}

/* ---------- TC11: poll() ---------- */
static int tc11_poll(void)
{
	size_t cap = read_capacity();
	uint8_t *buf = calloc(1, cap);
	int rfd = open(DEV0, O_RDONLY | O_NONBLOCK);
	int wfd = open(DEV0, O_WRONLY | O_NONBLOCK);
	struct pollfd pfd;
	int rc = -1;

	if (!buf || rfd < 0 || wfd < 0)
		goto out;

	/* Empty + writer open: POLLOUT, no POLLIN, no POLLHUP */
	pfd.fd = rfd;
	pfd.events = POLLIN | POLLOUT;
	if (poll(&pfd, 1, 0) <= 0 ||
	    !(pfd.revents & POLLOUT) || (pfd.revents & (POLLIN | POLLHUP))) {
		fprintf(stderr, "TC11 empty+writer revents=0x%x\n", pfd.revents);
		goto out;
	}

	/* Partial: POLLIN | POLLOUT */
	if (write_all(wfd, buf, 128))
		goto out;
	pfd.revents = 0;
	if (poll(&pfd, 1, 0) <= 0 ||
	    !(pfd.revents & POLLIN) || !(pfd.revents & POLLOUT)) {
		fprintf(stderr, "TC11 partial revents=0x%x\n", pfd.revents);
		goto out;
	}

	/* Full: POLLIN, no POLLOUT */
	if (write_all(wfd, buf, cap - 128))
		goto out;
	pfd.revents = 0;
	if (poll(&pfd, 1, 0) <= 0 ||
	    !(pfd.revents & POLLIN) || (pfd.revents & POLLOUT)) {
		fprintf(stderr, "TC11 full revents=0x%x\n", pfd.revents);
		goto out;
	}

	/* Blocking poll POLLOUT woken by delayed reader */
	struct drain_arg da = { rfd, 200, cap, buf, 0 };
	pthread_t th;
	pthread_create(&th, NULL, delayed_drainer, &da);
	pfd.fd = wfd;
	pfd.events = POLLOUT;
	uint64_t t0 = now_ms();
	int pr = poll(&pfd, 1, 2000);
	uint64_t t1 = now_ms();
	pthread_join(th, NULL);
	if (pr <= 0 || !(pfd.revents & POLLOUT) || (t1 - t0) < 150 || !da.ok) {
		fprintf(stderr, "TC11 wake POLLOUT fail pr=%d rev=0x%x dt=%llu\n",
			pr, pfd.revents, (unsigned long long)(t1 - t0));
		goto out;
	}

	/* Blocking poll POLLIN woken by delayed writer */
	struct delay_arg dw = { wfd, 200, "POLL", 4 };
	pthread_create(&th, NULL, delayed_writer, &dw);
	pfd.fd = rfd;
	pfd.events = POLLIN;
	t0 = now_ms();
	pr = poll(&pfd, 1, 2000);
	t1 = now_ms();
	pthread_join(th, NULL);
	if (pr <= 0 || !(pfd.revents & POLLIN) || (t1 - t0) < 150) {
		fprintf(stderr, "TC11 wake POLLIN fail pr=%d rev=0x%x dt=%llu\n",
			pr, pfd.revents, (unsigned long long)(t1 - t0));
		goto out;
	}
	drain_nb(rfd);

	/* Empty + no writer: POLLHUP */
	close(wfd);
	wfd = -1;
	pfd.fd = rfd;
	pfd.events = POLLIN;
	pfd.revents = 0;
	if (poll(&pfd, 1, 0) <= 0 || !(pfd.revents & POLLHUP) || (pfd.revents & POLLIN)) {
		fprintf(stderr, "TC11 EOF revents=0x%x\n", pfd.revents);
		goto out;
	}
	rc = 0;
out:
	free(buf);
	if (rfd >= 0) close(rfd);
	if (wfd >= 0) close(wfd);
	return rc;
}

/* ---------- TC12: lseek() -> -ESPIPE ---------- */
static int tc12_lseek(void)
{
	int fd = open(DEV0, O_RDWR);
	int whences[3] = { SEEK_SET, SEEK_CUR, SEEK_END };
	off_t offs[3] = { 0, 10, 0 };
	if (fd < 0)
		return -1;
	for (int i = 0; i < 3; i++) {
		if (lseek(fd, offs[i], whences[i]) != (off_t)-1 || errno != ESPIPE) {
			fprintf(stderr, "TC12 whence=%d expected ESPIPE, got errno=%d\n",
				whences[i], errno);
			close(fd);
			return -1;
		}
	}
	close(fd);
	return 0;
}

/* ---------- TC14: Multi-thread stress test ---------- */
struct seq_tracker {
	uint8_t *bits;
	size_t cap_bytes;
	uint64_t recv_count;
	uint64_t max_seq;
	int has_any;
};

struct stress_ctx {
	uint32_t nwriters;
	uint32_t nreaders;
	int seconds;
	atomic_int stop;
	atomic_int failed;
	pthread_mutex_t tlock;
	struct seq_tracker *track;
	uint64_t *sent;
	char err_msg[256];
};

static void stress_fail(struct stress_ctx *c, const char *msg)
{
	if (!atomic_exchange(&c->failed, 1)) {
		snprintf(c->err_msg, sizeof(c->err_msg), "%s", msg);
	}
	atomic_store(&c->stop, 1);
}

static int tracker_mark(struct seq_tracker *t, uint64_t seq, char *err, size_t elen)
{
	if (seq >= MAX_SEQ_TRACK) {
		snprintf(err, elen, "corrupted huge seq=%" PRIu64, seq);
		return -1;
	}
	size_t byte_idx = (size_t)(seq >> 3);
	uint8_t mask = (uint8_t)(1U << (seq & 7U));
	if (byte_idx >= t->cap_bytes) {
		size_t ncap = t->cap_bytes ? t->cap_bytes : 16384;
		while (ncap <= byte_idx)
			ncap *= 2;
		uint8_t *nb = realloc(t->bits, ncap);
		if (!nb) {
			snprintf(err, elen, "OOM growing seq tracker");
			return -1;
		}
		memset(nb + t->cap_bytes, 0, ncap - t->cap_bytes);
		t->bits = nb;
		t->cap_bytes = ncap;
	}
	if (t->bits[byte_idx] & mask) {
		snprintf(err, elen, "duplicate packet seq=%" PRIu64, seq);
		return -1;
	}
	t->bits[byte_idx] |= mask;
	t->recv_count++;
	if (!t->has_any || seq > t->max_seq) {
		t->max_seq = seq;
		t->has_any = 1;
	}
	return 0;
}

struct stress_targ {
	struct stress_ctx *ctx;
	uint32_t id;
};

static void *stress_writer(void *arg)
{
	struct stress_targ *a = (struct stress_targ *)arg;
	struct stress_ctx *c = a->ctx;
	int fd = open(DEV0, O_WRONLY);
	struct sbpipe_pkt p;
	uint64_t seq = 0;

	if (fd < 0) {
		stress_fail(c, "stress writer open failed");
		return NULL;
	}
	while (!atomic_load(&c->stop)) {
		make_pkt(&p, a->id, seq);
		ssize_t w = write(fd, &p, sizeof(p));
		if (w != (ssize_t)sizeof(p)) {
			char buf[128];
			snprintf(buf, sizeof(buf), "writer %u short/err write=%zd errno=%d",
				 a->id, w, errno);
			stress_fail(c, buf);
			break;
		}
		seq++;
	}
	c->sent[a->id] = seq;
	close(fd);
	return NULL;
}

static void *stress_reader(void *arg)
{
	struct stress_targ *a = (struct stress_targ *)arg;
	struct stress_ctx *c = a->ctx;
	int fd = open(DEV0, O_RDONLY);
	struct sbpipe_pkt p;
	char msg[160];

	if (fd < 0) {
		stress_fail(c, "stress reader open failed");
		return NULL;
	}
	for (;;) {
		ssize_t r = read(fd, &p, sizeof(p));
		if (r == 0)
			break;
		if (atomic_load(&c->failed))
			continue; /* keep draining until EOF so writers exit cleanly */
		if (r < 0) {
			snprintf(msg, sizeof(msg), "reader %u read err errno=%d", a->id, errno);
			stress_fail(c, msg);
			continue;
		}
		if (r != (ssize_t)sizeof(p)) {
			snprintf(msg, sizeof(msg), "reader %u torn/interleaved read=%zd bytes",
				 a->id, r);
			stress_fail(c, msg);
			continue;
		}
		int v = verify_pkt(&p, c->nwriters);
		if (v != 0) {
			snprintf(msg, sizeof(msg),
				 "reader %u corrupt pkt err=%d magic=0x%x wid=%u seq=%" PRIu64,
				 a->id, v, p.magic, p.writer_id, p.seq);
			stress_fail(c, msg);
			continue;
		}
		pthread_mutex_lock(&c->tlock);
		int tr = tracker_mark(&c->track[p.writer_id], p.seq, msg, sizeof(msg));
		pthread_mutex_unlock(&c->tlock);
		if (tr != 0)
			stress_fail(c, msg);
	}
	close(fd);
	return NULL;
}

static int run_stress(uint32_t nw, uint32_t nr, int secs)
{
	struct stress_ctx c;
	pthread_t *wth = calloc(nw, sizeof(pthread_t));
	pthread_t *rth = calloc(nr, sizeof(pthread_t));
	struct stress_targ *wa = calloc(nw, sizeof(struct stress_targ));
	struct stress_targ *ra = calloc(nr, sizeof(struct stress_targ));
	uint64_t total_sent = 0, total_recv = 0;
	int rc = -1;

	memset(&c, 0, sizeof(c));
	c.nwriters = nw;
	c.nreaders = nr;
	c.seconds = secs;
	pthread_mutex_init(&c.tlock, NULL);
	c.track = calloc(nw, sizeof(struct seq_tracker));
	c.sent = calloc(nw, sizeof(uint64_t));

	if (!wth || !rth || !wa || !ra || !c.track || !c.sent)
		goto out;

	/* Start readers first so writers don't stall before readers attach */
	for (uint32_t i = 0; i < nr; i++) {
		ra[i].ctx = &c;
		ra[i].id = i;
		pthread_create(&rth[i], NULL, stress_reader, &ra[i]);
	}
	for (uint32_t i = 0; i < nw; i++) {
		wa[i].ctx = &c;
		wa[i].id = i;
		pthread_create(&wth[i], NULL, stress_writer, &wa[i]);
	}

	uint64_t end = now_ms() + (uint64_t)secs * 1000ULL;
	while (now_ms() < end && !atomic_load(&c.stop))
		usleep(100000);
	atomic_store(&c.stop, 1);

	for (uint32_t i = 0; i < nw; i++)
		pthread_join(wth[i], NULL);
	for (uint32_t i = 0; i < nr; i++)
		pthread_join(rth[i], NULL);

	for (uint32_t i = 0; i < nw; i++) {
		total_sent += c.sent[i];
		total_recv += c.track[i].recv_count;
		if (!atomic_load(&c.failed)) {
			if (c.track[i].recv_count != c.sent[i]) {
				fprintf(stderr, "TC14 w=%u count mismatch sent=%" PRIu64 " recv=%" PRIu64 "\n",
					i, c.sent[i], c.track[i].recv_count);
				atomic_store(&c.failed, 1);
				break;
			}
			for (uint64_t s = 0; s < c.sent[i]; s++) {
				if (!(c.track[i].bits[s >> 3] & (1U << (s & 7U)))) {
					fprintf(stderr, "TC14 w=%u missing seq=%" PRIu64 "\n", i, s);
					atomic_store(&c.failed, 1);
					break;
				}
			}
		}
	}

	if (atomic_load(&c.failed)) {
		printf("[FAIL] TC14 stress (%uW/%uR/%ds): %s (sent=%" PRIu64 " recv=%" PRIu64 ")\n",
		       nw, nr, secs, c.err_msg, total_sent, total_recv);
	} else {
		printf("[PASS] TC14 stress (%uW/%uR/%ds): sent=%" PRIu64 " pkts (%" PRIu64 " B), "
		       "recv=%" PRIu64 " pkts (%" PRIu64 " B), 0 lost/dup/corrupt\n",
		       nw, nr, secs, total_sent, total_sent * UINT64_C(64),
		       total_recv, total_recv * UINT64_C(64));
		rc = 0;
	}
out:
	if (c.track) {
		for (uint32_t i = 0; i < nw; i++)
			free(c.track[i].bits);
		free(c.track);
	}
	free(c.sent);
	free(wth);
	free(rth);
	free(wa);
	free(ra);
	pthread_mutex_destroy(&c.tlock);
	return rc;
}

static int run_core(void)
{
	struct {
		const char *id;
		const char *name;
		int (*fn)(void);
	} tests[] = {
		{ "TC02", "device isolation", tc02_isolation },
		{ "TC03", "FIFO and ring wrap-around", tc03_fifo_wrap },
		{ "TC04", "blocking read", tc04_blocking_read },
		{ "TC05", "EOF when no writer", tc05_eof },
		{ "TC06", "blocking write when full", tc06_blocking_write },
		{ "TC07", "atomic write <= 64B", tc07_atomic_write },
		{ "TC08", "O_NONBLOCK (incl. read_lock regression)", tc08_nonblock },
		{ "TC09", "signal interruption (-ERESTARTSYS)", tc09_signals },
		{ "TC10", "invalid user pointer (-EFAULT)", tc10_efault },
		{ "TC11", "poll() states and wake-up", tc11_poll },
		{ "TC12", "lseek() -> -ESPIPE", tc12_lseek },
	};
	int fails = 0;
	size_t n = sizeof(tests) / sizeof(tests[0]);
	for (size_t i = 0; i < n; i++) {
		int r = tests[i].fn();
		if (r == 0) {
			printf("[PASS] %s %s\n", tests[i].id, tests[i].name);
		} else {
			printf("[FAIL] %s %s\n", tests[i].id, tests[i].name);
			fails++;
		}
		fflush(stdout);
	}
	return fails ? 1 : 0;
}

int main(int argc, char **argv)
{
	if (argc >= 2 && strcmp(argv[1], "core") == 0)
		return run_core();
	if (argc >= 5 && strcmp(argv[1], "stress") == 0) {
		uint32_t nw = (uint32_t)strtoul(argv[2], NULL, 10);
		uint32_t nr = (uint32_t)strtoul(argv[3], NULL, 10);
		int secs = atoi(argv[4]);
		if (nw == 0 || nr == 0 || secs <= 0)
			return 2;
		return run_stress(nw, nr, secs);
	}
	if (argc >= 4 && strcmp(argv[1], "hold") == 0) {
		int fd = open(argv[2], O_RDONLY | O_NONBLOCK);
		if (fd < 0) {
			perror("hold open");
			return 2;
		}
		sleep((unsigned int)atoi(argv[3]));
		close(fd);
		return 0;
	}
	fprintf(stderr, "Usage: %s core | stress <writers> <readers> <seconds> | hold <dev> <seconds>\n",
		argv[0]);
	return 2;
}
