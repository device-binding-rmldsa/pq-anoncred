/*
 * detrand.so -- LD_PRELOAD shim that makes all OS randomness deterministic,
 * for golden-transcript regression tests ONLY (never for real use).
 *
 * Intercepts getrandom(), getentropy(), syscall(SYS_getrandom, ...) and
 * reads from /dev/urandom|/dev/random (open/fopen), and serves bytes from a
 * splitmix64 stream seeded by $DETRAND_SEED (decimal, default 1).
 *
 * Build: cc -O2 -shared -fPIC -o detrand.so detrand.c -ldl
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/mman.h>
#include <unistd.h>
#include <pthread.h>

static uint64_t state;
static int inited;
static pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;

static void init(void) {
  if (!inited) {
    const char *s = getenv("DETRAND_SEED");
    state = s ? strtoull(s, NULL, 10) : 1;
    state ^= 0x9E3779B97F4A7C15ULL;
    inited = 1;
  }
}

static uint64_t next64(void) {
  uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31);
}

static void fill(void *buf, size_t n) {
  uint8_t *p = buf;
  pthread_mutex_lock(&mtx);
  init();
  while (n) {
    uint64_t r = next64();
    size_t k = n < 8 ? n : 8;
    memcpy(p, &r, k);
    p += k;
    n -= k;
  }
  pthread_mutex_unlock(&mtx);
}

ssize_t getrandom(void *buf, size_t n, unsigned int flags) {
  (void)flags;
  fill(buf, n);
  return (ssize_t)n;
}

int getentropy(void *buf, size_t n) {
  if (n > 256) { errno = EIO; return -1; }
  fill(buf, n);
  return 0;
}

long syscall(long nr, ...) {
  va_list ap;
  va_start(ap, nr);
  long a[6];
  for (int i = 0; i < 6; i++) a[i] = va_arg(ap, long);
  va_end(ap);
  if (nr == SYS_getrandom) {
    fill((void *)a[0], (size_t)a[1]);
    return a[1];
  }
  static long (*real)(long, ...) = NULL;
  if (!real) real = (long (*)(long, ...))dlsym(RTLD_NEXT, "syscall");
  return real(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
}

/* /dev/urandom readers: hand out a pipe-free fake via a memfd filled lazily */
static int is_rnd(const char *path) {
  return path && (!strcmp(path, "/dev/urandom") || !strcmp(path, "/dev/random"));
}

static int fake_fd(void) {
  /* 1 MiB of deterministic bytes is plenty for seeding reads */
  int fd = memfd_create("detrand", 0);
  static uint8_t blk[65536];
  for (int i = 0; i < 16; i++) {
    fill(blk, sizeof blk);
    if (write(fd, blk, sizeof blk) != (ssize_t)sizeof blk) break;
  }
  lseek(fd, 0, SEEK_SET);
  return fd;
}

int open(const char *path, int flags, ...) {
  static int (*real)(const char *, int, ...) = NULL;
  if (!real) real = (int (*)(const char *, int, ...))dlsym(RTLD_NEXT, "open");
  if (is_rnd(path)) return fake_fd();
  va_list ap;
  va_start(ap, flags);
  mode_t m = (mode_t)va_arg(ap, int);
  va_end(ap);
  return real(path, flags, m);
}

int open64(const char *path, int flags, ...) {
  static int (*real)(const char *, int, ...) = NULL;
  if (!real) real = (int (*)(const char *, int, ...))dlsym(RTLD_NEXT, "open64");
  if (is_rnd(path)) return fake_fd();
  va_list ap;
  va_start(ap, flags);
  mode_t m = (mode_t)va_arg(ap, int);
  va_end(ap);
  return real(path, flags, m);
}

FILE *fopen(const char *path, const char *mode) {
  static FILE *(*real)(const char *, const char *) = NULL;
  if (!real) real = (FILE * (*)(const char *, const char *)) dlsym(RTLD_NEXT, "fopen");
  if (is_rnd(path)) return fdopen(fake_fd(), "rb");
  return real(path, mode);
}
