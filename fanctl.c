// Fan control helper for the cleanup dashboard.
//
//   fanctl status                 read-only: fans, modes and the keys this Mac uses (no root)
//   fanctl daemon SOCKET UID      root only: serve fan commands on a private unix socket
//
// The daemon accepts exactly four requests, one per line: "ping", "auto", "set <0-100>", "quit".
// "set" picks a speed between each fan's own minimum and maximum; nothing outside that range is
// ever written. It gives the fans back to macOS (automatic mode) when:
//   - it is told "auto" or "quit", or gets SIGTERM / SIGINT / SIGHUP,
//   - nobody has pinged it for 45 seconds (the dashboard closed or crashed),
//   - the hottest CPU sensor reaches 95 °C while a speed below maximum is forced.
// Only root and the given UID may connect (the socket is mode 0600 and the peer's uid is checked).
//
// Build: clang -O2 -framework IOKit -framework CoreFoundation fanctl.c -o fanctl
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/select.h>
#include <IOKit/IOKitLib.h>
#include <CoreFoundation/CoreFoundation.h>

typedef struct { char major, minor, build, reserved[1]; UInt16 release; } SMCVers;
typedef struct { UInt16 version, length; UInt32 cpuPLimit, gpuPLimit, memPLimit; } SMCPLimit;
typedef struct { UInt32 dataSize, dataType; char dataAttributes; } SMCKeyInfo;
typedef struct {
  UInt32 key; SMCVers vers; SMCPLimit pLimitData; SMCKeyInfo keyInfo;
  char result, status, data8; UInt32 data32; unsigned char bytes[32];
} SMCKeyData;
#define SMC_INDEX 2
#define SMC_READ_BYTES 5
#define SMC_WRITE_BYTES 6
#define SMC_READ_INDEX 8
#define SMC_READ_KEYINFO 9

static io_connect_t smc = 0;
static UInt32 k4(const char *s) { return ((UInt32)s[0] << 24) | ((UInt32)s[1] << 16) | ((UInt32)s[2] << 8) | (UInt32)s[3]; }
static void s4(UInt32 v, char *o) { o[0] = v >> 24; o[1] = v >> 16; o[2] = v >> 8; o[3] = v; o[4] = 0; }

static int smc_open(void) {
  io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleSMC"));
  if (!svc) return 0;
  int ok = IOServiceOpen(svc, mach_task_self(), 0, &smc) == kIOReturnSuccess;
  IOObjectRelease(svc);
  return ok;
}
static int last_res = 0;   /* IOKit error, or the SMC's own result byte, of the last call */
static int smc_call(SMCKeyData *in, SMCKeyData *out) {
  size_t n = sizeof(SMCKeyData);
  memset(out, 0, sizeof *out);
  kern_return_t kr = IOConnectCallStructMethod(smc, SMC_INDEX, in, sizeof *in, out, &n);
  last_res = kr != kIOReturnSuccess ? (int)kr : (unsigned char)out->result;
  return kr == kIOReturnSuccess && out->result == 0;
}
static int smc_info(const char *key, UInt32 *size, char type[5]) {
  SMCKeyData in = {0}, out;
  in.key = k4(key); in.data8 = SMC_READ_KEYINFO;
  if (!smc_call(&in, &out)) return 0;
  *size = out.keyInfo.dataSize; s4(out.keyInfo.dataType, type);
  return 1;
}
static int smc_read(const char *key, double *val) {
  SMCKeyData in = {0}, out; UInt32 size; char type[5];
  if (!smc_info(key, &size, type)) return 0;
  in.key = k4(key); in.keyInfo.dataSize = size; in.data8 = SMC_READ_BYTES;
  if (!smc_call(&in, &out)) return 0;
  unsigned char *b = out.bytes;
  if (!strcmp(type, "flt ") && size == 4) { float f; memcpy(&f, b, 4); *val = f; return 1; }
  if (!strcmp(type, "ui8 ")) { *val = b[0]; return 1; }
  if (!strcmp(type, "ui16")) { *val = (b[0] << 8) | b[1]; return 1; }
  if (!strcmp(type, "ui32")) { *val = ((UInt32)b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]; return 1; }
  if (!strcmp(type, "sp78")) { *val = (short)((b[0] << 8) | b[1]) / 256.0; return 1; }
  if (!strcmp(type, "fpe2")) { *val = ((b[0] << 8) | b[1]) / 4.0; return 1; }
  return 0;
}
/* Writes a number in the key's own type. Only used for the fan keys below. */
static int smc_write_num(const char *key, double v) {
  SMCKeyData in = {0}, out; UInt32 size; char type[5];
  if (!smc_info(key, &size, type) || size > 32) return 0;
  in.key = k4(key); in.keyInfo.dataSize = size; in.data8 = SMC_WRITE_BYTES;
  if (!strcmp(type, "flt ") && size == 4) { float f = (float)v; memcpy(in.bytes, &f, 4); }
  else if (!strcmp(type, "ui8 ") && size == 1) in.bytes[0] = (unsigned char)v;
  else if (!strcmp(type, "fpe2") && size == 2) { unsigned int q = (unsigned int)(v * 4); in.bytes[0] = q >> 8; in.bytes[1] = q & 0xff; }
  else return 0;
  return smc_call(&in, &out);
}

/* ---- fan model ---- */
static int nfans = 0;
static double fmin_[4], fmax_[4];
static char mdkey[4][5];          /* F0Md on most Macs, F0md on some */
static double automd[4];          /* the mode value macOS uses for automatic (3 on Apple Silicon, 0 on Intel) */
static int has_ftst = 0;          /* Apple Silicon: Ftst=1 unlocks manual fan control */

static void fans_load(void) {
  double v; char k[8]; UInt32 sz; char ty[5];
  nfans = smc_read("FNum", &v) ? (int)v : 0;
  if (nfans > 4) nfans = 4;
  for (int i = 0; i < nfans; i++) {
    snprintf(k, sizeof k, "F%dMn", i); fmin_[i] = smc_read(k, &v) ? v : 0;
    snprintf(k, sizeof k, "F%dMx", i); fmax_[i] = smc_read(k, &v) ? v : 0;
    snprintf(mdkey[i], 5, "F%dMd", i);
    if (!smc_info(mdkey[i], &sz, ty)) snprintf(mdkey[i], 5, "F%dmd", i);
    automd[i] = (smc_read(mdkey[i], &v) && v != 1) ? v : 0;   /* remember what 'automatic' looks like here */
  }
  has_ftst = smc_info("Ftst", &sz, ty);
}

static int cur_pct = -1;          /* -1 = automatic */
static char last_note[160] = "";

static void fans_auto(const char *why) {
  for (int i = 0; i < nfans; i++) smc_write_num(mdkey[i], automd[i]);
  if (has_ftst) smc_write_num("Ftst", 0);
  cur_pct = -1;
  snprintf(last_note, sizeof last_note, "%s", why);
}
static int write_retry(const char *key, double v, int tries) {
  for (int t = 0; t < tries; t++) {
    if (smc_write_num(key, v)) return 1;
    usleep(100000);
  }
  return 0;
}
static int fans_set(int pct) {
  if (pct < 0) pct = 0;
  if (pct > 100) pct = 100;
  int ok = 1;
  last_note[0] = 0;
  double v;
  /* Apple Silicon: Ftst=1 asks macOS (thermalmonitord) to hand the fans over; that takes a moment,
     so the mode write below is retried for up to 4 seconds. */
  if (has_ftst && !(smc_read("Ftst", &v) && v == 1) && !smc_write_num("Ftst", 1)) {
    snprintf(last_note, sizeof last_note, "macOS refused to unlock fan control (Ftst, error %d)", last_res);
    return 0;
  }
  for (int i = 0; i < nfans; i++) {
    if (fmax_[i] <= 0 || fmax_[i] < fmin_[i]) { ok = 0; continue; }
    double target = fmin_[i] + (fmax_[i] - fmin_[i]) * pct / 100.0;
    if (target < fmin_[i]) target = fmin_[i];
    if (target > fmax_[i]) target = fmax_[i];
    char k[8]; snprintf(k, sizeof k, "F%dTg", i);
    if (!(smc_read(mdkey[i], &v) && v == 1) && !write_retry(mdkey[i], 1, 40)) {
      snprintf(last_note, sizeof last_note, "macOS didn't allow manual fan control (%s, error %d)", mdkey[i], last_res);
      ok = 0; continue;
    }
    if (!write_retry(k, target, 10)) {
      snprintf(last_note, sizeof last_note, "macOS didn't accept the fan speed (%s, error %d)", k, last_res);
      ok = 0;
    }
  }
  cur_pct = pct;
  return ok;
}

/* hottest CPU core, from the SMC's Tp / Te keys (found once at start) */
static char tkeys[64][5]; static int ntk = 0;
static void temps_load(void) {
  double v; int nk = smc_read("#KEY", &v) ? (int)v : 0;
  for (int i = 0; i < nk && i < 4000 && ntk < 64; i++) {
    SMCKeyData in = {0}, out; in.data8 = SMC_READ_INDEX; in.data32 = i;
    if (!smc_call(&in, &out)) continue;
    char name[5]; s4(out.key, name);
    if (name[0] == 'T' && (name[1] == 'p' || name[1] == 'e' || name[1] == 'C')) memcpy(tkeys[ntk++], name, 5);
  }
}
static double hottest(void) {
  double hot = 0, v;
  for (int i = 0; i < ntk; i++) if (smc_read(tkeys[i], &v) && v > 5 && v < 130 && v > hot) hot = v;
  return hot;
}

static void status_json(char *buf, size_t n) {
  int o = snprintf(buf, n, "{\"ok\":true,\"pct\":%d,\"ftst\":%d,\"note\":\"%s\",\"hot\":%.1f,\"fans\":[", cur_pct, has_ftst, last_note, hottest());
  for (int i = 0; i < nfans && o < (int)n; i++) {
    double ac = -1, tg = -1, md = -1; char k[8];
    snprintf(k, sizeof k, "F%dAc", i); smc_read(k, &ac);
    snprintf(k, sizeof k, "F%dTg", i); smc_read(k, &tg);
    smc_read(mdkey[i], &md);
    o += snprintf(buf + o, n - o, "%s{\"id\":%d,\"rpm\":%.0f,\"target\":%.0f,\"mode\":%.0f,\"auto_mode\":%.0f,\"min\":%.0f,\"max\":%.0f}", i ? "," : "", i, ac, tg, md, automd[i], fmin_[i], fmax_[i]);
  }
  if (o < (int)n) snprintf(buf + o, n - o, "]}\n");
}

static volatile sig_atomic_t stop = 0;
static void on_sig(int s) { (void)s; stop = 1; }

static int daemon_main(const char *path, uid_t uid) {
  if (geteuid() != 0) { fprintf(stderr, "needs root\n"); return 2; }
  if (strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) { fprintf(stderr, "socket path too long\n"); return 2; }
  if (!smc_open()) { fprintf(stderr, "cannot open AppleSMC\n"); return 3; }
  fans_load();
  IOServiceClose(smc); smc = 0;
  if (!nfans) { fprintf(stderr, "this Mac has no fans\n"); return 3; }

  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un a = {0}; a.sun_family = AF_UNIX; strcpy(a.sun_path, path);
  unlink(path);
  mode_t old = umask(077);
  if (bind(s, (struct sockaddr *)&a, sizeof a) < 0) { perror("bind"); return 4; }
  umask(old);
  chown(path, uid, (gid_t)-1); chmod(path, 0600);
  listen(s, 4);

  /* detach, so the password prompt that started us can return */
  pid_t pid = fork();
  if (pid < 0) return 5;
  if (pid > 0) { printf("started\n"); return 0; }
  setsid();
  freopen("/dev/null", "r", stdin); freopen("/dev/null", "w", stdout); freopen("/dev/null", "w", stderr);
  /* IOKit connections are mach ports, which a forked child doesn't inherit: open the SMC here */
  if (!smc_open()) { unlink(path); return 3; }
  fans_load(); temps_load();
  signal(SIGTERM, on_sig); signal(SIGINT, on_sig); signal(SIGHUP, on_sig); signal(SIGPIPE, SIG_IGN);

  time_t last_ping = time(NULL), last_apply = 0;
  char buf[2048];
  while (!stop) {
    fd_set r; FD_ZERO(&r); FD_SET(s, &r);
    struct timeval tv = {2, 0};
    if (select(s + 1, &r, NULL, NULL, &tv) > 0) {
      int c = accept(s, NULL, NULL);
      if (c >= 0) {
        uid_t pu; gid_t pg;
        struct timeval rt = {2, 0}; setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &rt, sizeof rt);
        if (getpeereid(c, &pu, &pg) == 0 && (pu == uid || pu == 0)) {
          char line[64] = {0}; ssize_t n = read(c, line, sizeof line - 1);
          if (n > 0) {
            line[strcspn(line, "\r\n")] = 0;
            last_ping = time(NULL);
            int pct;
            if (!strcmp(line, "auto")) fans_auto("");
            else if (!strcmp(line, "quit")) stop = 1;
            else if (sscanf(line, "set %d", &pct) == 1 && pct >= 0 && pct <= 100) {
              if (!fans_set(pct) && !last_note[0]) snprintf(last_note, sizeof last_note, "macOS refused part of the change (error %d)", last_res);
              last_apply = time(NULL);
            }
            status_json(buf, sizeof buf);
            write(c, buf, strlen(buf));
          }
        }
        close(c);
      }
    }
    time_t now = time(NULL);
    if (now - last_ping > 45) break;                         /* dashboard gone: give control back */
    if (cur_pct >= 0) {
      if (cur_pct < 100 && hottest() >= 95) fans_auto("Switched back to automatic: the processor reached 95 °C");
      else if (now - last_apply >= 5) { fans_set(cur_pct); last_apply = now; }   /* firmware may reset it */
    }
  }
  fans_auto("");
  close(s); unlink(path);
  return 0;
}

int main(int argc, char **argv) {
  if (argc >= 4 && !strcmp(argv[1], "daemon")) return daemon_main(argv[2], (uid_t)atoi(argv[3]));
  if (argc >= 2 && !strcmp(argv[1], "status")) {
    if (!smc_open()) { printf("{\"ok\":false}\n"); return 1; }
    fans_load(); temps_load();
    char buf[2048]; status_json(buf, sizeof buf);
    char out[2200]; snprintf(out, sizeof out, "%.*s,\"mode_key\":\"%s\",\"temp_keys\":%d}\n", (int)strlen(buf) - 2, buf, nfans ? mdkey[0] : "", ntk);
    fputs(out, stdout);
    return 0;
  }
  fprintf(stderr, "usage: fanctl status | fanctl daemon SOCKET UID\n");
  return 64;
}
