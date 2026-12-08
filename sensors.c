// Read-only sensor helper for the cleanup dashboard.
// Prints one JSON object: temperature sensors (IOHID), fans + SMC temps (AppleSMC),
// and cumulative per-core CPU ticks. Writes nothing to the SMC; needs no root.
// Build: clang -O2 -framework IOKit -framework CoreFoundation sensors.c -o sensors
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <IOKit/IOKitLib.h>
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <mach/processor_info.h>
#include <mach/mach_host.h>

/* ---------- IOHID temperature sensors (private but stable API) ---------- */
typedef struct __IOHIDEventSystemClient *IOHIDEventSystemClientRef;
typedef struct __IOHIDServiceClient *IOHIDServiceClientRef;
typedef struct __IOHIDEvent *IOHIDEventRef;
extern IOHIDEventSystemClientRef IOHIDEventSystemClientCreate(CFAllocatorRef);
extern int IOHIDEventSystemClientSetMatching(IOHIDEventSystemClientRef, CFDictionaryRef);
extern CFArrayRef IOHIDEventSystemClientCopyServices(IOHIDEventSystemClientRef);
extern CFTypeRef IOHIDServiceClientCopyProperty(IOHIDServiceClientRef, CFStringRef);
extern IOHIDEventRef IOHIDServiceClientCopyEvent(IOHIDServiceClientRef, int64_t, int32_t, int64_t);
extern double IOHIDEventGetFloatValue(IOHIDEventRef, int32_t);
#define kIOHIDEventTypeTemperature 15

static void json_str(const char *s) {
  putchar('"');
  for (; *s; s++) {
    if (*s == '"' || *s == '\\') { putchar('\\'); putchar(*s); }
    else if ((unsigned char)*s < 0x20) putchar(' ');
    else putchar(*s);
  }
  putchar('"');
}

static void hid_temps(void) {
  printf("\"hid\":[");
  IOHIDEventSystemClientRef sys = IOHIDEventSystemClientCreate(kCFAllocatorDefault);
  if (!sys) { printf("]"); return; }
  int page = 0xff00, usage = 5;
  CFNumberRef p = CFNumberCreate(NULL, kCFNumberIntType, &page), u = CFNumberCreate(NULL, kCFNumberIntType, &usage);
  const void *k[] = {CFSTR("PrimaryUsagePage"), CFSTR("PrimaryUsage")}, *v[] = {p, u};
  CFDictionaryRef match = CFDictionaryCreate(NULL, k, v, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  IOHIDEventSystemClientSetMatching(sys, match);
  CFArrayRef svcs = IOHIDEventSystemClientCopyServices(sys);
  int first = 1;
  if (svcs) {
    for (CFIndex i = 0; i < CFArrayGetCount(svcs); i++) {
      IOHIDServiceClientRef s = (IOHIDServiceClientRef)CFArrayGetValueAtIndex(svcs, i);
      CFStringRef name = IOHIDServiceClientCopyProperty(s, CFSTR("Product"));
      IOHIDEventRef ev = IOHIDServiceClientCopyEvent(s, kIOHIDEventTypeTemperature, 0, 0);
      if (name && ev) {
        double t = IOHIDEventGetFloatValue(ev, kIOHIDEventTypeTemperature << 16);
        char buf[128] = "";
        CFStringGetCString(name, buf, sizeof buf, kCFStringEncodingUTF8);
        if (t > -40 && t < 150) {
          printf("%s{\"name\":", first ? "" : ","); json_str(buf); printf(",\"c\":%.2f}", t); first = 0;
        }
      }
      if (ev) CFRelease(ev);
      if (name) CFRelease(name);
    }
    CFRelease(svcs);
  }
  CFRelease(match); CFRelease(p); CFRelease(u); CFRelease(sys);
  printf("]");
}

/* ---------- AppleSMC (read-only) ---------- */
typedef struct { char major, minor, build, reserved[1]; UInt16 release; } SMCVers;
typedef struct { UInt16 version, length; UInt32 cpuPLimit, gpuPLimit, memPLimit; } SMCPLimit;
typedef struct { UInt32 dataSize, dataType; char dataAttributes; } SMCKeyInfo;
typedef struct {
  UInt32 key; SMCVers vers; SMCPLimit pLimitData; SMCKeyInfo keyInfo;
  char result, status, data8; UInt32 data32; unsigned char bytes[32];
} SMCKeyData;
#define SMC_INDEX 2
#define SMC_READ_BYTES 5
#define SMC_READ_INDEX 8
#define SMC_READ_KEYINFO 9

static io_connect_t smc = 0;
static UInt32 k4(const char *s) { return ((UInt32)s[0] << 24) | ((UInt32)s[1] << 16) | ((UInt32)s[2] << 8) | (UInt32)s[3]; }
static void s4(UInt32 v, char *o) { o[0] = v >> 24; o[1] = v >> 16; o[2] = v >> 8; o[3] = v; o[4] = 0; }

static int smc_call(SMCKeyData *in, SMCKeyData *out) {
  size_t n = sizeof(SMCKeyData);
  memset(out, 0, sizeof *out);
  return IOConnectCallStructMethod(smc, SMC_INDEX, in, sizeof *in, out, &n) == kIOReturnSuccess && out->result == 0;
}

/* Returns 1 and sets *val for numeric types we understand. */
static int smc_read(UInt32 key, double *val, char type[5]) {
  SMCKeyData in = {0}, out;
  in.key = key; in.data8 = SMC_READ_KEYINFO;
  if (!smc_call(&in, &out)) return 0;
  UInt32 size = out.keyInfo.dataSize, dtype = out.keyInfo.dataType;
  s4(dtype, type);
  in.keyInfo.dataSize = size; in.data8 = SMC_READ_BYTES;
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

static void smc_part(void) {
  io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleSMC"));
  if (!svc || IOServiceOpen(svc, mach_task_self(), 0, &smc) != kIOReturnSuccess) {
    if (svc) IOObjectRelease(svc);
    printf(",\"fans\":[],\"smc\":[]"); return;
  }
  IOObjectRelease(svc);
  char type[5], key[8];
  double v;
  /* fans */
  printf(",\"fans\":[");
  int nf = smc_read(k4("FNum"), &v, type) ? (int)v : 0;
  for (int i = 0; i < nf && i < 4; i++) {
    double ac = -1, mn = -1, mx = -1, tg = -1, md = -1;
    snprintf(key, sizeof key, "F%dAc", i); smc_read(k4(key), &ac, type);
    snprintf(key, sizeof key, "F%dMn", i); smc_read(k4(key), &mn, type);
    snprintf(key, sizeof key, "F%dMx", i); smc_read(k4(key), &mx, type);
    snprintf(key, sizeof key, "F%dTg", i); smc_read(k4(key), &tg, type);
    snprintf(key, sizeof key, "F%dMd", i); smc_read(k4(key), &md, type);
    printf("%s{\"id\":%d,\"rpm\":%.0f,\"min\":%.0f,\"max\":%.0f,\"target\":%.0f,\"mode\":%.0f}", i ? "," : "", i, ac, mn, mx, tg, md);
  }
  printf("]");
  /* every temperature key (T...) with a plausible reading */
  printf(",\"smc\":[");
  int nk = smc_read(k4("#KEY"), &v, type) ? (int)v : 0, first = 1;
  for (int i = 0; i < nk && i < 4000; i++) {
    SMCKeyData in = {0}, out;
    in.data8 = SMC_READ_INDEX; in.data32 = i;
    if (!smc_call(&in, &out)) continue;
    char name[5]; s4(out.key, name);
    if (name[0] != 'T') continue;
    if (smc_read(out.key, &v, type) && v > 5 && v < 130) {
      printf("%s{\"key\":", first ? "" : ","); json_str(name); printf(",\"c\":%.2f}", v); first = 0;
    }
  }
  printf("]");
  IOServiceClose(smc);
}

/* ---------- per-core CPU ticks ---------- */
static void cpu_ticks(void) {
  natural_t n = 0; processor_info_array_t info; mach_msg_type_number_t cnt;
  printf(",\"cpu\":[");
  if (host_processor_info(mach_host_self(), PROCESSOR_CPU_LOAD_INFO, &n, &info, &cnt) == KERN_SUCCESS) {
    for (natural_t i = 0; i < n; i++) {
      integer_t *t = info + CPU_STATE_MAX * i;
      printf("%s[%d,%d,%d,%d]", i ? "," : "", t[CPU_STATE_USER], t[CPU_STATE_SYSTEM], t[CPU_STATE_IDLE], t[CPU_STATE_NICE]);
    }
    vm_deallocate(mach_task_self(), (vm_address_t)info, cnt * sizeof(integer_t));
  }
  printf("]");
}

int main(int argc, char **argv) {
  int fast = argc > 1 && !strcmp(argv[1], "--fast");   /* skip the full SMC key scan */
  printf("{");
  hid_temps();
  if (fast) {   /* --fast [KEY ...]: fans plus only the listed SMC temperature keys */
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleSMC"));
    if (svc && IOServiceOpen(svc, mach_task_self(), 0, &smc) == kIOReturnSuccess) {
      char type[5], key[8]; double v;
      printf(",\"smc\":[");
      for (int a = 2, first = 1; a < argc; a++) {
        if (strlen(argv[a]) != 4) continue;
        if (smc_read(k4(argv[a]), &v, type) && v > 5 && v < 130) {
          printf("%s{\"key\":", first ? "" : ","); json_str(argv[a]); printf(",\"c\":%.2f}", v); first = 0;
        }
      }
      printf("]");
      printf(",\"fans\":[");
      int nf = smc_read(k4("FNum"), &v, type) ? (int)v : 0;
      for (int i = 0; i < nf && i < 4; i++) {
        double ac = -1, mn = -1, mx = -1;
        snprintf(key, sizeof key, "F%dAc", i); smc_read(k4(key), &ac, type);
        snprintf(key, sizeof key, "F%dMn", i); smc_read(k4(key), &mn, type);
        snprintf(key, sizeof key, "F%dMx", i); smc_read(k4(key), &mx, type);
        printf("%s{\"id\":%d,\"rpm\":%.0f,\"min\":%.0f,\"max\":%.0f}", i ? "," : "", i, ac, mn, mx);
      }
      printf("]");
      IOServiceClose(smc);
    } else printf(",\"smc\":[],\"fans\":[]");
    if (svc) IOObjectRelease(svc);
  } else {
    smc_part();
  }
  cpu_ticks();
  printf("}\n");
  return 0;
}
