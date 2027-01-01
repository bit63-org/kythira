#!/usr/bin/env python3
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Record Redis's own LOLWUT pictures and latency graphs.

Writes services/redis/tests/golden/redis/lolwut_vectors.txt, which
redis_server_surface_unit_test replays through redis_lolwut.hpp and
redis_latency.hpp (.kiro/specs/redis-general-data-types/ task 45).

Both pictures are random in Redis (libc rand()), so no server call can be
compared. Instead this script compiles Redis's own drawing functions
(lolwut.c, lolwut5.c, lolwut6.c and sparkline.c, copied function by
function from a Redis source tree) with a few lines of shims, seeds
rand() with each case's seed, and records a 64-bit FNV-1a fingerprint of
each output. The test draws with the same libc rand() (glibc only) and
compares fingerprints.

Usage:
    generate_lolwut_vectors.py REDIS_SRC OUT

REDIS_SRC is a Redis 7.4 checkout's src/ directory. Needs gcc.
"""

import os
import random
import subprocess
import sys
import tempfile

SHIM = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdarg.h>
#define zmalloc malloc
#define zfree free
#define zrealloc realloc
typedef char *sds;
static sds sdsempty(void){sds s=malloc(1);s[0]=0;return s;}
static sds sdscatlen(sds s,const char*t,size_t n){size_t l=strlen(s);s=realloc(s,l+n+1);memcpy(s+l,t,n);s[l+n]=0;return s;}
static sds sdscat(sds s,const char*t){return sdscatlen(s,t,strlen(t));}
static sds sdscatprintf(sds s,const char*f,...){char b[256];va_list a;va_start(a,f);vsnprintf(b,sizeof b,f,a);va_end(a);return sdscat(s,b);}
static char*zstrdup(const char*s){return strdup(s);}
typedef struct lwCanvas { int width; int height; char *pixels; } lwCanvas;
struct sample { double value; char *label; };
struct sequence { int length; int labels; struct sample *samples; double min; double max; };
#define SPARKLINE_FILL 1
#define SPARKLINE_LOG_SCALE 2
"""

MAIN = r"""
static unsigned long long fnv(const char *s){unsigned long long h=14695981039346656037ULL;for(;*s;s++){h^=(unsigned char)*s;h*=1099511628211ULL;}return h;}
int main(int argc,char**argv){
  int v=atoi(argv[1]); srand(atoi(argv[2])); sds r;
  if(v==5){ lwCanvas*c=lwDrawSchotter(atoi(argv[3]),atoi(argv[4]),atoi(argv[5])); r=renderCanvas5(c); }
  else if(v==6){ lwCanvas*c=lwCreateCanvas(atoi(argv[3]),atoi(argv[4]),3); generateSkyline(c); r=renderCanvas6(c); }
  else { int n=atoi(argv[3]), mod=atoi(argv[4]); struct sequence*q=createSparklineSequence();
    for(int i=0;i<n;i++){ char b[16]; int x=rand()%mod; snprintf(b,16,"%ds",rand()%200); sparklineSequenceAddSample(q,x,(rand()%3)?b:NULL);}
    r=sparklineRender(sdsempty(),q,atoi(argv[5]),4,SPARKLINE_FILL); }
  printf("%016llx\n", fnv(r)); return 0; }
"""


def function(path, start):
    """The function of `path` whose definition starts with `start`."""
    out, on = [], False
    for line in open(path, encoding="utf-8"):
        if line.startswith(start):
            on = True
        if on:
            out.append(line)
            if line.startswith("}"):
                break
    if not out:
        sys.exit(f"{path}: no function starting {start!r}")
    return "".join(out)


def block(path, start, end):
    out, on = [], False
    for line in open(path, encoding="utf-8"):
        if line.startswith(start):
            on = True
        if on:
            out.append(line)
            if line.startswith(end):
                break
    return "".join(out)


def main():
    src, out_path = sys.argv[1], sys.argv[2]
    lw, lw5, lw6, sp = (os.path.join(src, f) for f in
                        ("lolwut.c", "lolwut5.c", "lolwut6.c", "sparkline.c"))
    code = SHIM
    for start in ("lwCanvas *lwCreateCanvas", "void lwDrawPixel", "int lwGetPixel",
                  "void lwDrawLine", "void lwDrawSquare"):
        code += function(lw, start)
    code += function(lw5, "void lwTranslatePixelsGroup")
    code += function(lw5, "lwCanvas *lwDrawSchotter")
    code += function(lw5, "static sds renderCanvas").replace("renderCanvas", "renderCanvas5")
    code += function(lw6, "static sds renderCanvas").replace("renderCanvas", "renderCanvas6")
    code += block(lw6, "struct skyscraper {", "};")
    code += function(lw6, "void generateSkyscraper")
    code += function(lw6, "void generateSkyline")
    code += block(sp, "static char charset[]", "static int label_margin_top")
    for start in ("struct sequence *createSparklineSequence", "void sparklineSequenceAddSample",
                  "sds sparklineRenderRange", "sds sparklineRender("):
        code += function(sp, start)
    code += MAIN
    with tempfile.TemporaryDirectory() as tmp:
        c = os.path.join(tmp, "ref.c")
        exe = os.path.join(tmp, "ref")
        with open(c, "w", encoding="utf-8") as f:
            f.write(code)
        subprocess.run(["gcc", "-O1", "-o", exe, c, "-lm"], check=True)
        rng = random.Random(45)
        cases = []
        for seed in range(1, 41):
            cases.append(["5", str(seed), "66", "8", "12"])
            cases.append(["5", str(seed), str(rng.randint(1, 300)), str(rng.randint(1, 40)),
                          str(rng.randint(1, 40))])
            cases.append(["6", str(seed), "80", "20"])
            cases.append(["6", str(seed), str(rng.randint(1, 300)), str(rng.randint(1, 120))])
            cases.append(["spark", str(seed), str(rng.randint(1, 160)),
                          str(rng.choice([1, 2, 5, 100, 5000])), str(rng.choice([20, 80]))])
        lines = []
        for case in cases:
            arg = ["7" if case[0] == "spark" else case[0]] + case[1:]
            fp = subprocess.run([exe] + arg, check=True, capture_output=True,
                                text=True).stdout.strip()
            lines.append(" ".join(case + [fp]))
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("# Copyright (c) 2027 Clark Rawlins\n"
                "# SPDX-License-Identifier: Apache-2.0\n\n")
        f.write("# Fingerprints (64-bit FNV-1a) of Redis 7.4's own LOLWUT 5 and 6\n"
                "# pictures and latency graph sparklines, drawn with libc rand()\n"
                "# seeded by the second field (tools/generate_lolwut_vectors.py).\n"
                "# 5 seed cols per_row per_col fp | 6 seed cols rows fp |\n"
                "# spark seed samples modulus columns fp\n")
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
