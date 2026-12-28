#!/usr/bin/env python3
import pathlib,sys,difflib
root,report=map(pathlib.Path,sys.argv[1:])
p=root/"native-supervisor.c";original=p.read_text()
start=original.index("static bool dynamic_maps(");end=original.index("static bool consume(",start)
a=original[start:end];b=a
before="struct maps*m=calloc(1,sizeof(*m));if(!m){gate_note(g,100,errno);return false;}"
after=before+"""
    /* At the final gate only, canonicalize exact known fixed engine records.
     * Original mapping, permission and descriptor validators are unchanged. */
    if(!c->used_err||c->used_err>CAP){gate_note(g,107,0);free(m);return false;}
    char*records=malloc(c->used_err+1);if(!records){gate_note(g,100,errno);free(m);return false;}
    if(!pf450_canonical_fixed_markers(c->eb,c->used_err,records,c->used_err+1)){gate_note(g,107,0);free(records);free(m);return false;}"""
assert b.count(before)==1 and b.count("line_number(c->eb,")==5 and b.count("dso_maps(m,c->eb,base)")==1 and b.count("free(m);return ok;")==1
b=b.replace(before,after).replace("line_number(c->eb,","line_number(records,").replace("dso_maps(m,c->eb,base)","dso_maps(m,records,base)").replace("free(m);return ok;","free(records);free(m);return ok;")
assert b.replace(after,before).replace("line_number(records,","line_number(c->eb,").replace("dso_maps(m,records,base)","dso_maps(m,c->eb,base)").replace("free(records);free(m);return ok;","free(m);return ok;")==a
s=original[:start]+b+original[end:]
marker='#include "map-verify.h"'
assert s.count(marker)==1
s=s.replace(marker,marker+'\n#include "canonical-markers.h"')
assert s.replace(marker+'\n#include "canonical-markers.h"',marker)==original[:start]+b+original[end:]
p.write_text(s)
(report/"canonical-marker-only.diff").write_text("".join(difflib.unified_diff(original.splitlines(True),s.splitlines(True),fromfile="telemetry-supervisor",tofile="canonical-marker-supervisor")))
# Test the ORIGINAL line_number/dso_maps parser, unchanged from reviewed code.
line=original[original.index("static bool line_number("):original.index("static bool exact_line(")]
dso=original[original.index("static bool dso_maps("):original.index("/* Strict exact child FD inventory")]
td=report.parent/"telemetry-tests"
(td/"original-marker-parser.h").write_text(line+dso)
print("PF450_CANONICAL_MARKER_ONLY_EXACT_REVERSE_DIFF_OK")
