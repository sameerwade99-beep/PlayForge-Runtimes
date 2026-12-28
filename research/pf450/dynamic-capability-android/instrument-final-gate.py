#!/usr/bin/env python3
"""Only bounded first-failing final gate categories; preserve evaluated predicates."""
import pathlib,sys,difflib,re
p=pathlib.Path; root,report=map(p,sys.argv[1:]); diffs=[]; originals={}
def edit(name, replacements):
    path=root/name;a=path.read_text();b=a; originals[name]=a
    for old,new in replacements:
        count=2 if old=='return arr(e,bad,21);' else 1
        assert b.count(old)==count,(name,old,b.count(old))
        b=b.replace(old,new)
    assert b!=a
    diffs.extend(difflib.unified_diff(a.splitlines(True),b.splitlines(True),fromfile="original/"+name,tofile="telemetry/"+name))
    path.write_text(b)
map_name="map-verify.h"
edit(map_name,[
("static bool getmaps(pid_t pid,struct maps*m){",'''/* Numeric first-failure classification only; no path/address/content reporting. */
struct pf_gate{int code,error;};
static void gate_note(struct pf_gate*g,int code,int error){if(g&&!g->code){g->code=code;g->error=error;}}
#define GATE_CHECK(g,expr,code) ((expr)?true:(gate_note((g),(code),0),false))
static bool getmaps_detail(pid_t pid,struct maps*m,struct pf_gate*g){'''),
('FILE*f=fopen(p,"re");if(!f)return false;', 'FILE*f=fopen(p,"re");if(!f){gate_note(g,110,errno);return false;}'),
('if(total>CAP||m->n>=512){ok=false;break;}', 'if(total>CAP||m->n>=512){gate_note(g,111,0);ok=false;break;}'),
('||strlen(r->perm)!=4||(r->perm[1]==\'w\'&&r->perm[2]==\'x\')){ok=false;break;}', '''||strlen(r->perm)!=4){gate_note(g,112,0);ok=false;break;}
        if(r->perm[1]=='w'&&r->perm[2]=='x'){gate_note(g,113,0);ok=false;break;}'''),
('if(strstr(x,"base.apk")||strstr(x,"fixed-pack.data")){ok=false;break;}', 'if(strstr(x,"base.apk")||strstr(x,"fixed-pack.data")){gate_note(g,114,0);ok=false;break;}'),
('if(ferror(f))ok=false;free(line);if(fclose(f))ok=false;return ok&&m->n;', 'if(ferror(f)){gate_note(g,115,errno);ok=false;}free(line);if(fclose(f)){gate_note(g,116,errno);ok=false;}if(ok&&!m->n)gate_note(g,117,0);return ok&&m->n;'),
('static bool exact_rw(const struct maps*m,uint64_t addr,uint64_t len,uint64_t off){', '''static bool getmaps(pid_t pid,struct maps*m){return getmaps_detail(pid,m,NULL);}
static bool exact_rw_detail(const struct maps*m,uint64_t addr,uint64_t len,uint64_t off,struct pf_gate*g,int code){'''),
('if(!addr||(addr&4095)||len>UINT64_MAX-addr)return false;','if(!addr||(addr&4095)||len>UINT64_MAX-addr){gate_note(g,code,0);return false;}'),
('if(found||r->lo!=addr||r->hi-addr!=len||r->off!=off||strcmp(r->perm,"rw-s"))return false;found=true;}}return found;', '''if(found||r->lo!=addr||r->hi-addr!=len){gate_note(g,code+1,0);return false;}
        if(r->off!=off){gate_note(g,code+2,0);return false;}if(strcmp(r->perm,"rw-s")){gate_note(g,code+3,0);return false;}found=true;}}if(!found)gate_note(g,code+4,0);return found;'''),
('static bool data_range(','''static bool exact_rw(const struct maps*m,uint64_t addr,uint64_t len,uint64_t off){return exact_rw_detail(m,addr,len,off,NULL,0);}
static bool data_range(''')])
supervisor="native-supervisor.c"
edit(supervisor,[
('int outcome,stage,error,pid[2]', 'int outcome,stage,error,gate_role,gate_code,gate_errno,pid[2]'),
('static bool post_fds(const struct child*c,int role,const struct identity*client,mode_t scratch_type){','static bool post_fds(const struct child*c,int role,const struct identity*client,mode_t scratch_type,struct pf_gate*g){'),
('DIR*d=opendir(dir);if(!d)return false;','DIR*d=opendir(dir);if(!d){gate_note(g,150,errno);return false;}'),
('if(*end||fd<0||fd>255||++total>16){ok=false;break;}','if(*end||fd<0||fd>255||++total>16){gate_note(g,151,0);ok=false;break;}'),
('if(q<=0||q>=(ssize_t)sizeof(target)-1){ok=false;break;}','if(q<=0||q>=(ssize_t)sizeof(target)-1){gate_note(g,152,q<0?errno:0);ok=false;break;}'),
('if(stat(p,&st)){ok=false;break;}','if(stat(p,&st)){gate_note(g,153,errno);ok=false;break;}'),
('if(equal(x,c->known[3])){ok=false;break;}','if(equal(x,c->known[3])){gate_note(g,154,0);ok=false;break;}'),
('if(!equal(x,c->known[fd])){ok=false;break;}','if(!equal(x,c->known[fd])){gate_note(g,155,0);ok=false;break;}'),
('if(x.type!=scratch_type){ok=false;break;}','if(x.type!=scratch_type){gate_note(g,156,0);ok=false;break;}'),
('else{ok=false;break;}errno=0;','else{gate_note(g,157,0);ok=false;break;}errno=0;'),
('if(errno)ok=false;if(closedir(d))ok=false;unsigned expected=role?0x37:0x3f7;return ok&&known==expected&&imports==(role?3:0);','if(errno){gate_note(g,158,errno);ok=false;}if(closedir(d)){gate_note(g,159,errno);ok=false;}unsigned expected=role?0x37:0x3f7;return ok&&GATE_CHECK(g,known==expected,160)&&GATE_CHECK(g,imports==(role?3:0),161);'),
('static bool dynamic_maps(const struct child*c,int role,const unsigned char*pack,const struct identity*client,mode_t scratch_type){','static bool dynamic_maps(const struct child*c,int role,const unsigned char*pack,const struct identity*client,mode_t scratch_type,struct pf_gate*g){'),
('meta=0;struct maps*m=calloc(1,sizeof(*m));if(!m)return false;','meta=0;struct maps*m=calloc(1,sizeof(*m));if(!m){gate_note(g,100,errno);return false;}'),
('''bool ok=line_number(c->eb,"PF450_DYN_HOST_GUEST_BASE=0x",&base)&&line_number(c->eb,"PF450_DYN_MAIN_BIAS=0x",&main)&&line_number(c->eb,"PF450_DYN_INTERP_BIAS=0x",&interp)&&line_number(c->eb,"PF450_DYN_SCRATCH_ADDR=0x",&scratch)&&line_number(c->eb,"PF450_DYN_ANDROID_META_ADDR=0x",&meta)&&main<=UINT64_MAX-base&&interp<=UINT64_MAX-base&&scratch<=UINT64_MAX-base&&
        getmaps(c->pid,m)&&elf_maps(m,pack+(role?PF_CLIENT_SIZE:0),role?PF_SERVER_SIZE:PF_CLIENT_SIZE,base+main)&&elf_maps(m,pack+PF_CLIENT_SIZE+PF_SERVER_SIZE,PF_INTERP_SIZE,base+interp)&&dso_maps(m,c->eb,base)&&exact_rw(m,base+scratch,4096,0)&&exact_rw(m,meta,4096,4096)&&split_wx(m)&&post_fds(c,role,client,scratch_type);''','''bool ok=GATE_CHECK(g,line_number(c->eb,"PF450_DYN_HOST_GUEST_BASE=0x",&base),101)&&GATE_CHECK(g,line_number(c->eb,"PF450_DYN_MAIN_BIAS=0x",&main),102)&&GATE_CHECK(g,line_number(c->eb,"PF450_DYN_INTERP_BIAS=0x",&interp),103)&&GATE_CHECK(g,line_number(c->eb,"PF450_DYN_SCRATCH_ADDR=0x",&scratch),104)&&GATE_CHECK(g,line_number(c->eb,"PF450_DYN_ANDROID_META_ADDR=0x",&meta),105)&&GATE_CHECK(g,main<=UINT64_MAX-base&&interp<=UINT64_MAX-base&&scratch<=UINT64_MAX-base,106)&&
        getmaps_detail(c->pid,m,g)&&GATE_CHECK(g,elf_maps(m,pack+(role?PF_CLIENT_SIZE:0),role?PF_SERVER_SIZE:PF_CLIENT_SIZE,base+main),120)&&GATE_CHECK(g,elf_maps(m,pack+PF_CLIENT_SIZE+PF_SERVER_SIZE,PF_INTERP_SIZE,base+interp),121)&&GATE_CHECK(g,dso_maps(m,c->eb,base),122)&&exact_rw_detail(m,base+scratch,4096,0,g,130)&&exact_rw_detail(m,meta,4096,4096,g,135)&&GATE_CHECK(g,split_wx(m),140)&&post_fds(c,role,client,scratch_type,g);'''),
('.stage=ST_INPUT,.pid=', '.stage=ST_INPUT,.gate_role=-1,.pid='),
('for(int i=0;i<2;i++)if(!(r.maps[i]=dynamic_maps(&c[i],i,pack,c[0].known,st.st_mode&S_IFMT)))goto done;', 'for(int i=0;i<2;i++){struct pf_gate g={0};if(!(r.maps[i]=dynamic_maps(&c[i],i,pack,c[0].known,st.st_mode&S_IFMT,&g))){r.gate_role=i;r.gate_code=g.code;r.gate_errno=g.error;goto done;}}')])
edit("jni.c",[
("jint bad[21]={5,0,0,-1,-1,-1,-1};","jint bad[24]={5,0,0,-1,-1,-1,-1,[21]=-1};"),
("return arr(e,bad,21);","return arr(e,bad,24);"),
("jint v[21]={","jint v[24]={"),
("r.typed,r.source_closed};return arr(e,v,21);","r.typed,r.source_closed,r.gate_role,r.gate_code,r.gate_errno};return arr(e,v,24);")])
java="java/com/playforge/pf450/dynamicresearch/"
edit(java+"MainActivity.java",[
("v.values.length==21","v.values.length==24"),
('            log("PF450_DYN_ANDROID_ALIAS alias="+r[14]', '            log("PF450_DYN_FINAL_GATE role="+r[21]+" code="+r[22]+" syscall_errno="+r[23]);\n            log("PF450_DYN_ANDROID_ALIAS alias="+r[14]')])
edit(java+"PhaseGate.java",[("r.length!=21","r.length!=24")])
path=java+"ProbeService.java"
edit(path,[("int[] result=new int[21];result[0]=5;","int[] result=new int[24];result[21]=-1;result[0]=5;"),
("result=new int[21];result[0]=5;","result=new int[24];result[21]=-1;result[0]=5;"),
("send.length!=21","send.length!=24")])
(report/"final-gate-telemetry.diff").write_text("".join(diffs))
td=report.parent/"telemetry-tests";td.mkdir()
old=originals["map-verify.h"]
new=(root/"map-verify.h").read_text()
for label,body in [("old",old),("new",new)]:
    names=("row","maps","getmaps","exact_rw","data_range","split_wx") if label=="old" else ("row","maps","getmaps","exact_rw","data_range","split_wx","getmaps_detail","exact_rw_detail")
    for name in names:
        body=re.sub(r"\b"+name+r"\b",lambda m:label+"_"+m.group(),body)
    body=body.replace("/"+label+"_maps","/maps").replace("PF450_DYNAMIC_MAP_VERIFY_H",label.upper()+"_MAP_VERIFY_H")
    body=body.replace('fopen(p,"re")','fixture_fopen(p,"re")')
    (td/(label+"-map.h")).write_text(body)
for label,body in [("old",originals[supervisor]),("new",(root/supervisor).read_text())]:
    body=body[body.index("static bool post_fds("):body.index("static bool dynamic_maps(")]
    body=body.replace("post_fds(",label+"_post_fds(")
    for f in ("opendir","readdir","readlink","stat","closedir"):
        body=body.replace(f+"(","fixture_"+f+"(")
    (td/(label+"-fd.h")).write_text(body)
print("PF450_TELEMETRY_ONLY_EXACT_SOURCE_DIFF_AND_PAIRED_FIXTURES_PREPARED")

