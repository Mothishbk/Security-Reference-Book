#!/usr/bin/env python3
import os, re, json, glob, subprocess, html as _html

SRC = "/mnt/user-data/outputs/Security-Reference-Book/content/01-web-appsec"
files = sorted(glob.glob(os.path.join(SRC, "*.md")))

# Build combined, stripping control comments
parts_md = []
for f in files:
    s = open(f, encoding="utf-8").read()
    s = re.sub(r"<!--\s*status:[^>]*-->\s*", "", s).strip()
    parts_md.append(s)
combined = "\n\n".join(parts_md)

# Split into sections: H1 (# ) => group; H2 (## ) => page under current group.
lines = combined.splitlines()
groups = []          # [{title, id, intro_md, pages:[{title,id,md}]}]
cur_g = None
cur_p = None
buf = []
in_fence = False
fence_char = ""
fence_len = 0

def slug_from(title, explicit):
    if explicit: return explicit
    s = re.sub(r"[^a-z0-9]+","-", title.lower()).strip("-")
    return s or "sec"

def push_page():
    global cur_p
    if cur_p is not None:
        cur_p["md"] = "\n".join(buf).strip()
        cur_g["pages"].append(cur_p)
        cur_p = None

def push_group_intro():
    # text accumulated directly under a group heading before first page
    cur_g["intro_md"] = "\n".join(buf).strip()

for ln in lines:
    st = ln.strip()
    fm = re.match(r"^([`~]{3,})(.*)$", st)
    if not in_fence and fm:
        in_fence = True; fence_char = fm.group(1)[0]; fence_len = len(fm.group(1))
        buf.append(ln); continue
    if in_fence:
        if re.fullmatch(re.escape(fence_char) + "{%d,}" % fence_len, st):
            in_fence = False
        buf.append(ln); continue
    m1 = re.match(r"^# (?!#)(.*)", ln)
    m2 = re.match(r"^## (?!#)(.*)", ln)
    if m1:
        # close previous page + group
        if cur_g is not None:
            if cur_p is not None: push_page()
            else: push_group_intro()
            groups.append(cur_g)
        title = m1.group(1)
        exp = re.search(r"\{#([a-z0-9-]+)\}", title)
        title = re.sub(r"\s*\{#.*\}","",title).strip()
        cur_g = {"title": title, "id": slug_from(title, exp.group(1) if exp else None),
                 "intro_md":"", "pages":[]}
        cur_p = None; buf = []
    elif m2:
        if cur_p is not None: push_page()
        else:
            if cur_g and not cur_g["pages"]: cur_g["intro_md"] = "\n".join(buf).strip()
        title = m2.group(1)
        exp = re.search(r"\{#([a-z0-9-]+)\}", title)
        aid = exp.group(1) if exp else None
        title = re.sub(r"\s*\{#.*\}","",title).strip()
        cur_p = {"title": title, "id": slug_from(title, aid), "md":""}
        buf = []
    else:
        buf.append(ln)
# flush tail
if cur_g is not None:
    if cur_p is not None: push_page()
    elif not cur_g["pages"]: cur_g["intro_md"] = "\n".join(buf).strip()
    groups.append(cur_g)

# drop the very first group if it's just the stream title with no content
def md2html(md):
    if not md.strip(): return ""
    r = subprocess.run(["pandoc","-f","gfm","-t","html","--no-highlight","--wrap=none"],
                       input=md, capture_output=True, text=True)
    h = r.stdout
    # rewrite internal #anchor links to data-nav for client routing
    h = re.sub(r'href="#([a-z0-9-]+)"', r'href="#\1" class="xref" data-nav="\1"', h)
    # wrap tables in a horizontal-scroll container so wide tables don't overflow on mobile
    h = re.sub(r'(<table\b.*?</table>)', r'<div class="tablewrap">\1</div>', h, flags=re.S)
    # ---- classify blockquotes into distinct callouts (danger vs meta vs note vs warn) ----
    def _bq(m):
        inner = m.group(1)
        text = re.sub(r'<[^>]+>', '', inner)
        low = text.lower()
        if ('⚠' in text or '🔴' in text) and re.search(r'lab|authoris|authoriz|destructive|do not run|never run|production', low):
            cls = 'cal cal-danger'
        elif 'conflict' in low or '⚠' in text:
            cls = 'cal cal-warn'
        elif ('class="tag"' in inner) or ('prereqs' in low) or ('teaches back' in low) or ('level' in low and 'goal' in low):
            cls = 'cal cal-meta'
        else:
            cls = 'cal cal-note'
        return '<blockquote class="%s">%s</blockquote>' % (cls, inner)
    h = re.sub(r'<blockquote>(.*?)</blockquote>', _bq, h, flags=re.S)
    # ---- priority markers -> coloured badges ----
    for emo, lab, cls in [('🔴', 'P1', 'pri-1'), ('🟠', 'P2', 'pri-2'), ('🟡', 'P3', 'pri-3')]:
        h = re.sub(emo + r'\s*<strong>' + lab + r'</strong>',
                   '<span class="pri %s">%s</span>' % (cls, lab), h)
    # ---- colour-code tag pills by name (web pentest vs red team etc.) ----
    def _tag(m):
        name = m.group(1)
        return '<span class="tag tag-%s"><code>[%s]</code></span>' % (name.lower(), name)
    h = re.sub(r'<span class="tag">\s*<code>\[([A-Za-z0-9]+)\]</code>\s*</span>', _tag, h)
    return h

def fam_of(pid):
    m = re.match(r'web-([a-z]+)', pid or '')
    k = m.group(1) if m else ''
    if k == 'api': return 'iam'
    return k if k in ('inj', 'srv', 'cli', 'iam', 'log') else 'core'

def plain(md):
    t = re.sub(r"[#>*`\|\-]", " ", md)
    t = re.sub(r"\s+"," ", t)
    return t[:4000]

out_groups = []
for g in groups:
    if not g["pages"] and not g["intro_md"]: continue
    pages = []
    if g["intro_md"]:
        pages.append({"title":"Overview","id":g["id"],"html":md2html(g["intro_md"]),"text":plain(g["intro_md"]),"overview":True,"fam":fam_of(g["id"])})
    for p in g["pages"]:
        pages.append({"title":p["title"],"id":p["id"],"html":md2html(p["md"]),"text":plain(p["md"]),"fam":fam_of(p["id"])})
    out_groups.append({"title":g["title"],"id":g["id"],"pages":pages})

data = {"stream":"Web & Red-Team Pentest","streamNo":"01","groups":out_groups}
json.dump(data, open("/home/claude/srb_data.json","w"), ensure_ascii=False)
np = sum(len(g["pages"]) for g in out_groups)
print("groups:", len(out_groups), "pages:", np)
for g in out_groups: print("  -", g["title"], f'({len(g["pages"])})')
