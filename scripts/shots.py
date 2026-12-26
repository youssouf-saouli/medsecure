"""Retake README screenshots. Start the app first:  cd medsecure && PORT=5077 python app.py
Then: python scripts/shots.py docs/screenshots  (pauses to respect the 5/min login rate limit)."""
import sys, time
from playwright.sync_api import sync_playwright
B="http://127.0.0.1:5077"; out=sys.argv[1] if len(sys.argv) > 1 else "docs/screenshots"
n=[0]
def tick(k=1):
    n[0]+=k
    if n[0]>=5: time.sleep(62); n[0]=k
with sync_playwright() as p:
    br=p.chromium.launch()
    for dev,vp in [("desktop",dict(width=1440,height=900)),("mobile",dict(width=390,height=844))]:
        for lang in ["en","fr"]:
            for user,pw,pages in [("admin.sys","cedar-system-74",["audit"]),("dr.martin","lilac-martin-58",["patients","record","ml"])]:
                c=br.new_context(viewport=vp,device_scale_factor=1); pg=c.new_page()
                pg.goto(B+f"/lang/{lang}"); pg.goto(B+"/login")
                tick(2 if (user=="admin.sys" and dev=="desktop") else 1)
                if user=="admin.sys" and dev=="desktop": pg.fill("#username","guest"); pg.fill("#password","x"); pg.click("button[type=submit]")
                pg.wait_for_timeout(1900)
                if user=="dr.martin": pg.screenshot(path=f"{out}/{dev}-{lang}-login.png")
                pg.fill("#username",user); pg.fill("#password",pw); pg.click("button[type=submit]")
                for name in pages:
                    if dev=="mobile" and name in ("audit","ml"): continue
                    url={"patients":"/patients","record":"/patient/1","ml":"/risk","audit":"/audit"}[name]
                    pg.goto(B+url)
                    if name=="ml": pg.click("form.inputs button")
                    pg.wait_for_timeout(1900)
                    pg.screenshot(path=f"{out}/{dev}-{lang}-{name}.png",full_page=(dev=="desktop"))
                c.close()
    br.close()
