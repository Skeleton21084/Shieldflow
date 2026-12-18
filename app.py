from flask import Flask, render_template, request, jsonify
from datetime import datetime
from collections import defaultdict
from threading import Lock
app=Flask(__name__)
app.secret_key="local-demo-only"
events=[]; failures=defaultdict(list); blocked={}; lock=Lock()
MAX_FAILURES=5; WINDOW=60; BLOCK=45
def stamp(): return datetime.now().strftime("%H:%M:%S")
@app.route("/")
def dashboard():
    with lock:
        data=list(reversed(events[-30:]))
        high=sum(e["severity"]=="HIGH" for e in events)
        medium=sum(e["severity"]=="MEDIUM" for e in events)
    return render_template("dashboard.html",events=data,high=high,medium=medium,total=len(events))
@app.route("/login",methods=["GET","POST"])
def login():
    if request.method=="GET": return render_template("login.html",message=None)
    username=request.form.get("username","demo_user")[:50]
    ip=request.remote_addr or "local"
    with lock:
        now=datetime.now().timestamp()
        if blocked.get(ip,0)>now:
            msg="Too many attempts. The demo has temporarily throttled this source."
            return render_template("login.html",message=msg),429
        recent=[t for t in failures[ip] if now-t<WINDOW]; recent.append(now); failures[ip]=recent
        if len(recent)>=MAX_FAILURES:
            blocked[ip]=now+BLOCK
            events.append(dict(time=stamp(),type="LOGIN ABUSE",severity="HIGH",endpoint="/login",
              description=f"{len(recent)} repeated failed logins for demo account '{username}'",
              recommendation="Throttle attempts, review activity and enable MFA."))
            msg="SHIELDFLOW ALERT: repeated failed logins detected. Demo source temporarily throttled."
        else:
            events.append(dict(time=stamp(),type="FAILED LOGIN",severity="MEDIUM",endpoint="/login",
              description=f"Failed login for demo account '{username}'",
              recommendation="Monitor repeated failures and review authentication controls."))
            msg="Demo login failed. This page accepts no credentials."
    return render_template("login.html",message=msg),401

@app.route("/comment", methods=["POST"])
def comment():
    # Controlled XSS-awareness demo: input is inspected as text and never executed.
    content = request.form.get("comment", "")[:500]
    suspicious = "<script" in content.lower() or "javascript:" in content.lower() or "onerror=" in content.lower()
    if suspicious:
        with lock:
            events.append(dict(
                time=stamp(),
                type="POSSIBLE XSS",
                severity="HIGH",
                endpoint="/comment",
                description="Script-like markup was submitted in the demo comment field.",
                recommendation="HTML-escape output, validate input, use a Content Security Policy, and review unsafe rendering."
            ))
        return "ShieldFlow demo: suspicious markup detected and safely recorded as text.", 200

    with lock:
        events.append(dict(
            time=stamp(),
            type="COMMENT SUBMITTED",
            severity="LOW",
            endpoint="/comment",
            description="A normal demo comment was submitted.",
            recommendation="Continue monitoring user-submitted content."
        ))
    return "ShieldFlow demo: comment received.", 200

@app.route("/api/events")
def api_events():
    with lock: return jsonify(list(reversed(events[-30:])))
@app.route("/api/reset",methods=["POST"])
def reset():
    with lock: events.clear(); failures.clear(); blocked.clear()
    return jsonify({"ok":True})
if __name__=="__main__":
    print("Open http://127.0.0.1:5000")
    app.run(host="127.0.0.1",port=5000,debug=False)
