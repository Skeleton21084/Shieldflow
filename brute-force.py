"""Small, fixed login-abuse simulation. Localhost only; dummy credentials only."""
import time, requests
TARGET="http://127.0.0.1:5000/login"
def main():
    print("ShieldFlow controlled demo ->",TARGET)
    s=requests.Session()
    for n in range(1,8):
        try:
            r=s.post(TARGET,data={"username":"demo_user","password":"dummy-not-real"},timeout=3)
            print(f"Dummy attempt {n}: HTTP {r.status_code}")
            if r.status_code==429:
                print("Application throttled further attempts."); break
        except requests.RequestException as e:
            print("Could not reach local demo. Start app.py first."); print(e); return
        time.sleep(.35)
    print("View the alert at http://127.0.0.1:5000")
if __name__=="__main__": main()
