"""
ShieldFlow XSS-awareness simulator.
Sends harmless script-like text ONLY to the local ShieldFlow demo.
The payload is never executed; the Flask app records a detection event.
"""
import requests

TARGET = "http://127.0.0.1:5000/comment"

# Inert demonstration string: sent as form text, never rendered as executable HTML.
DEMO_TEXT = "<script>alert('ShieldFlow XSS demo')</script>"

def main():
    print("[*] ShieldFlow local XSS-awareness simulation")
    print(f"[*] Target: {TARGET}")
    print("[*] Sending harmless script-like text to the local demo endpoint...")
    try:
        response = requests.post(
            TARGET,
            data={"comment": DEMO_TEXT},
            timeout=5
        )
        print(f"[+] HTTP status: {response.status_code}")
        print(f"[+] Server response: {response.text}")
        print("[+] Open the ShieldFlow dashboard to view the POSSIBLE XSS event.")
    except requests.exceptions.ConnectionError:
        print("[!] Cannot connect. Start the Flask app first with: python app.py")
    except requests.exceptions.RequestException as exc:
        print(f"[!] Request failed: {exc}")

if __name__ == "__main__":
    main()
