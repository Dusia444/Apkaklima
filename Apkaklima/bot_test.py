import requests
import time

BASE_URL = "http://127.0.0.1:5000"

def test_honeypot():
    print("\n[TEST 1] Pułapka na boty (Honeypot)...")
    res = requests.post(f"{BASE_URL}/api/login", json={
        "login": "admin",
        "password": "wrong_password",
        "captchaAnswer": "99",
        "extra_security_verification": "Jestem botem i wypełniam ukryte pole"
    })
    print(f"Status: {res.status_code}, Wynik: {res.json()}")
    assert res.status_code == 400

def test_captcha():
    print("\n[TEST 2] Brak / błędna odpowiedź CAPTCHA...")
    res = requests.post(f"{BASE_URL}/api/login", json={
        "login": "admin",
        "password": "TajneHasloAdmina123!",
        "captchaAnswer": "zle"
    })
    print(f"Status: {res.status_code}, Wynik: {res.json()}")
    assert res.status_code == 400

def test_honeytoken():
    print("\n[TEST 3] Próba logowania na konto-pułapkę (Honeytoken)...")
    res = requests.post(f"{BASE_URL}/api/login", json={
        "login": "superadmin_backup",
        "password": "JakiesHaslo123!",
        "captchaToken": "DEV_TEST_BYPASS_TOKEN"
    })
    print(f"Status: {res.status_code}, Wynik: {res.json()}")
    print("=> Wyzwolono Canarytoken (sprawdź konsolę serwera)!")

def test_lockout():
    print("\n[TEST 4] Blokada konta po N próbach (na 15 minut)...")
    for i in range(1, 7):
        res = requests.post(f"{BASE_URL}/api/login", json={
            "login": "kierownik_jan",
            "password": f"zle_haslo_{i}",
            "captchaToken": "DEV_TEST_BYPASS_TOKEN"
        })
        print(f"Próba {i} -> Status {res.status_code}: {res.json().get('error')}")
        if res.status_code == 423:
            print("=> Sukces: Konto zostało zablokowane czasowo!")
            break

def test_password_spraying():
    print("\n[TEST 5] Ochrona przed Password Spraying (limit IP)...")
    for i in range(1, 25):
        res = requests.post(f"{BASE_URL}/api/login", json={
            "login": f"fake_user_{i}",
            "password": "UniversalPassword123!",
            "captchaToken": "DEV_TEST_BYPASS_TOKEN"
        })
        if res.status_code == 429:
            print(f"Próba {i} -> Blokada IP zadziałała! Status 429: {res.json().get('error')}")
            break

if __name__ == "__main__":
    try:
        test_honeypot()
        test_captcha()
        test_honeytoken()
        test_lockout()
        test_password_spraying()
    except requests.exceptions.ConnectionError:
        print("[!] Błąd: Serwer Flask nie działa pod adresem http://127.0.0.1:5000. Uruchom 'py Apkaklima.py' w osobnym terminalu.")
