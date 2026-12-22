"""Generate translations/en.json, translations/pl.json and strings.json.

Run: python scripts/gen_translations.py
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "custom_components" / "xiaomi_s400"

BODY_TYPES = {
    "en": {
        "obese": "Obese", "overweight": "Overweight", "thick-set": "Thick-set",
        "lack-exercise": "Lack of exercise", "balanced": "Balanced",
        "balanced-muscular": "Balanced muscular", "skinny": "Skinny",
        "balanced-skinny": "Balanced skinny", "skinny-muscular": "Skinny muscular",
        "lean": "Lean", "underweight": "Underweight", "invisibly-obese": "Invisibly obese",
        "slim-muscular": "Slim & muscular", "slim": "Slim", "fit": "Fit", "muscular": "Muscular",
        "athletic": "Athletic",
    },
    "pl": {
        "obese": "Otyłość", "overweight": "Nadwaga", "thick-set": "Krępa",
        "lack-exercise": "Brak ruchu", "balanced": "Zrównoważona",
        "balanced-muscular": "Zrównoważona umięśniona", "skinny": "Szczupła",
        "balanced-skinny": "Zrównoważona szczupła", "skinny-muscular": "Szczupła umięśniona",
        "lean": "Wychudzona", "underweight": "Niedowaga", "invisibly-obese": "Ukryta otyłość",
        "slim-muscular": "Szczupła i umięśniona", "slim": "Szczupła", "fit": "Wysportowana",
        "muscular": "Umięśniona", "athletic": "Atletyczna",
    },
}

T = {
    "en": {
        "flow_title": "{name}",
        "user_title": "Xiaomi S400 scale",
        "user_desc": "Pick a discovered scale or enter its Bluetooth MAC address. The scale must be in range of a Home Assistant Bluetooth adapter or an ESPHome Bluetooth proxy with `active: true`.",
        "address": "MAC address",
        "cred_title": "Login token",
        "cred_desc": "Scale {address}. Paste the 24 hex character **TOKEN** shown for this scale by Xiaomi-cloud-tokens-extractor (not the 32 character BLE KEY).",
        "token": "Token",
        "name": "Name",
        "token_desc": "24 hex characters, e.g. 0123456789abcdef01234567",
        "bindkey": "BLE key (optional)",
        "bindkey_desc": "32 hex characters (BLE KEY from the extractor). Optional, only needed for heart rate, which the scale sends in its broadcast instead of the GATT stream.",
        "invalid_bindkey": "BLE key must be exactly 32 hex characters",
        "reauth_title": "Token rejected",
        "reauth_desc": "The scale rejected the login token. This happens after the scale was reset or re-added in Mi Home. Extract the token again and paste it here.",
        "reconf_title": "Change keys",
        "method_title": "Token and BLE key",
        "method_desc": "Try experimental direct Bluetooth pairing, fetch existing keys from Xiaomi Home, or enter them manually.",
        "menu_cloud": "Log in with Xiaomi Home (QR code)",
        "menu_local": "Direct Bluetooth pairing (experimental)",
        "binding_incomplete": "Registration or Bluetooth verification failed. Xiaomi may already have linked the scale. Check Xiaomi Home before retrying. If linked, restart setup and import the keys. See the Home Assistant logs for the failed step.",
        "existing_keys": "Use existing keys instead (choose QR import or manual entry)",
        "bind_title": "Register S400 with Xiaomi Cloud once",
        "bind_desc": "Experimental v2 setup for {address} (S400 ms104, product 0x3BD5). Choose your Xiaomi account region. Approval binds the scale to that account and sends its new keys to Xiaomi. Existing keys may change even if setup fails. Home Assistant keeps only the BLE credentials and uses Bluetooth for measurements.",
        "bind_confirm": "I own this unbound scale and authorize registration with Xiaomi Cloud",
        "bind_scan": "Scan with Xiaomi Home and approve the login to register the scale. Keep it awake during Bluetooth verification.\n\n![QR]({qr})\n\n[Open login page]({url})",
        "local_desc": "Scale {address}. Wake the scale and close Xiaomi Home. Use only a scale you own and have put into pairing mode. Registration creates new keys and may disconnect Xiaomi Home, invalidate existing integrations or require a reset. Resetting can remove existing profiles or measurements. This is experimental and may not work on your firmware.",
        "local_pairing": "Connecting to the unbound scale and verifying its new keys. Keep it awake.",
        "firmware_qr": "Scan and approve Xiaomi account login to check the selected model's firmware catalog. No scale keys are retrieved or changed.\n\n![QR code]({qr})\n\n[Open login page]({url}).",
        "firmware_check_title": "Check firmware catalog (optional Xiaomi login)",
        "firmware_check_desc": "Choose the exact model and Xiaomi region. This checks Xiaomi's online model catalog, not device-specific rollout eligibility. No Bluetooth keys are retrieved or changed.",
        "firmware_model": "Exact Xiaomi model",
        "firmware_region": "Xiaomi account region",
        "firmware_check_failed": "Could not read a valid firmware version from Xiaomi. Update availability is unknown.",
        "firmware_checked": "Firmware catalog checked. See the diagnostic firmware sensors.",
        "firmware_version": "Installed firmware (Bluetooth)",
        "latest_firmware": "Latest catalog firmware",
        "firmware_status": "Firmware catalog comparison",
        "newer_version": "Newer catalog version",
        "no_newer_version": "No newer catalog version",
        "local_confirm": "I understand that pairing may replace the existing keys",
        "pairing_confirmation": "Confirm before starting local registration.",
        "local_pair_not_seen": "No matching scale advertisement in Home Assistant's discovery cache. Wake the scale and wait for discovery.",
        "local_pair_no_adapter": "The scale was seen, but Home Assistant has no connectable Bluetooth adapter or active proxy for it. Check range and active connections.",
        "local_pair_not_ready": "The scale is visible but is not advertising a supported unbound pairing state. Check its pairing mode; do not reset it unless you are prepared to lose existing data.",
        "local_pair_connect_failed": "The scale appeared ready to pair, but the initial Bluetooth connection failed. Check range and close other apps using the scale.",
        "local_pair_server_binding": "This scale uses registration version 2. Pair it in Xiaomi Home, then restart setup and choose Xiaomi Cloud or manual keys. No keys were changed.",
        "local_pair_registration_failed": "Connected to the scale, but registration failed. See the Home Assistant logs for the registration phase and reason. Existing keys may have changed.",
        "local_pair_reconnect_failed": "Registration was accepted, but Home Assistant could not reconnect to verify the new credentials. Keys may have changed.",
        "local_pair_login_failed": "Registration was accepted and the scale reconnected, but fresh login verification failed. Keys may have changed.",
        "local_pair_login_bad_token": "Registration was accepted, but the scale rejected the new token during fresh login verification. Keys may have changed.",
        "local_pair_failed": "Pairing or verification failed. Wake the scale, check active Bluetooth range and pairing mode. Existing keys may have changed; to use cloud or manual setup, cancel and restart setup.",
        "menu_manual": "Enter keys manually",
        "scan_qr": "Open **Xiaomi Home** on your phone, tap the scan icon and scan this code, then approve the login. Use the account the scale is added to.\n\n![QR code]({qr})\n\nCode not showing? [Open the login page]({url}). The keys are only read, nothing is changed in your account.",
        "cloud_failed": "Xiaomi login failed or timed out. Try again, or enter the keys manually.",
        "cloud_not_found": "Logged in, but this scale isn't in that Xiaomi account. Check you used the account the scale was added to.",
        "invalid_mac": "Invalid MAC address (expected AA:BB:CC:DD:EE:FF)",
        "invalid_token": "Token must be exactly 24 hex characters",
        "already_configured": "This scale is already configured",
        "not_supported": "This device is not a Xiaomi S400",
        "reauth_successful": "Token updated",
        "reconfigure_successful": "Token updated",
        "person_type": "Person",
        "person_add": "Add person",
        "person_reconf": "Edit person",
        "person_title": "Person",
        "person_desc": "Map a scale user profile to a person. Pick someone from Home Assistant's people (their name is used unless you type another), or just type a name. Weigh in alone once and check the **Profile ID** sensor to find which number is yours.",
        "person_entity": "Home Assistant person",
        "name_required": "Pick a person or enter a name",
        "invalid_birthday": "Enter a valid date of birth",
        "options_title": "Mode",
        "options_desc": "The scale only stores its own evaluation (body composition, body score) and broadcasts heart rate when no one is connected during the weigh-in, so pick one:",
        "mode": "Mode",
        "mode_live": "Live: stay connected for live weight; body composition is estimated by formula, no body score or heart rate",
        "mode_after": "After weigh-in: connect about 12 s after each weigh-in; the scale's own body composition, body score and heart rate (no live weight). Keep the Xiaomi app from syncing first",
        "profile_id": "Scale profile ID",
        "sex": "Sex",
        "birthday": "Date of birth",
        "height": "Height",
        "profile_in_use": "Another person already uses this profile ID",
        "male": "Male",
        "female": "Female",
        "e": {
            "on_scale": "On scale", "stable": "Stable", "connected": "Connected",
            "live_weight": "Live weight", "weight": "Weight", "impedance": "Impedance",
            "impedance_low": "Impedance low", "profile_id": "Profile ID", "heart_rate": "Heart rate",
            "last_measurement": "Last measurement", "last_error": "Last error",
            "raw_final": "Raw final frame", "bmi": "BMI", "fat_percent": "Body fat",
            "water_percent": "Water", "protein_percent": "Protein", "muscle_mass": "Muscle mass",
            "bone_mass": "Bone mass", "visceral_fat": "Visceral fat", "bmr": "Basal metabolism",
            "metabolic_age": "Metabolic age", "ideal_weight": "Ideal weight", "body_type": "Body type",
            "body_score": "Body score", "fat_mass": "Fat mass",
        },
    },
    "pl": {
        "flow_title": "{name}",
        "user_title": "Waga Xiaomi S400",
        "user_desc": "Wybierz wykrytą wagę lub wpisz jej adres MAC. Waga musi być w zasięgu adaptera Bluetooth Home Assistanta albo proxy Bluetooth ESPHome z `active: true`.",
        "address": "Adres MAC",
        "cred_title": "Token logowania",
        "cred_desc": "Waga {address}. Wklej 24-znakowy **TOKEN** tej wagi z Xiaomi-cloud-tokens-extractor (nie 32-znakowy BLE KEY).",
        "token": "Token",
        "name": "Nazwa",
        "token_desc": "24 znaki hex, np. 0123456789abcdef01234567",
        "bindkey": "BLE KEY (opcjonalnie)",
        "bindkey_desc": "32 znaki hex (BLE KEY z extractora). Opcjonalny, potrzebny tylko do tętna, które waga wysyła w rozgłoszeniu, a nie przez połączenie GATT.",
        "invalid_bindkey": "BLE KEY musi mieć dokładnie 32 znaki hex",
        "reauth_title": "Token odrzucony",
        "reauth_desc": "Waga odrzuciła token. Dzieje się tak po resecie wagi albo ponownym dodaniu jej w Mi Home. Wyciągnij token jeszcze raz i wklej go tutaj.",
        "reconf_title": "Zmień klucze",
        "method_title": "Token i BLE KEY",
        "method_desc": "Wypróbuj eksperymentalne parowanie Bluetooth, pobierz istniejące klucze z Xiaomi Home lub wpisz je ręcznie.",
        "menu_cloud": "Zaloguj przez Xiaomi Home (kod QR)",
        "menu_local": "Bezpośrednie parowanie Bluetooth (eksperymentalne)",
        "binding_incomplete": "Rejestracja lub weryfikacja Bluetooth nie powiodła się. Sprawdź w Xiaomi Home, czy waga jest już powiązana z kontem. Jeśli tak, rozpocznij konfigurację ponownie i zaimportuj klucze. Szczegóły znajdziesz w dzienniku Home Assistanta.",
        "existing_keys": "Użyj istniejących kluczy (import przez QR lub wpisanie ręczne)",
        "bind_title": "Jednorazowa rejestracja S400 w Xiaomi Cloud",
        "bind_desc": "Eksperymentalna rejestracja v2 wagi {address} (S400 ms104, produkt 0x3BD5). Wybierz region konta Xiaomi. Zatwierdzenie powiąże wagę z kontem i prześle nowe klucze do Xiaomi. Klucze mogą się zmienić nawet przy nieudanej konfiguracji. Home Assistant zapisze tylko dane BLE i pobierze pomiary przez Bluetooth.",
        "bind_confirm": "To moja niesparowana waga i zezwalam na rejestrację w Xiaomi Cloud",
        "bind_scan": "Zeskanuj kod w Xiaomi Home i zatwierdź logowanie, aby zarejestrować wagę. Nie pozwól wadze zasnąć podczas weryfikacji Bluetooth.\n\n![QR]({qr})\n\n[Otwórz stronę logowania]({url})",
        "local_desc": "Waga {address}. Wybudź wagę i zamknij Xiaomi Home. Używaj tylko własnej wagi w trybie parowania. Rejestracja tworzy nowe klucze i może odłączyć Xiaomi Home, unieważnić istniejące integracje lub wymagać resetu. Reset może usunąć profile lub pomiary. Funkcja eksperymentalna może nie działać z Twoim oprogramowaniem.",
        "local_pairing": "Łączenie z niezarejestrowaną wagą i weryfikacja nowych kluczy. Nie pozwól wadze zasnąć.",
        "firmware_qr": "Zeskanuj kod i zatwierdź logowanie Xiaomi, aby sprawdzić katalog oprogramowania wybranego modelu. Klucze wagi nie będą odczytywane ani zmieniane.\n\n![Kod QR]({qr})\n\n[Otwórz stronę logowania]({url}).",
        "firmware_check_title": "Sprawdź katalog oprogramowania (opcjonalne logowanie Xiaomi)",
        "firmware_check_desc": "Wybierz dokładny model i region Xiaomi. Sprawdza katalog modelu, a nie dostępność aktualizacji dla konkretnej wagi. Klucze Bluetooth nie są odczytywane ani zmieniane.",
        "firmware_model": "Dokładny model Xiaomi",
        "firmware_region": "Region konta Xiaomi",
        "firmware_check_failed": "Nie udało się odczytać wersji z Xiaomi. Dostępność aktualizacji jest nieznana.",
        "firmware_checked": "Sprawdzono katalog. Zobacz czujniki diagnostyczne oprogramowania.",
        "firmware_version": "Oprogramowanie (Bluetooth)",
        "latest_firmware": "Najnowsza wersja w katalogu",
        "firmware_status": "Porównanie wersji z katalogiem",
        "newer_version": "Nowsza wersja w katalogu",
        "no_newer_version": "Brak nowszej wersji w katalogu",
        "local_confirm": "Rozumiem, że parowanie może zastąpić istniejące klucze",
        "pairing_confirmation": "Potwierdź przed rozpoczęciem lokalnej rejestracji.",
        "local_pair_not_seen": "Nie znaleziono rozgłoszenia wagi w pamięci wykrywania Home Assistanta. Wybudź wagę i poczekaj na wykrycie.",
        "local_pair_no_adapter": "Wykryto wagę, ale brak adaptera lub aktywnego proxy Bluetooth umożliwiającego połączenie. Sprawdź zasięg i aktywne połączenia.",
        "local_pair_not_ready": "Waga jest widoczna, ale nie rozgłasza obsługiwanego stanu parowania bez powiązania. Sprawdź tryb parowania; reset może usunąć dane.",
        "local_pair_connect_failed": "Waga wyglądała na gotową do parowania, ale połączenie Bluetooth nie powiodło się. Sprawdź zasięg i zamknij inne aplikacje.",
        "local_pair_server_binding": "Waga używa wersji 2 protokołu rejestracji. Sparuj ją w Xiaomi Home, a następnie rozpocznij konfigurację ponownie i wybierz Xiaomi Cloud lub ręczne wpisanie kluczy. Klucze nie zostały zmienione.",
        "local_pair_registration_failed": "Połączono z wagą, ale rejestracja nie powiodła się. Sprawdź etap i przyczynę w dzienniku Home Assistanta. Klucze mogły się zmienić.",
        "local_pair_reconnect_failed": "Rejestracja została zaakceptowana, ale nie udało się ponownie połączyć z wagą w celu weryfikacji. Klucze mogły się zmienić.",
        "local_pair_login_failed": "Rejestracja została zaakceptowana i nawiązano ponowne połączenie, ale weryfikacja logowania nie powiodła się. Klucze mogły się zmienić.",
        "local_pair_login_bad_token": "Rejestracja została zaakceptowana, ale waga odrzuciła nowy token podczas weryfikacji logowania. Klucze mogły się zmienić.",
        "local_pair_failed": "Parowanie lub weryfikacja nie powiodły się. Wybudź wagę, sprawdź zasięg aktywnego Bluetooth i tryb parowania. Klucze mogły się zmienić; aby użyć chmury lub ręcznej konfiguracji, anuluj i rozpocznij ponownie.",
        "menu_manual": "Wpisz klucze ręcznie",
        "scan_qr": "Otwórz **Xiaomi Home** na telefonie, stuknij ikonę skanowania, zeskanuj kod i zatwierdź logowanie. Użyj konta, do którego dodana jest waga.\n\n![Kod QR]({qr})\n\nKod się nie wyświetla? [Otwórz stronę logowania]({url}). Klucze są tylko odczytywane, nic nie jest zmieniane na koncie.",
        "cloud_failed": "Logowanie do Xiaomi nie powiodło się lub wygasło. Spróbuj ponownie albo wpisz klucze ręcznie.",
        "cloud_not_found": "Zalogowano, ale tej wagi nie ma na tym koncie Xiaomi. Sprawdź, czy to konto, do którego dodano wagę.",
        "invalid_mac": "Nieprawidłowy adres MAC (oczekiwany AA:BB:CC:DD:EE:FF)",
        "invalid_token": "Token musi mieć dokładnie 24 znaki hex",
        "already_configured": "Ta waga jest już skonfigurowana",
        "not_supported": "To urządzenie nie jest wagą Xiaomi S400",
        "reauth_successful": "Token zaktualizowany",
        "reconfigure_successful": "Token zaktualizowany",
        "person_type": "Osoba",
        "person_add": "Dodaj osobę",
        "person_reconf": "Edytuj osobę",
        "person_title": "Osoba",
        "person_desc": "Przypisz profil użytkownika wagi do osoby. Wybierz kogoś z osób Home Assistanta (użyta zostanie jego nazwa, chyba że wpiszesz inną) albo po prostu wpisz imię. Zważ się raz samodzielnie i sprawdź sensor **ID profilu**, żeby poznać swój numer.",
        "person_entity": "Osoba w Home Assistant",
        "name_required": "Wybierz osobę albo wpisz imię",
        "invalid_birthday": "Wpisz prawidłową datę urodzenia",
        "options_title": "Tryb",
        "options_desc": "Waga zapisuje własną ocenę (skład ciała, wynik) i rozgłasza tętno tylko wtedy, gdy podczas ważenia nikt nie jest połączony, więc wybierz:",
        "mode": "Tryb",
        "mode_live": "Na żywo: stałe połączenie i waga na żywo; skład ciała szacowany wzorem, bez wyniku ciała i tętna",
        "mode_after": "Po ważeniu: połączenie ok. 12 s po każdym ważeniu; własny skład ciała wagi, wynik ciała i tętno (bez wagi na żywo). Nie pozwól aplikacji Xiaomi zsynchronizować pierwszej",
        "profile_id": "ID profilu na wadze",
        "sex": "Płeć",
        "birthday": "Data urodzenia",
        "height": "Wzrost",
        "profile_in_use": "Inna osoba używa już tego ID profilu",
        "male": "Mężczyzna",
        "female": "Kobieta",
        "e": {
            "on_scale": "Na wadze", "stable": "Stabilny pomiar", "connected": "Połączona",
            "live_weight": "Waga na żywo", "weight": "Waga", "impedance": "Impedancja",
            "impedance_low": "Impedancja niska", "profile_id": "ID profilu", "heart_rate": "Tętno",
            "last_measurement": "Ostatni pomiar", "last_error": "Ostatni błąd",
            "raw_final": "Surowa ramka końcowa", "bmi": "BMI", "fat_percent": "Tłuszcz",
            "water_percent": "Woda", "protein_percent": "Białko", "muscle_mass": "Masa mięśni",
            "bone_mass": "Masa kości", "visceral_fat": "Tłuszcz trzewny", "bmr": "Podstawowa przemiana materii",
            "metabolic_age": "Wiek metaboliczny", "ideal_weight": "Waga idealna", "body_type": "Typ sylwetki",
            "body_score": "Wynik ciała", "fat_mass": "Masa tłuszczu",
        },
    },
}

BINARY = {"on_scale", "stable", "connected"}


def build(lang: str) -> dict:
    t = T[lang]
    token_schema = {"data": {"token": t["token"]}, "data_description": {"token": t["token_desc"]}}
    keys_schema = {
        "data": {"token": t["token"], "bindkey": t["bindkey"]},
        "data_description": {"token": t["token_desc"], "bindkey": t["bindkey_desc"]},
    }
    person_step = {
        "title": t["person_title"],
        "description": t["person_desc"],
        "data": {
            "person_entity": t["person_entity"], "name": t["name"], "profile_id": t["profile_id"], "sex": t["sex"],
            "birthday": t["birthday"], "height": t["height"],
        },
    }
    entity: dict = {"binary_sensor": {}, "sensor": {}}
    for key, name in t["e"].items():
        platform = "binary_sensor" if key in BINARY else "sensor"
        entity[platform][key] = {"name": name}
    entity["sensor"]["body_type"]["state"] = BODY_TYPES[lang]
    for key in ("firmware_version", "latest_firmware", "firmware_status"):
        entity["sensor"][key] = {"name": t[key]}
    entity["sensor"]["firmware_status"]["state"] = {
        key: t[key] for key in ("newer_version", "no_newer_version")
    }
    return {
        "config": {
            "flow_title": t["flow_title"],
            "step": {
                "user": {"title": t["user_title"], "description": t["user_desc"], "data": {"address": t["address"]}},
                "credentials": {
                    "title": t["cred_title"], "description": t["cred_desc"],
                    "data": {"token": t["token"], "bindkey": t["bindkey"], "name": t["name"]},
                    "data_description": {"token": t["token_desc"], "bindkey": t["bindkey_desc"]},
                },
                "reauth_confirm": {"title": t["reauth_title"], "description": t["reauth_desc"], **token_schema},
                "method": {
                    "title": t["method_title"], "description": t["method_desc"],
                    "menu_options": {"local_pair": t["menu_local"], "cloud": t["menu_cloud"], "credentials": t["menu_manual"]},
                },
                "reauth": {
                    "title": t["reauth_title"], "description": t["reauth_desc"],
                    "menu_options": {"cloud": t["menu_cloud"], "reauth_confirm": t["menu_manual"]},
                },
                "reconfigure": {
                    "title": t["reconf_title"],
                    "menu_options": {"cloud": t["menu_cloud"], "reconfigure_keys": t["menu_manual"], "firmware_check": t["firmware_check_title"]},
                },
                "reconfigure_keys": {"title": t["reconf_title"], **keys_schema},
                "cloud": {"title": t["menu_cloud"]},
                "local_pair_progress": {"title": t["menu_local"]},
                "firmware_progress": {"title": t["firmware_check_title"]},
                "firmware_check": {
                    "title": t["firmware_check_title"], "description": t["firmware_check_desc"],
                    "data": {"firmware_model": t["firmware_model"], "firmware_region": t["firmware_region"]},
                },
                "bind_v2": {
                    "title": t["bind_title"], "description": t["bind_desc"],
                    "data": {"region": t["firmware_region"], "confirm": t["bind_confirm"]},
                },
                "bind_qr": {"title": t["bind_title"]},
                "local_pair": {
                    "title": t["menu_local"], "description": t["local_desc"],
                    "data": {"name": t["name"], "existing_keys": t["existing_keys"], "confirm": t["local_confirm"]},
                },
            },
            "progress": {"bind_scan": t["bind_scan"], "scan_qr": t["scan_qr"], "local_pairing": t["local_pairing"], "firmware_qr": t["firmware_qr"]},
            "error": {
                "invalid_mac": t["invalid_mac"],
                "invalid_token": t["invalid_token"],
                "invalid_bindkey": t["invalid_bindkey"],
                "cloud_failed": t["cloud_failed"],
                "cloud_not_found": t["cloud_not_found"],
                "pairing_confirmation": t["pairing_confirmation"],
                "local_pair_failed": t["local_pair_failed"],
                **{key: t[key] for key in (
                    "local_pair_not_seen", "local_pair_no_adapter", "local_pair_not_ready",
                    "local_pair_connect_failed", "local_pair_registration_failed", "local_pair_server_binding",
                    "local_pair_reconnect_failed", "local_pair_login_failed", "local_pair_login_bad_token",
                )},
                "firmware_check_failed": t["firmware_check_failed"],
            },
            "abort": {
                "binding_incomplete": t["binding_incomplete"],
                "already_configured": t["already_configured"],
                "not_supported": t["not_supported"],
                "reauth_successful": t["reauth_successful"],
                "firmware_checked": t["firmware_checked"],
                "reconfigure_successful": t["reconfigure_successful"],
            },
        },
        "config_subentries": {
            "person": {
                "entry_type": t["person_type"],
                "initiate_flow": {"user": t["person_add"], "reconfigure": t["person_reconf"]},
                "step": {"user": person_step, "reconfigure": person_step},
                "error": {"profile_in_use": t["profile_in_use"], "name_required": t["name_required"],
                          "invalid_birthday": t["invalid_birthday"]},
                "abort": {"reconfigure_successful": t["reconfigure_successful"]},
            }
        },
        "options": {
            "step": {
                "init": {"title": t["options_title"], "description": t["options_desc"], "data": {"mode": t["mode"]}}
            }
        },
        "selector": {
            "sex": {"options": {"male": t["male"], "female": t["female"]}},
            "mode": {"options": {"live": t["mode_live"], "after": t["mode_after"]}},
        },
        "entity": entity,
    }


def main() -> None:
    (ROOT / "translations").mkdir(exist_ok=True)
    for lang in T:
        data = json.dumps(build(lang), ensure_ascii=False, indent=2) + "\n"
        (ROOT / "translations" / f"{lang}.json").write_text(data, encoding="utf-8")
        if lang == "en":
            (ROOT / "strings.json").write_text(data, encoding="utf-8")


if __name__ == "__main__":
    main()
