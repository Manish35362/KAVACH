import json
import os
import re
import warnings
from pathlib import Path

import joblib
from androguard.core.apk import APK
from fastapi import Body, FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

APP_DIR = Path(__file__).resolve().parent
LOCAL_MODEL_DIR = APP_DIR / "model"
PARENT_MODEL_DIR = APP_DIR.parent / "model"
MODEL_DIR = LOCAL_MODEL_DIR if (LOCAL_MODEL_DIR / "kavach_model.joblib").exists() else PARENT_MODEL_DIR
MODEL_PATH = MODEL_DIR / "kavach_model.joblib"
PERMISSIONS_PATH = MODEL_DIR / "permissions.json"

MAX_APK_BYTES = 100 * 1024 * 1024  # 100 MB
READ_CHUNK_BYTES = 1024 * 1024  # 1 MB

with open(PERMISSIONS_PATH, "r", encoding="utf-8") as f:
    PERMISSION_COLUMNS: list[str] = json.load(f)

KNOWN_PERMISSIONS_SET = set(PERMISSION_COLUMNS)
MODEL = joblib.load(MODEL_PATH)

LIMITS_NOTE = (
    "This score is from a Random Forest model trained on NATICUSdroid permissions. "
    "It reached 96.95 percent on normal tests but only 12 of 20 on harder cases, "
    "can miss quiet scam apps, and can wrongly flag real SMS and caller ID apps."
)

DANGEROUS_PERMISSION_REASONS: dict[str, str] = {
    "android.permission.SEND_SMS": "Can send text messages on its own, which scam apps use to forward OTPs or send spam links.",
    "android.permission.READ_SMS": "Can read your incoming SMS messages, including bank alerts and OTP codes.",
    "android.permission.RECEIVE_SMS": "Can silently catch new SMS messages like OTPs as soon as they arrive.",
    "android.permission.READ_PHONE_STATE": "Can read your phone number, SIM details, and whether you are on a call.",
    "android.permission.android.permission.READ_PHONE_STATE": "Can read your phone number, SIM details, and whether you are on a call.",
    "android.permission.PROCESS_INCOMING_CALLS": "Can see or interfere with incoming phone calls.",
    "android.permission.CALL_PHONE": "Can start phone calls without asking you first.",
    "android.permission.RECEIVE_BOOT_COMPLETED": "Can start itself automatically in the background every time your phone turns on.",
    "android.permission.REQUEST_INSTALL_PACKAGES": "Can ask to install other APK apps onto your phone.",
    "android.permission.SYSTEM_ALERT_WINDOW": "Can show pop-ups or fake screens on top of your banking or other apps.",
    "android.permission.READ_CONTACTS": "Can read all phone numbers saved in your contacts.",
    "android.permission.WRITE_CONTACTS": "Can add or change phone numbers in your contacts.",
    "android.permission.RECORD_AUDIO": "Can listen and record audio using your phone microphone.",
    "android.permission.CAMERA": "Can take photos and record video using your phone camera.",
    "android.permission.ACCESS_FINE_LOCATION": "Can track your exact GPS location.",
    "android.permission.ACCESS_COARSE_LOCATION": "Can check your approximate area location.",
    "android.permission.GET_ACCOUNTS": "Can see the Google or email accounts signed in on your phone.",
    "android.permission.MANAGE_ACCOUNTS": "Can add or manage accounts on your phone.",
    "android.permission.USE_CREDENTIALS": "Can request login access from accounts on your phone.",
    "android.permission.AUTHENTICATE_ACCOUNTS": "Can act as an account sign-in handler on your phone.",
    "android.permission.READ_EXTERNAL_STORAGE": "Can read photos, documents, and files saved on your phone.",
    "android.permission.WRITE_EXTERNAL_STORAGE": "Can save or change files on your phone storage.",
    "android.permission.READ_LOGS": "Can read system activity logs from other apps.",
    "android.permission.DISABLE_KEYGUARD": "Can unlock or bypass your phone lock screen.",
    "android.permission.KILL_BACKGROUND_PROCESSES": "Can close other apps running on your phone.",
    "android.permission.WRITE_SETTINGS": "Can change your phone system settings.",
    "android.permission.DOWNLOAD_WITHOUT_NOTIFICATION": "Can download files in the background without showing a notification.",
}

OTHER_PERMISSION_PLAIN_WORDS: dict[str, str] = {
    "android.permission.INTERNET": "Can connect to the internet.",
    "android.permission.ACCESS_NETWORK_STATE": "Can check if Wi-Fi or mobile data is connected.",
    "android.permission.ACCESS_WIFI_STATE": "Can see Wi-Fi connection details.",
    "android.permission.CHANGE_WIFI_STATE": "Can turn Wi-Fi on or off or switch networks.",
    "android.permission.CHANGE_NETWORK_STATE": "Can change mobile or network connection settings.",
    "android.permission.WAKE_LOCK": "Can keep the phone awake while running a task.",
    "android.permission.VIBRATE": "Can make the phone vibrate.",
    "android.permission.FOREGROUND_SERVICE": "Can run an active task with a notification bar icon.",
    "android.permission.BLUETOOTH": "Can connect to nearby Bluetooth devices.",
    "android.permission.BLUETOOTH_ADMIN": "Can find and pair Bluetooth devices.",
    "android.permission.NFC": "Can use tap-to-pay or NFC tags.",
    "android.permission.FLASHLIGHT": "Can turn on the camera flashlight.",
    "android.permission.SET_WALLPAPER": "Can change your phone wallpaper.",
    "android.permission.SET_WALLPAPER_HINTS": "Can suggest wallpaper size.",
    "android.permission.RECEIVE_USER_PRESENT": "Can notice when you unlock your phone screen.",
    "android.permission.READ_CALENDAR": "Can read events on your calendar.",
    "android.permission.WRITE_CALENDAR": "Can add or edit calendar events.",
    "android.permission.READ_PROFILE": "Can read your local user profile card.",
    "android.permission.MODIFY_AUDIO_SETTINGS": "Can change phone volume or speaker settings.",
    "android.permission.USE_FINGERPRINT": "Can ask for your fingerprint to unlock inside the app.",
    "android.permission.ACCESS_LOCATION_EXTRA_COMMANDS": "Can send extra commands to GPS location hardware.",
    "android.permission.ACCESS_MOCK_LOCATION": "Can simulate fake GPS locations (developer/testing feature).",
    "android.permission.READ_SYNC_SETTINGS": "Can check if account auto-sync is turned on.",
    "android.permission.WRITE_SYNC_SETTINGS": "Can turn account auto-sync on or off.",
    "android.permission.BROADCAST_STICKY": "Can send system-wide app status messages.",
    "android.permission.CHANGE_CONFIGURATION": "Can change screen orientation or language configuration.",
    "android.permission.CLEAR_APP_CACHE": "Can clear cached files to free space.",
    "android.permission.GET_TASKS": "Can see which apps were recently open.",
    "android.permission.RESTART_PACKAGES": "Can restart background app processes.",
    "android.permission.MOUNT_UNMOUNT_FILESYSTEMS": "Can connect or disconnect external storage cards.",
    "com.android.vending.BILLING": "Can support Google Play in-app purchases.",
    "com.android.vending.CHECK_LICENSE": "Can verify Google Play app license.",
    "com.google.android.c2dm.permission.RECEIVE": "Can receive Google push notifications.",
    "com.google.android.finsky.permission.BIND_GET_INSTALL_REFERRER_SERVICE": "Can see which link or store page installed the app.",
    "com.google.android.providers.gsf.permission.READ_GSERVICES": "Can read Google system configuration settings.",
    "com.google.android.gms.permission.ACTIVITY_RECOGNITION": "Can detect walking, running, or driving motion.",
    "com.android.alarm.permission.SET_ALARM": "Can set an alarm in your clock app.",
    "com.android.launcher.permission.INSTALL_SHORTCUT": "Can add an app shortcut icon to your home screen.",
    "com.android.launcher.permission.UNINSTALL_SHORTCUT": "Can remove a home screen shortcut icon.",
}

app = FastAPI(
    title="KAVACH API",
    description="AI bodyguard backend to help older people and families in India spot scams.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def classify_risk_level(risk_percent: float) -> str:
    """Map trained model malware probability percent to low, medium, or high."""
    if risk_percent >= 70.0:
        return "high"
    if risk_percent >= 40.0:
        return "medium"
    return "low"


def permission_to_plain_words(permission: str) -> str:
    """Return an accurate plain-English description for a permission name."""
    if permission in DANGEROUS_PERMISSION_REASONS:
        return DANGEROUS_PERMISSION_REASONS[permission]
    if permission in OTHER_PERMISSION_PLAIN_WORDS:
        return OTHER_PERMISSION_PLAIN_WORDS[permission]

    short_name = permission.rsplit(".", 1)[-1].replace("_", " ").lower().strip()
    if "badge" in short_name:
        return "Can show or update small number badges on the app icon."
    if "launcher" in permission.lower():
        return f"Home screen launcher permission ({short_name})."
    return f"Android permission: {short_name or permission}."


def format_file_size(num_bytes: int) -> str:
    """Format byte count into a simple human-readable size string."""
    if num_bytes >= 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.2f} MB"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes} bytes"


def evaluate_permissions(permissions: list[str]) -> dict:
    """Score a permission list with the trained model without guessing unknowns."""
    cleaned = [p.strip() for p in permissions if isinstance(p, str) and p.strip()]

    unique_permissions: list[str] = []
    seen_all: set[str] = set()
    known_found: set[str] = set()
    unknown_permissions: list[str] = []

    for perm in cleaned:
        if perm not in seen_all:
            seen_all.add(perm)
            unique_permissions.append(perm)
            if perm in KNOWN_PERMISSIONS_SET:
                known_found.add(perm)
            else:
                unknown_permissions.append(perm)

    feature_row = [[1 if col in known_found else 0 for col in PERMISSION_COLUMNS]]
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            message="X does not have valid feature names",
        )
        malware_prob = float(MODEL.predict_proba(feature_row)[0][1])

    model_risk_percent = round(malware_prob * 100, 2)
    risk_level = classify_risk_level(model_risk_percent)

    dangerous_permissions = [
        {"permission": col, "reason": DANGEROUS_PERMISSION_REASONS[col]}
        for col in PERMISSION_COLUMNS
        if col in known_found and col in DANGEROUS_PERMISSION_REASONS
    ]

    return {
        "unique_permissions": unique_permissions,
        "known_found": known_found,
        "model_risk_percent": model_risk_percent,
        "risk_level": risk_level,
        "dangerous_permissions": dangerous_permissions,
        "unknown_permissions": unknown_permissions,
        "limits_note": LIMITS_NOTE,
    }


@app.get("/health")
def health_check():
    return {"status": "ok", "app": "KAVACH"}


@app.post("/check-permissions")
def check_permissions(
    permissions: list[str] = Body(..., description="List of Android permission names"),
):
    result = evaluate_permissions(permissions)
    return {
        "model_risk_percent": result["model_risk_percent"],
        "risk_level": result["risk_level"],
        "dangerous_permissions": result["dangerous_permissions"],
        "unknown_permissions": result["unknown_permissions"],
        "limits_note": result["limits_note"],
    }


@app.post("/scan-apk")
async def scan_apk(file: UploadFile = File(...)):
    """Inspect an uploaded APK in memory for permissions without executing or saving it."""
    safe_name = Path(file.filename or "uploaded.apk").name

    chunks: list[bytes] = []
    total_bytes = 0
    try:
        while True:
            chunk = await file.read(READ_CHUNK_BYTES)
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > MAX_APK_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail="This file is larger than 100 MB. Please choose an APK under 100 MB.",
                )
            chunks.append(chunk)
    finally:
        await file.close()

    if total_bytes == 0:
        raise HTTPException(
            status_code=400,
            detail="This file is empty. Please choose a valid Android APK file.",
        )

    raw_bytes = b"".join(chunks)
    del chunks

    try:
        apk = APK(raw_bytes, raw=True)
        if not apk.is_valid_APK():
            raise HTTPException(
                status_code=400,
                detail="This file is not a valid Android APK. It is missing AndroidManifest.xml.",
            )
        raw_permissions = apk.get_permissions() or []
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=400,
            detail="Could not read this file as an Android APK. Please upload a valid .apk file.",
        )
    finally:
        del raw_bytes

    result = evaluate_permissions(raw_permissions)
    unique_permissions = result["unique_permissions"]
    known_found = result["known_found"]

    full_permissions = [
        {
            "permission": perm,
            "plain_words": permission_to_plain_words(perm),
            "is_dangerous": perm in DANGEROUS_PERMISSION_REASONS,
            "known_to_model": perm in known_found,
        }
        for perm in unique_permissions
    ]

    matched_count = sum(1 for item in full_permissions if item["known_to_model"])
    matched_coverage = (
        f"{matched_count} of {len(full_permissions)} permissions matched the model"
    )

    return {
        "file_name": safe_name,
        "file_size_bytes": total_bytes,
        "file_size_label": format_file_size(total_bytes),
        "permission_count": len(unique_permissions),
        "matched_permission_count": matched_count,
        "matched_coverage": matched_coverage,
        "permissions": full_permissions,
        "model_risk_percent": result["model_risk_percent"],
        "risk_level": result["risk_level"],
        "dangerous_permissions": result["dangerous_permissions"],
        "unknown_permissions": result["unknown_permissions"],
        "limits_note": result["limits_note"],
    }


OFFICIAL_FACT_LINES: dict[str, dict[str, str]] = {
    "F1": {
        "id": "F1",
        "text": "There is no legal concept of digital arrest in India. No police, CBI or other government agency places a person under digital arrest or demands money over phone or video calls.",
        "text_ta": "இந்தியாவில் 'டிஜிட்டல் கைது' என்ற சட்டக் கருத்து இல்லை. போலீஸ், CBI அல்லது எந்த அரசு அமைப்பும் வீடியோ காலில் கைது செய்யாது, பணம் கேட்காது.",
        "source": "https://www.pib.gov.in/PressReleasePage.aspx?PRID=2315581&lang=2&reg=48",
    },
    "F2": {
        "id": "F2",
        "text": "Disconnect the call immediately. Do not transfer money, and do not share OTP, PIN, password, bank details or screen access.",
        "text_ta": "உடனே காலை துண்டிக்கவும். பணம் அனுப்பாதீர்கள். OTP, PIN, கடவுச்சொல், வங்கி விவரம் அல்லது திரை அணுகலை பகிராதீர்கள்.",
        "source": "https://www.pib.gov.in/PressReleasePage.aspx?PRID=2315581&lang=2&reg=48",
    },
    "F3": {
        "id": "F3",
        "text": "Report on National Cyber Crime Helpline 1930 or www.cybercrime.gov.in.",
        "text_ta": "1930 என்ற தேசிய சைபர் குற்ற உதவி எண்ணில் அல்லது www.cybercrime.gov.in இல் புகார் செய்யவும்.",
        "source": "https://www.cybercrime.gov.in",
    },
    "F4": {
        "id": "F4",
        "text": "If money already lost, report at 1930 or cybercrime.gov.in immediately. Chakshu is not for money lost cases.",
        "text_ta": "பணம் ஏற்கனவே போய்விட்டால் உடனே 1930 அல்லது cybercrime.gov.in இல் புகார் செய்யவும். பணம் இழந்த வழக்குகளுக்கு Chakshu அல்ல.",
        "source": "https://sancharsaathi.gov.in/sfc/",
    },
    "F5": {
        "id": "F5",
        "text": "Report suspected fraud calls, SMS or WhatsApp, including impersonation, on Chakshu at sancharsaathi.gov.in within 30 days.",
        "text_ta": "போலீஸ் அல்லது அரசு அதிகாரி போல நடிக்கும் மோசடி கால், SMS அல்லது WhatsApp செய்தியை sancharsaathi.gov.in இல் உள்ள Chakshu வில் 30 நாட்களுக்குள் புகார் செய்யவும்.",
        "source": "https://sancharsaathi.gov.in/sfc/",
    },
    "F7": {
        "id": "F7",
        "text": "Helplines: cyber crime 1930, police 112, women helpline 181.",
        "text_ta": "உதவி எண்கள்: சைபர் குற்றம் 1930, போலீஸ் 112, பெண்கள் உதவி எண் 181.",
        "source": "https://www.cybercrime.gov.in",
    },
    "F8": {
        "id": "F8",
        "text": "Fraudsters may pose as Police, CBI, Narcotics, RBI or Enforcement Directorate, claim a parcel has illegal goods, demand money to compromise.",
        "text_ta": "மோசடியாளர்கள் போலீஸ், CBI, போதைப்பொருள் பிரிவு, RBI அல்லது அமலாக்கத் துறை (Enforcement Directorate) போல நடித்து, பார்சலில் சட்டவிரோத பொருட்கள் உள்ளதாகக் கூறி சமரசம் செய்ய பணம் கேட்கலாம்.",
        "source": "https://www.pib.gov.in/PressReleasePage.aspx?PRID=2020570&reg=3&lang=2",
    },
    "F10": {
        "id": "F10",
        "text": "Type official addresses yourself: cybercrime.gov.in and sancharsaathi.gov.in. Do not use a link or number sent by the caller.",
        "text_ta": "அதிகாரப்பூர்வ முகவரிகளை நீங்களே டைப் செய்யவும்: cybercrime.gov.in மற்றும் sancharsaathi.gov.in. அழைப்பவர் அனுப்பிய லிங்க் அல்லது எண்ணை பயன்படுத்தாதீர்கள்.",
        "source": "https://sancharsaathi.gov.in/sfc/",
    },
}

CALL_RED_FLAG_RULES: list[dict] = [
    {
        "id": "digital_arrest_claim",
        "label": "Digital arrest claim",
        "label_ta": "டிஜிட்டல் கைது மிரட்டல்",
        "points": 35,
        "pattern": re.compile(
            r"(?:\b(?:digital arrest|online arrest|virtual arrest|video call arrest|house arrest on call|stay on camera|under arrest on video|skype arrest|whatsapp video arrest)\b|டிஜிட்டல் கைது|வீடியோ காலில் கைது)",
            re.IGNORECASE,
        ),
        "reason": "Caller claims you are under 'digital arrest' or must stay on a video or phone call.",
        "reason_ta": "நீங்கள் 'டிஜிட்டல் கைதில்' இருப்பதாகவோ வீடியோ காலில் இருக்க வேண்டும் என்றோ அழைப்பவர் கூறுகிறார்.",
        "facts": ["F1", "F2", "F3"],
    },
    {
        "id": "authority_impersonation",
        "label": "Police / CBI / RBI / Enforcement Directorate impersonation",
        "label_ta": "போலீஸ் / CBI / RBI / அரசு அதிகாரி போல நடிப்பு",
        "points": 25,
        "pattern": re.compile(
            r"(?:\b(?:police bol raha|cbi bol raha|officer bol raha|police|cbi|central bureau|narcotics|ncb|rbi|reserve bank|enforcement directorate|ed officer|customs|cyber cell|cyber crime officer|income tax|trai|inspector|sub[- ]?inspector|crime branch|supreme court)\b|போலீஸ்|காவல்துறை|அமலாக்கத்துறை|சிபிஐ)",
            re.IGNORECASE,
        ),
        "reason": "Caller pretends to be Police, CBI, Narcotics, RBI, Enforcement Directorate, or another official.",
        "reason_ta": "அழைப்பவர் போலீஸ், CBI, போதைப்பொருள் பிரிவு, RBI, அமலாக்கத் துறை அல்லது அரசு அதிகாரி போல நடிக்கிறார்.",
        "facts": ["F8", "F1", "F5"],
    },
    {
        "id": "parcel_illegal_goods",
        "label": "Parcel with illegal goods",
        "label_ta": "சட்டவிரோத பொருட்கள் உள்ள பார்சல் புகார்",
        "points": 25,
        "pattern": re.compile(
            r"(?:\b(?:illegal goods|illegal parcel|drugs in (?:your |the )?parcel|contraband|mdma|fake passport|parcel (?:was |is )?seized|seized parcel|courier seized|suspicious parcel|parcel contains drugs|parcel has illegal)\b|சட்டவிரோத பொருள்|பார்சலில் போதைப்பொருள்)",
            re.IGNORECASE,
        ),
        "reason": "Caller claims a parcel in your name contains illegal goods or drugs.",
        "reason_ta": "உங்கள் பெயரில் வந்த பார்சலில் சட்டவிரோத பொருட்கள் அல்லது போதைப்பொருள் உள்ளதாக அழைப்பவர் கூறுகிறார்.",
        "facts": ["F8", "F2", "F5"],
    },
    {
        "id": "money_transfer_demand",
        "label": "Demand to transfer money",
        "label_ta": "பணம் அனுப்ப வற்புறுத்தல்",
        "points": 30,
        "pattern": re.compile(
            r"(?:\b(?:transfer money|send money|paisa transfer karo|paise transfer karo|paisa bhejo|paise bhejo|panam anuppunga|panam anupunga|panam podunga|pay (?:a |the )?(?:fine|penalty|fee)|settlement|compromise|clear your name|bail money|security deposit|verification transfer|safe account|rbi account|bank transfer|wire money|deposit money|transfer rs\.?|send rs\.?|pay immediately|transfer immediately)\b|பணம் அனுப்பு|பணம் செலுத்த|அபராதம் செலுத்த)",
            re.IGNORECASE,
        ),
        "reason": "Caller demands you transfer or pay money to settle, verify, or clear a case.",
        "reason_ta": "வழக்கை முடிக்கவோ சரிபார்க்கவோ உடனே பணம் அனுப்ப வேண்டும் என்று அழைப்பவர் கேட்கிறார்.",
        "facts": ["F2", "F1", "F3", "F4"],
    },
    {
        "id": "sensitive_credentials_request",
        "label": "Asking OTP, PIN, password, or bank details",
        "label_ta": "OTP, PIN, கடவுச்சொல் அல்லது வங்கி விவரம் கேட்டல்",
        "points": 30,
        "pattern": re.compile(
            r"(?:\b(?:otp sollunga|otp sollu|pin sollunga|pin sollu|otp batao|pin batao|password batao|otp|one[- ]time password|atm pin|upi pin|mpin|cvv|password|netbanking|bank details|account number|card number|debit card|credit card|ifsc|aadhaar number|pan number|share (?:your |the )?(?:pin|code|otp)|tell me (?:your |the )?(?:pin|code|otp))\b|கடவுச்சொல்|வங்கி விவரம்|பின் எண்|ஓடிபி)",
            re.IGNORECASE,
        ),
        "reason": "Caller asks for your OTP, PIN, password, card, or bank details.",
        "reason_ta": "உங்கள் OTP, PIN, கடவுச்சொல், கார்டு அல்லது வங்கி விவரங்களை அழைப்பவர் கேட்கிறார்.",
        "facts": ["F2", "F3", "F4"],
    },
    {
        "id": "screen_sharing",
        "label": "Screen sharing",
        "label_ta": "திரை பகிர்வு (Screen sharing)",
        "points": 30,
        "pattern": re.compile(
            r"(?:\b(?:share (?:your )?screen|screen ?share|screen ?sharing|anydesk|teamviewer|quicksupport|rustdesk|remote access|remote control|let me see your screen)\b|திரை பகிர|ஸ்கிரீன் ஷேர்)",
            re.IGNORECASE,
        ),
        "reason": "Caller asks you to share your screen or install a remote-control app.",
        "reason_ta": "உங்கள் போன் திரையை பகிரவோ ரிமோட் கண்ட்ரோல் ஆப் நிறுவவோ அழைப்பவர் சொல்கிறார்.",
        "facts": ["F2", "F10", "F3"],
    },
    {
        "id": "do_not_disconnect",
        "label": "Do not disconnect",
        "label_ta": "காலை துண்டிக்க வேண்டாம் என அழுத்தம்",
        "points": 20,
        "pattern": re.compile(
            r"(?:\b(?:do not disconnect|don't disconnect|do not hang up|don't hang up|do not cut the call|don't cut the call|stay on the (?:line|call)|keep the call connected|never disconnect|do not end the call|phone mat kaatna|call mat kaatna|phone mat rakhna|phone cut pannadha|call cut pannadha|phone cut pannathinga)\b|காலை துண்டிக்காதீர்கள்|போனை வைக்காதீர்கள்)",
            re.IGNORECASE,
        ),
        "reason": "Caller pressures you not to disconnect or hang up the call.",
        "reason_ta": "போன் காலை துண்டிக்கக் கூடாது என்று அழைப்பவர் அழுத்தம் கொடுக்கிறார்.",
        "facts": ["F2", "F1"],
    },
    {
        "id": "do_not_tell_family",
        "label": "Do not tell family",
        "label_ta": "குடும்பத்தினரிடம் சொல்ல வேண்டாம் என தடுத்தல்",
        "points": 20,
        "pattern": re.compile(
            r"(?:\b(?:do not tell (?:your )?(?:family|anyone|anybody)|don't tell (?:your )?(?:family|anyone|anybody)|do not inform anyone|don't inform anyone|keep this secret|keep it secret|strictly confidential|classified case|sit alone|lock the door|kisi ko mat batana|ghar walon ko mat batana|family ko mat batana|yaarukkum solladha|yaarukkum sollathinga|veetla sollathinga)\b|குடும்பத்திடம் சொல்லாதீர்கள்|யாரிடமும் சொல்லாதீர்கள்)",
            re.IGNORECASE,
        ),
        "reason": "Caller tells you not to tell your family or anyone else.",
        "reason_ta": "இந்த விஷயத்தை குடும்பத்தினரிடமோ வேறு யாரிடமோ சொல்லக் கூடாது என்று அழைப்பவர் தடுக்கிறார்.",
        "facts": ["F2", "F1"],
    },
    {
        "id": "arrest_threat_today",
        "label": "Arrest threat today",
        "label_ta": "இன்றே கைது / கணக்கு முடக்கம் மிரட்டல்",
        "points": 25,
        "pattern": re.compile(
            r"(?:\b(?:arrest you|arrested today|arrest today|arrest warrant|will arrest|immediate arrest|arrest ho jaoge|giraftar ho jaoge|jail jaoge|police (?:are )?coming|team coming to your house|non-bailable|put you in jail|account will be frozen|freeze your (?:bank )?account|blocked today|account block aagidum|card block aagidum|block aagidum)\b|இன்றே கைது|கைது வாரண்ட்|சிறையில் அடை)",
            re.IGNORECASE,
        ),
        "reason": "Caller threatens arrest today, a warrant, or blocking/freezing your account.",
        "reason_ta": "இன்றே கைது செய்வதாகவோ வாரண்ட் உள்ளதாகவோ வங்கி கணக்கை முடக்குவதாகவோ மிரட்டுகிறார்.",
        "facts": ["F1", "F2", "F8"],
    },
    {
        "id": "sending_link_or_apk",
        "label": "Sending a link or APK to install",
        "label_ta": "லிங்க் அல்லது APK நிறுவச் சொல்வது",
        "points": 25,
        "pattern": re.compile(
            r"(?:\b(?:install (?:this |the )?(?:app|apk)|download (?:this |the )?(?:app|apk)|click (?:this |the )?link|open (?:this |the )?link|whatsapp link|sms link|sent (?:you )?(?:a )?link|sending (?:you )?(?:a )?link|update kyc link)\b|\.apk\b|லிங்க்|செயலியை நிறுவ)",
            re.IGNORECASE,
        ),
        "reason": "Caller sends a link or asks you to install an APK app.",
        "reason_ta": "அழைப்பவர் ஒரு லிங்க் அனுப்புகிறார் அல்லது APK செயலியை நிறுவச் சொல்கிறார்.",
        "facts": ["F10", "F2", "F5"],
    },
]

MESSAGE_RED_FLAG_RULES: list[dict] = [
    {
        "id": "otp_pin_password",
        "label": "Asking for OTP, PIN, or password",
        "label_ta": "OTP, PIN அல்லது கடவுச்சொல் கேட்டல்",
        "points": 30,
        "negation_guard": True,
        "pattern": re.compile(
            r"(?:\b(?:otp|one[- ]time password|atm pin|upi pin|mpin|cvv|password|passcode|share (?:your |the )?(?:otp|pin|code)|enter (?:your )?(?:otp|pin)|verify otp|otp kodunga|pin podunga)\b|கடவுச்சொல்|பின் எண்|ஓடிபி)",
            re.IGNORECASE,
        ),
        "reason": "Message asks for an OTP, PIN, CVV, or password.",
        "reason_ta": "செய்தியில் OTP, PIN, CVV அல்லது கடவுச்சொல் கேட்கப்படுகிறது.",
        "facts": ["F2", "F3", "F4"],
    },
    {
        "id": "link_or_apk",
        "label": "Suspicious link or APK install",
        "label_ta": "சந்தேகத்திற்குரிய லிங்க் அல்லது APK",
        "points": 25,
        "pattern": re.compile(
            r"(?:https?://\S+|\b(?:bit\.ly|tinyurl\.com|tiny\.one|t\.co|cutt\.ly|shorturl\.at|rb\.gy|is\.gd|ow\.ly|goo\.gl)/\S*|\b(?:click here|click (?:this |the )?link|open (?:this |the )?link|tap (?:this |the )?link|link click panni|install (?:this |the )?(?:app|apk)|download (?:this |the )?(?:app|apk)|\S+\.apk|update via link)\b|\.apk\b|லிங்க்|இணைப்பை கிளிக்|செயலியை நிறுவ)",
            re.IGNORECASE,
        ),
        "reason": "Message includes a link to click or asks you to install an APK app.",
        "reason_ta": "செய்தியில் கிளிக் செய்ய வேண்டிய லிங்க் அல்லது APK நிறுவும் கோரிக்கை உள்ளது.",
        "facts": ["F10", "F2", "F5"],
    },
    {
        "id": "account_block_kyc",
        "label": "Account block or KYC threat",
        "label_ta": "வங்கி கணக்கு முடக்கம் அல்லது KYC மிரட்டல்",
        "points": 25,
        "pattern": re.compile(
            r"(?:\b(?:kyc|account (?:will be |is )?blocked|a/c (?:is |will be )?blocked|account block aagidum|block aagidum|stop aagum|account suspended|account (?:will be )?frozen|account deactivated|sim (?:will be )?(?:blocked|deactivated)|card blocked|pan update|aadhaar update|update (?:your )?(?:kyc|account) immediately|blocked today|expires? today)\b|கணக்கு முடக்க|கணக்கு நிறுத்த|கேஒய்சி)",
            re.IGNORECASE,
        ),
        "reason": "Message threatens that your bank account, card, SIM, or KYC will be blocked unless you act fast.",
        "reason_ta": "உடனே KYC புதுப்பிக்காவிட்டால் வங்கி கணக்கு, கார்டு அல்லது சிம் முடக்கப்படும் என மிரட்டுகிறது.",
        "facts": ["F2", "F5", "F10"],
    },
    {
        "id": "utility_disconnection_threat",
        "label": "Utility bill or power disconnection threat",
        "label_ta": "மின்சாரம் / பயன்பாட்டு இணைப்பு துண்டிப்பு மிரட்டல்",
        "points": 25,
        "pattern": re.compile(
            r"(?:\b(?:eb bill|electricity bill|power cut|power disconnection|electricity disconnection|water bill|gas disconnection|disconnection tonight|disconnection today|disconnect your power|meter will be disconnected)\b|மின்சாரம் துண்டிப்ப|கரண்ட் கட்)",
            re.IGNORECASE,
        ),
        "reason": "Message threatens an urgent electricity, water, or utility disconnection.",
        "reason_ta": "மின்சாரம் அல்லது பயன்பாட்டு இணைப்பு உடனே துண்டிக்கப்படும் என மிரட்டுகிறது.",
        "facts": ["F2", "F5", "F10"],
    },
    {
        "id": "prize_or_lottery",
        "label": "Prize or lottery claim",
        "label_ta": "பரிசு அல்லது லாட்டரி ஆசை வார்த்தை",
        "points": 30,
        "pattern": re.compile(
            r"(?:\b(?:won a prize|prize winner|lottery|jackpot|lucky draw|congratulations[,! ]+you (?:have )?won|you (?:have )?won|claim your prize|claim reward|cash reward|reward waiting|free gift|cash prize|kbc winner)\b|பரிசு வென்று|லாட்டரி|பரிசுத் தொகை)",
            re.IGNORECASE,
        ),
        "reason": "Message claims you won a lottery, prize, or cash reward.",
        "reason_ta": "நீங்கள் லாட்டரி, பரிசு அல்லது பணப் பரிசு வென்றுள்ளதாக ஆசை காட்டுகிறது.",
        "facts": ["F2", "F5", "F10"],
    },
    {
        "id": "refund_or_cashback",
        "label": "Refund or cashback bait",
        "label_ta": "பணம் திரும்ப / கேஷ்பேக் ஆசை வார்த்தை",
        "points": 25,
        "pattern": re.compile(
            r"(?:\b(?:cashback|claim cashback|refund pending|tax refund|electricity refund|claim (?:your )?refund|instant cashback|receive cashback|scan qr to receive|enter pin to receive|bonus credited)\b|பணத்தைத் திரும்ப|கேஷ்பேக்)",
            re.IGNORECASE,
        ),
        "reason": "Message uses a fake refund or cashback offer to make you tap a link or enter a PIN.",
        "reason_ta": "பணம் திரும்ப கிடைக்கும் அல்லது கேஷ்பேக் வரும் என லிங்க் கிளிக் செய்ய அல்லது PIN இட தூண்டுகிறது.",
        "facts": ["F2", "F4", "F10"],
    },
    {
        "id": "impersonation",
        "label": "Bank, police, or government impersonation",
        "label_ta": "வங்கி, போலீஸ் அல்லது அரசு அதிகாரி போல நடிப்பு",
        "points": 25,
        "pattern": re.compile(
            r"(?:\b(?:police|cbi|rbi|reserve bank|sbi|hdfc|icici|axis bank|income tax|customs|cyber cell|cyber crime department|trai|electricity board|eb office|govt of india|government officer|bank manager|bank team|dear customer[, ]+your (?:bank |sbi |hdfc |icici )?account)\b|போலீஸ்|வங்கி அதிகாரி|அரசு அதிகாரி)",
            re.IGNORECASE,
        ),
        "reason": "Message claims to be from a bank, police, or government office.",
        "reason_ta": "வங்கி, போலீஸ் அல்லது அரசு அலுவலகத்திலிருந்து வந்ததாக கூறுகிறது.",
        "facts": ["F8", "F5", "F10"],
    },
    {
        "id": "job_scam_fee",
        "label": "Fake work-from-home or job fee scam",
        "label_ta": "போலி வேலை வாய்ப்பு / பதிவுக் கட்டண மோசடி",
        "points": 30,
        "negation_guard": True,
        "pattern": re.compile(
            r"(?:\b(?:registration fee|joining fee|pay (?:rs\.?\s*)?\d*\s*to start earning|work from home.*?(?:earn|earning|income|per day|daily)|part[- ]?time job.*?(?:earn|earning|income|per day|daily)|earn(?:ing)?\s+(?:rs\.?\s*)?\d+\s*(?:per day|daily|/day))\b|வேலைக்கு கட்டணம்|வீட்டிலிருந்தே வேலை)",
            re.IGNORECASE,
        ),
        "reason": "Message promises daily work-from-home or part-time job income and asks for a registration or joining fee.",
        "reason_ta": "வீட்டிலிருந்தே வேலை அல்லது தினசரி வருமானம் தருவதாகக் கூறி பதிவுக் கட்டணம் கேட்கிறது.",
        "facts": ["F2", "F3", "F5", "F10"],
    },
    {
        "id": "urgent_payment",
        "label": "Urgent payment demand",
        "label_ta": "அவசரமாக பணம் செலுத்த கோரிக்கை",
        "points": 25,
        "negation_guard": True,
        "pattern": re.compile(
            r"(?:\b(?:pay now|pay immediately|transfer immediately|send money|panam anupunga|panam podunga|udane(?:y)? (?:pay|send|transfer)|pay (?:a |the |\d+\s+)?(?:processing |registration |joining |customs )?fee|customs duty|pay fine|upi transfer|pay rs\.?|deposit rs\.?|urgent payment|pay within \d+ (?:min|mins|minutes|hour|hours))\b|உடனே பணம்|கட்டணம் செலுத்த)",
            re.IGNORECASE,
        ),
        "reason": "Message pressures you to pay a fee or send money urgently.",
        "reason_ta": "அவசரமாக பணம் அல்லது கட்டணம் செலுத்த அழுத்தம் கொடுக்கிறது.",
        "facts": ["F2", "F3", "F4"],
    },
    {
        "id": "unknown_personal_details",
        "label": "Asking for personal or bank details",
        "label_ta": "தனிப்பட்ட அல்லது வங்கி விவரங்கள் கேட்டல்",
        "points": 20,
        "negation_guard": True,
        "pattern": re.compile(
            r"(?:\b(?:share (?:your )?aadhaar|send aadhaar|pan card details|bank details|account number|card number|debit card|credit card|date of birth|mother'?s? name|personal details|verify your identity|send your details)\b|தனிப்பட்ட விவர|ஆதார் எண்|வங்கி கணக்கு எண்)",
            re.IGNORECASE,
        ),
        "reason": "Message asks you to reply with Aadhaar, PAN, card, or personal details.",
        "reason_ta": "ஆதார், பான், கார்டு அல்லது தனிப்பட்ட விவரங்களை அனுப்பச் சொல்கிறது.",
        "facts": ["F2", "F5", "F10"],
    },
]

CALL_LIMITS_NOTE_EN = (
    "Rule-based red-flag score only (not a trained AI model). "
    "A browser cannot listen to a real phone call—this checks only the words you type or speak into this page. "
    "If you are still unsure, disconnect and check via 1930 or cybercrime.gov.in."
)
CALL_LIMITS_NOTE_TA = (
    "இது விதி அடிப்படையிலான (rule-based) ஆபத்து மதிப்பீடு மட்டுமே, பயிற்சி பெற்ற AI மாடல் அல்ல. "
    "உண்மையான போன் காலை பிரவுசரால் கேட்க முடியாது—நீங்கள் டைப் செய்த அல்லது பேசிய வார்த்தைகளை மட்டுமே இது சோதிக்கிறது. "
    "சந்தேகம் இருந்தால் காலை துண்டித்து 1930 அல்லது cybercrime.gov.in மூலம் சரிபார்க்கவும்."
)

MESSAGE_LIMITS_NOTE_EN = (
    "Rule-based red-flag score only (not a trained AI model). "
    "It checks only the text you paste for known scam patterns and can miss new tricks. "
    "When unsure, check via 1930 or cybercrime.gov.in."
)
MESSAGE_LIMITS_NOTE_TA = (
    "இது விதி அடிப்படையிலான (rule-based) ஆபத்து மதிப்பீடு மட்டுமே, பயிற்சி பெற்ற AI மாடல் அல்ல. "
    "நீங்கள் ஒட்டிய செய்தியில் தெரிந்த மோசடி அறிகுறிகள் உள்ளதா என மட்டுமே இது பார்க்கிறது; புதிய மோசடிகளை தவறவிடலாம். "
    "சந்தேகம் இருந்தால் 1930 அல்லது cybercrime.gov.in மூலம் சரிபார்க்கவும்."
)


class CallCheckRequest(BaseModel):
    transcript: str
    lang: str = "en"


class MessageCheckRequest(BaseModel):
    message: str
    lang: str = "en"


def normalize_lang(lang: str | None) -> str:
    return "ta" if (lang or "").strip().lower().startswith("ta") else "en"


def format_fact_line(fid: str, lang: str) -> dict[str, str]:
    raw = OFFICIAL_FACT_LINES[fid]
    return {
        "id": raw["id"],
        "text": raw["text_ta"] if lang == "ta" else raw["text"],
        "source": raw["source"],
    }


ACRONYM_COLLAPSE_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"\b[o0][\s.]+[t][\s.]+[p]\b", re.IGNORECASE), "OTP"),
    (re.compile(r"\b[p][\s.]+[i1][\s.]+[n]\b", re.IGNORECASE), "PIN"),
    (re.compile(r"\b[c][\s.]+[v][\s.]+[v]\b", re.IGNORECASE), "CVV"),
    (re.compile(r"\b[k][\s.]+[y][\s.]+[c]\b", re.IGNORECASE), "KYC"),
    (re.compile(r"\b[s][\s.]+[b][\s.]+[i1]\b", re.IGNORECASE), "SBI"),
]

NEGATION_CLAUSE_RE = re.compile(
    r"(?:\b(?:never share|do not share|don't share|never tell|do not tell|don't tell|never give|do not give|don't give|never pay|do not pay|don't pay|never send|do not send|don't send|will never ask|never asks?(?: for)?|does not ask|doesn't ask|do not enter|don't enter|never enter)\b|பகிராதீர்கள்|சொல்லாதீர்கள்|கொடுக்காதீர்கள்|கேட்காது|செலுத்தாதீர்கள்|அனுப்பாதீர்கள்)",
    re.IGNORECASE,
)

POSITIVE_ASK_RE = re.compile(
    r"(?:,|;|\bbut\b)\s*(?:just\s+|now\s+|please\s+)?(?:share|send|enter|give|tell|type|pay|kodunga|podunga)\b",
    re.IGNORECASE,
)


def normalize_message_for_matching(orig: str) -> tuple[str, list[tuple[int, int]]]:
    """Create a normalized copy of message text while mapping each char back to original spans."""
    chars: list[str] = list(orig)
    spans: list[tuple[int, int]] = [(i, i + 1) for i in range(len(orig))]

    # 1. hxxps:// or hxxp:// -> https:// or http://
    for m in re.finditer(r"hxxps?", orig, re.IGNORECASE):
        chars[m.start() + 1] = "t"
        chars[m.start() + 2] = "t"

    # 2. Leet speak inside mixed letter+digit words (0->o, 1->i, 3->e); pure numbers untouched
    leet_map = {"0": "o", "1": "i", "3": "e"}
    for m in re.finditer(r"[A-Za-z0-9]+", orig):
        tok = m.group(0)
        if any(c.isalpha() for c in tok):
            for offset, c in enumerate(tok):
                if c in leet_map:
                    chars[m.start() + offset] = leet_map[c]

    norm_str = "".join(chars)

    # 3. Collapse dots/spaces inside OTP, PIN, CVV, KYC, SBI while preserving original span
    for pat, replacement in ACRONYM_COLLAPSE_PATTERNS:
        matches = list(pat.finditer(norm_str))
        if not matches:
            continue
        new_chars: list[str] = []
        new_spans: list[tuple[int, int]] = []
        cursor = 0
        for m in matches:
            new_chars.extend(chars[cursor : m.start()])
            new_spans.extend(spans[cursor : m.start()])
            orig_start = spans[m.start()][0]
            orig_end = spans[m.end() - 1][1]
            for rc in replacement:
                new_chars.append(rc)
                new_spans.append((orig_start, orig_end))
            cursor = m.end()
        new_chars.extend(chars[cursor:])
        new_spans.extend(spans[cursor:])
        chars = new_chars
        spans = new_spans
        norm_str = "".join(chars)

    return norm_str, spans


def is_negated_advice_match(search_text: str, start: int, end: int) -> bool:
    """Return True when match sits inside a safety warning like 'never share OTP' with no positive ask."""
    sent_start = 0
    for sep in (".", "!", "?", "\n", ";"):
        idx = search_text.rfind(sep, 0, start)
        if idx + 1 > sent_start:
            sent_start = idx + 1
    sent_start = max(sent_start, start - 100)
    window = search_text[sent_start:end]

    neg_matches = list(NEGATION_CLAUSE_RE.finditer(window))
    if not neg_matches:
        return False

    after_neg = window[neg_matches[-1].end() :]
    if POSITIVE_ASK_RE.search(after_neg):
        return False
    return True


def score_text_with_rules(
    text: str,
    rules: list[dict],
    lang: str,
    core_facts_when_flagged: set[str],
    empty_label_en: str,
    empty_label_ta: str,
    limits_en: str,
    limits_ta: str,
    normalize: bool = False,
) -> dict:
    """Shared rule-based scorer for Call Companion and Message Checker."""
    use_lang = normalize_lang(lang)
    if normalize:
        search_text, spans = normalize_message_for_matching(text)
    else:
        search_text = text
        spans = [(i, i + 1) for i in range(len(text))]

    red_flags: list[dict] = []
    fact_ids_needed: list[str] = []
    raw_score = 0

    for rule in rules:
        chosen_match = None
        for m in rule["pattern"].finditer(search_text):
            if rule.get("negation_guard") and is_negated_advice_match(
                search_text, m.start(), m.end()
            ):
                continue
            chosen_match = m
            break

        if chosen_match:
            orig_start = spans[chosen_match.start()][0]
            orig_end = spans[chosen_match.end() - 1][1]
            raw_score += rule["points"]
            red_flags.append(
                {
                    "id": rule["id"],
                    "label": rule["label_ta"] if use_lang == "ta" else rule["label"],
                    "points": rule["points"],
                    "matched_phrase": text[orig_start:orig_end],
                    "reason": rule["reason_ta"] if use_lang == "ta" else rule["reason"],
                }
            )
            for fid in rule["facts"]:
                if fid not in fact_ids_needed:
                    fact_ids_needed.append(fid)

    risk_score = min(100, raw_score)

    if not red_flags:
        risk_level = "none_found"
        risk_label = empty_label_ta if use_lang == "ta" else empty_label_en
        ordered_facts = [format_fact_line("F10", use_lang)]
    else:
        if risk_score >= 50:
            risk_level = "high"
            risk_label = "அதிக மோசடி ஆபத்து" if use_lang == "ta" else "High scam risk"
        else:
            risk_level = "medium"
            risk_label = "எச்சரிக்கை அறிகுறிகள்" if use_lang == "ta" else "Warning signs found"

        canonical_order = ["F1", "F2", "F8", "F3", "F4", "F5", "F7", "F10"]
        selected_ids = set(fact_ids_needed) | core_facts_when_flagged
        ordered_facts = [
            format_fact_line(fid, use_lang)
            for fid in canonical_order
            if fid in selected_ids
        ]

    return {
        "score_type": "rule_based",
        "lang": use_lang,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_label": risk_label,
        "red_flags": red_flags,
        "official_steps": ordered_facts,
        "limits_note": limits_ta if use_lang == "ta" else limits_en,
    }


def evaluate_call_transcript(transcript: str, lang: str = "en") -> dict:
    """Evaluate suspicious caller transcript against rule-based scam red flags."""
    result = score_text_with_rules(
        text=transcript,
        rules=CALL_RED_FLAG_RULES,
        lang=lang,
        core_facts_when_flagged={"F2", "F3", "F7", "F10"},
        empty_label_en="No known red flag found in these words",
        empty_label_ta="இந்த வார்த்தைகளில் அறியப்பட்ட ஆபத்து அறிகுறி எதுவும் காணப்படவில்லை",
        limits_en=CALL_LIMITS_NOTE_EN,
        limits_ta=CALL_LIMITS_NOTE_TA,
    )
    result["language_note"] = (
        "தமிழ் மற்றும் ஆங்கில ஆதரவு உள்ளது."
        if result["lang"] == "ta"
        else "English and Tamil supported via top language switch."
    )
    return result


def evaluate_message_text(message: str, lang: str = "en") -> dict:
    """Evaluate pasted SMS or WhatsApp text against rule-based scam red flags."""
    return score_text_with_rules(
        text=message,
        rules=MESSAGE_RED_FLAG_RULES,
        lang=lang,
        core_facts_when_flagged={"F2", "F3", "F5", "F10"},
        empty_label_en="No known red flag found in this message",
        empty_label_ta="இந்தச் செய்தியில் அறியப்பட்ட ஆபத்து அறிகுறி எதுவும் காணப்படவில்லை",
        limits_en=MESSAGE_LIMITS_NOTE_EN,
        limits_ta=MESSAGE_LIMITS_NOTE_TA,
        normalize=True,
    )


@app.post("/check-call")
def check_call(payload: CallCheckRequest):
    """Check typed or spoken caller words against rule-based scam red flags."""
    text = (payload.transcript or "").strip()
    if not text:
        msg = (
            "அழைப்பவர் என்ன சொல்கிறார் என்பதை டைப் செய்யவும் அல்லது பேசவும்."
            if normalize_lang(payload.lang) == "ta"
            else "Please type or paste what the caller is saying."
        )
        raise HTTPException(status_code=400, detail=msg)
    return evaluate_call_transcript(text, lang=payload.lang)


@app.post("/check-message")
def check_message(payload: MessageCheckRequest):
    """Check pasted SMS or WhatsApp message against rule-based scam red flags."""
    text = (payload.message or "").strip()
    if not text:
        msg = (
            "சோதிக்க வேண்டிய SMS அல்லது WhatsApp செய்தியை இங்கே ஒட்டவும்."
            if normalize_lang(payload.lang) == "ta"
            else "Please paste an SMS or WhatsApp message to check."
        )
        raise HTTPException(status_code=400, detail=msg)
    return evaluate_message_text(text, lang=payload.lang)


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", "7860"))
    uvicorn.run(app, host="0.0.0.0", port=port)
