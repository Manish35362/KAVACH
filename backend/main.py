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

# Open CORS so the static Netlify frontend (and local dev) can call this API.
# Once the Netlify URL is finalized, you can replace "*" with your exact Netlify origin.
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


OFFICIAL_FACT_LINES: dict[str, dict[str, str]] = {
    "F1": {
        "id": "F1",
        "text": "There is no legal concept of digital arrest in India. No police, CBI or other government agency places a person under digital arrest or demands money over phone or video calls.",
        "source": "https://www.pib.gov.in/PressReleasePage.aspx?PRID=2315581&lang=2&reg=48",
    },
    "F2": {
        "id": "F2",
        "text": "Disconnect the call immediately. Do not transfer money, and do not share OTP, PIN, password, bank details or screen access.",
        "source": "https://www.pib.gov.in/PressReleasePage.aspx?PRID=2315581&lang=2&reg=48",
    },
    "F3": {
        "id": "F3",
        "text": "Report on National Cyber Crime Helpline 1930 or www.cybercrime.gov.in.",
        "source": "https://www.cybercrime.gov.in",
    },
    "F4": {
        "id": "F4",
        "text": "If money already lost, report at 1930 or cybercrime.gov.in immediately. Chakshu is not for money lost cases.",
        "source": "https://sancharsaathi.gov.in/sfc/",
    },
    "F5": {
        "id": "F5",
        "text": "Report suspected fraud calls, SMS or WhatsApp, including impersonation, on Chakshu at sancharsaathi.gov.in within 30 days.",
        "source": "https://sancharsaathi.gov.in/sfc/",
    },
    "F7": {
        "id": "F7",
        "text": "Helplines: cyber crime 1930, police 112, women helpline 181.",
        "source": "https://www.cybercrime.gov.in",
    },
    "F8": {
        "id": "F8",
        "text": "Fraudsters may pose as Police, CBI, Narcotics, RBI or Enforcement Directorate, claim a parcel has illegal goods, demand money to compromise.",
        "source": "https://www.pib.gov.in/PressReleasePage.aspx?PRID=2020570&reg=3&lang=2",
    },
    "F10": {
        "id": "F10",
        "text": "Type official addresses yourself: cybercrime.gov.in and sancharsaathi.gov.in. Do not use a link or number sent by the caller.",
        "source": "https://sancharsaathi.gov.in/sfc/",
    },
}

CALL_RED_FLAG_RULES: list[dict] = [
    {
        "id": "digital_arrest_claim",
        "label": "Digital arrest claim",
        "points": 35,
        "pattern": re.compile(
            r"\b(digital arrest|online arrest|virtual arrest|video call arrest|house arrest on call|stay on camera|under arrest on video|skype arrest|whatsapp video arrest)\b",
            re.IGNORECASE,
        ),
        "reason": "Caller claims you are under 'digital arrest' or must stay on a video or phone call.",
        "facts": ["F1", "F2", "F3"],
    },
    {
        "id": "authority_impersonation",
        "label": "Police / CBI / RBI / Enforcement Directorate impersonation",
        "points": 25,
        "pattern": re.compile(
            r"\b(police|cbi|central bureau|narcotics|ncb|rbi|reserve bank|enforcement directorate|ed officer|customs|cyber cell|cyber crime officer|income tax|trai|inspector|sub[- ]?inspector|crime branch|supreme court)\b",
            re.IGNORECASE,
        ),
        "reason": "Caller pretends to be Police, CBI, Narcotics, RBI, Enforcement Directorate, or another official.",
        "facts": ["F8", "F1", "F5"],
    },
    {
        "id": "parcel_illegal_goods",
        "label": "Parcel with illegal goods",
        "points": 25,
        "pattern": re.compile(
            r"\b(illegal goods|illegal parcel|drugs in (?:your |the )?parcel|contraband|mdma|fake passport|parcel (?:was |is )?seized|seized parcel|courier seized|suspicious parcel|parcel contains drugs|parcel has illegal)\b",
            re.IGNORECASE,
        ),
        "reason": "Caller claims a parcel in your name contains illegal goods or drugs.",
        "facts": ["F8", "F2", "F5"],
    },
    {
        "id": "money_transfer_demand",
        "label": "Demand to transfer money",
        "points": 30,
        "pattern": re.compile(
            r"\b(transfer money|send money|pay (?:a |the )?(?:fine|penalty|fee)|settlement|compromise|clear your name|bail money|security deposit|verification transfer|safe account|rbi account|bank transfer|wire money|deposit money|transfer rs\.?|send rs\.?|pay immediately|transfer immediately)\b",
            re.IGNORECASE,
        ),
        "reason": "Caller demands you transfer or pay money to settle, verify, or clear a case.",
        "facts": ["F2", "F1", "F3", "F4"],
    },
    {
        "id": "sensitive_credentials_request",
        "label": "Asking OTP, PIN, password, or bank details",
        "points": 30,
        "pattern": re.compile(
            r"\b(otp|one[- ]time password|atm pin|upi pin|mpin|cvv|password|netbanking|bank details|account number|card number|debit card|credit card|ifsc|aadhaar number|pan number|share (?:your |the )?(?:pin|code|otp)|tell me (?:your |the )?(?:pin|code|otp))\b",
            re.IGNORECASE,
        ),
        "reason": "Caller asks for your OTP, PIN, password, card, or bank details.",
        "facts": ["F2", "F3", "F4"],
    },
    {
        "id": "screen_sharing",
        "label": "Screen sharing",
        "points": 30,
        "pattern": re.compile(
            r"\b(share (?:your )?screen|screen ?share|screen ?sharing|anydesk|teamviewer|quicksupport|rustdesk|remote access|remote control|let me see your screen)\b",
            re.IGNORECASE,
        ),
        "reason": "Caller asks you to share your screen or install a remote-control app.",
        "facts": ["F2", "F10", "F3"],
    },
    {
        "id": "do_not_disconnect",
        "label": "Do not disconnect",
        "points": 20,
        "pattern": re.compile(
            r"\b(do not disconnect|don't disconnect|do not hang up|don't hang up|do not cut the call|don't cut the call|stay on the (?:line|call)|keep the call connected|never disconnect|do not end the call)\b",
            re.IGNORECASE,
        ),
        "reason": "Caller pressures you not to disconnect or hang up the call.",
        "facts": ["F2", "F1"],
    },
    {
        "id": "do_not_tell_family",
        "label": "Do not tell family",
        "points": 20,
        "pattern": re.compile(
            r"\b(do not tell (?:your )?(?:family|anyone|anybody)|don't tell (?:your )?(?:family|anyone|anybody)|do not inform anyone|don't inform anyone|keep this secret|keep it secret|strictly confidential|classified case|sit alone|lock the door)\b",
            re.IGNORECASE,
        ),
        "reason": "Caller tells you not to tell your family or anyone else.",
        "facts": ["F2", "F1"],
    },
    {
        "id": "arrest_threat_today",
        "label": "Arrest threat today",
        "points": 25,
        "pattern": re.compile(
            r"\b(arrest you|arrested today|arrest today|arrest warrant|will arrest|immediate arrest|police (?:are )?coming|team coming to your house|non-bailable|put you in jail|account will be frozen|freeze your (?:bank )?account|blocked today)\b",
            re.IGNORECASE,
        ),
        "reason": "Caller threatens arrest today, a warrant, or blocking/freezing your account.",
        "facts": ["F1", "F2", "F8"],
    },
    {
        "id": "sending_link_or_apk",
        "label": "Sending a link or APK to install",
        "points": 25,
        "pattern": re.compile(
            r"(?:\b(?:install (?:this |the )?(?:app|apk)|download (?:this |the )?(?:app|apk)|click (?:this |the )?link|open (?:this |the )?link|whatsapp link|sms link|sent (?:you )?(?:a )?link|sending (?:you )?(?:a )?link|update kyc link)\b|\.apk\b)",
            re.IGNORECASE,
        ),
        "reason": "Caller sends a link or asks you to install an APK app.",
        "facts": ["F10", "F2", "F5"],
    },
]

CALL_LIMITS_NOTE = (
    "Rule-based red-flag score only (not a trained AI model). "
    "A browser cannot listen to a real phone call—this checks only the English words you type or paste. "
    "If you are still unsure, disconnect and check via 1930 or cybercrime.gov.in."
)


class CallCheckRequest(BaseModel):
    transcript: str


def evaluate_call_transcript(transcript: str) -> dict:
    """Evaluate suspicious caller transcript against rule-based scam red flags."""
    red_flags: list[dict] = []
    fact_ids_needed: list[str] = []
    raw_score = 0

    for rule in CALL_RED_FLAG_RULES:
        match = rule["pattern"].search(transcript)
        if match:
            raw_score += rule["points"]
            red_flags.append(
                {
                    "id": rule["id"],
                    "label": rule["label"],
                    "points": rule["points"],
                    "matched_phrase": match.group(0),
                    "reason": rule["reason"],
                }
            )
            for fid in rule["facts"]:
                if fid not in fact_ids_needed:
                    fact_ids_needed.append(fid)

    risk_score = min(100, raw_score)

    if not red_flags:
        risk_level = "none_found"
        risk_label = "No known red flag found in these words"
        ordered_facts = [OFFICIAL_FACT_LINES["F10"]]
    else:
        if risk_score >= 50:
            risk_level = "high"
            risk_label = "High scam risk"
        else:
            risk_level = "medium"
            risk_label = "Warning signs found"

        # Always include core protective steps (F2, F3, F7, F10) plus matched context facts (F1, F8, F4, F5)
        canonical_order = ["F1", "F2", "F8", "F3", "F4", "F5", "F7", "F10"]
        selected_ids = set(fact_ids_needed) | {"F2", "F3", "F7", "F10"}
        ordered_facts = [
            OFFICIAL_FACT_LINES[fid] for fid in canonical_order if fid in selected_ids
        ]

    return {
        "score_type": "rule_based",
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_label": risk_label,
        "red_flags": red_flags,
        "official_steps": ordered_facts,
        "language_note": "English only now. Tamil support is coming in week 4.",
        "limits_note": CALL_LIMITS_NOTE,
    }


@app.post("/check-call")
def check_call(payload: CallCheckRequest):
    """Check typed or pasted English caller words against rule-based scam red flags."""
    text = (payload.transcript or "").strip()
    if not text:
        raise HTTPException(
            status_code=400,
            detail="Please type or paste what the caller is saying.",
        )
    return evaluate_call_transcript(text)


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", "7860"))
    uvicorn.run(app, host="0.0.0.0", port=port)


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
        "source": "https://www.pib.gov.in/PressReleasePage.aspx?PRID=2315581&lang=2&reg=48",
    },
    "F2": {
        "id": "F2",
        "text": "Disconnect the call immediately. Do not transfer money, and do not share OTP, PIN, password, bank details or screen access.",
        "source": "https://www.pib.gov.in/PressReleasePage.aspx?PRID=2315581&lang=2&reg=48",
    },
    "F3": {
        "id": "F3",
        "text": "Report on National Cyber Crime Helpline 1930 or www.cybercrime.gov.in.",
        "source": "https://www.cybercrime.gov.in",
    },
    "F4": {
        "id": "F4",
        "text": "If money already lost, report at 1930 or cybercrime.gov.in immediately. Chakshu is not for money lost cases.",
        "source": "https://sancharsaathi.gov.in/sfc/",
    },
    "F5": {
        "id": "F5",
        "text": "Report suspected fraud calls, SMS or WhatsApp, including impersonation, on Chakshu at sancharsaathi.gov.in within 30 days.",
        "source": "https://sancharsaathi.gov.in/sfc/",
    },
    "F7": {
        "id": "F7",
        "text": "Helplines: cyber crime 1930, police 112, women helpline 181.",
        "source": "https://www.cybercrime.gov.in",
    },
    "F8": {
        "id": "F8",
        "text": "Fraudsters may pose as Police, CBI, Narcotics, RBI or Enforcement Directorate, claim a parcel has illegal goods, demand money to compromise.",
        "source": "https://www.pib.gov.in/PressReleasePage.aspx?PRID=2020570&reg=3&lang=2",
    },
    "F10": {
        "id": "F10",
        "text": "Type official addresses yourself: cybercrime.gov.in and sancharsaathi.gov.in. Do not use a link or number sent by the caller.",
        "source": "https://sancharsaathi.gov.in/sfc/",
    },
}

CALL_RED_FLAG_RULES: list[dict] = [
    {
        "id": "digital_arrest_claim",
        "label": "Digital arrest claim",
        "points": 35,
        "pattern": re.compile(
            r"\b(digital arrest|online arrest|virtual arrest|video call arrest|house arrest on call|stay on camera|under arrest on video|skype arrest|whatsapp video arrest)\b",
            re.IGNORECASE,
        ),
        "reason": "Caller claims you are under 'digital arrest' or must stay on a video or phone call.",
        "facts": ["F1", "F2", "F3"],
    },
    {
        "id": "authority_impersonation",
        "label": "Police / CBI / RBI / Enforcement Directorate impersonation",
        "points": 25,
        "pattern": re.compile(
            r"\b(police|cbi|central bureau|narcotics|ncb|rbi|reserve bank|enforcement directorate|ed officer|customs|cyber cell|cyber crime officer|income tax|trai|inspector|sub[- ]?inspector|crime branch|supreme court)\b",
            re.IGNORECASE,
        ),
        "reason": "Caller pretends to be Police, CBI, Narcotics, RBI, Enforcement Directorate, or another official.",
        "facts": ["F8", "F1", "F5"],
    },
    {
        "id": "parcel_illegal_goods",
        "label": "Parcel with illegal goods",
        "points": 25,
        "pattern": re.compile(
            r"\b(illegal goods|illegal parcel|drugs in (?:your |the )?parcel|contraband|mdma|fake passport|parcel (?:was |is )?seized|seized parcel|courier seized|suspicious parcel|parcel contains drugs|parcel has illegal)\b",
            re.IGNORECASE,
        ),
        "reason": "Caller claims a parcel in your name contains illegal goods or drugs.",
        "facts": ["F8", "F2", "F5"],
    },
    {
        "id": "money_transfer_demand",
        "label": "Demand to transfer money",
        "points": 30,
        "pattern": re.compile(
            r"\b(transfer money|send money|pay (?:a |the )?(?:fine|penalty|fee)|settlement|compromise|clear your name|bail money|security deposit|verification transfer|safe account|rbi account|bank transfer|wire money|deposit money|transfer rs\.?|send rs\.?|pay immediately|transfer immediately)\b",
            re.IGNORECASE,
        ),
        "reason": "Caller demands you transfer or pay money to settle, verify, or clear a case.",
        "facts": ["F2", "F1", "F3", "F4"],
    },
    {
        "id": "sensitive_credentials_request",
        "label": "Asking OTP, PIN, password, or bank details",
        "points": 30,
        "pattern": re.compile(
            r"\b(otp|one[- ]time password|atm pin|upi pin|mpin|cvv|password|netbanking|bank details|account number|card number|debit card|credit card|ifsc|aadhaar number|pan number|share (?:your |the )?(?:pin|code|otp)|tell me (?:your |the )?(?:pin|code|otp))\b",
            re.IGNORECASE,
        ),
        "reason": "Caller asks for your OTP, PIN, password, card, or bank details.",
        "facts": ["F2", "F3", "F4"],
    },
    {
        "id": "screen_sharing",
        "label": "Screen sharing",
        "points": 30,
        "pattern": re.compile(
            r"\b(share (?:your )?screen|screen ?share|screen ?sharing|anydesk|teamviewer|quicksupport|rustdesk|remote access|remote control|let me see your screen)\b",
            re.IGNORECASE,
        ),
        "reason": "Caller asks you to share your screen or install a remote-control app.",
        "facts": ["F2", "F10", "F3"],
    },
    {
        "id": "do_not_disconnect",
        "label": "Do not disconnect",
        "points": 20,
        "pattern": re.compile(
            r"\b(do not disconnect|don't disconnect|do not hang up|don't hang up|do not cut the call|don't cut the call|stay on the (?:line|call)|keep the call connected|never disconnect|do not end the call)\b",
            re.IGNORECASE,
        ),
        "reason": "Caller pressures you not to disconnect or hang up the call.",
        "facts": ["F2", "F1"],
    },
    {
        "id": "do_not_tell_family",
        "label": "Do not tell family",
        "points": 20,
        "pattern": re.compile(
            r"\b(do not tell (?:your )?(?:family|anyone|anybody)|don't tell (?:your )?(?:family|anyone|anybody)|do not inform anyone|don't inform anyone|keep this secret|keep it secret|strictly confidential|classified case|sit alone|lock the door)\b",
            re.IGNORECASE,
        ),
        "reason": "Caller tells you not to tell your family or anyone else.",
        "facts": ["F2", "F1"],
    },
    {
        "id": "arrest_threat_today",
        "label": "Arrest threat today",
        "points": 25,
        "pattern": re.compile(
            r"\b(arrest you|arrested today|arrest today|arrest warrant|will arrest|immediate arrest|police (?:are )?coming|team coming to your house|non-bailable|put you in jail|account will be frozen|freeze your (?:bank )?account|blocked today)\b",
            re.IGNORECASE,
        ),
        "reason": "Caller threatens arrest today, a warrant, or blocking/freezing your account.",
        "facts": ["F1", "F2", "F8"],
    },
    {
        "id": "sending_link_or_apk",
        "label": "Sending a link or APK to install",
        "points": 25,
        "pattern": re.compile(
            r"(?:\b(?:install (?:this |the )?(?:app|apk)|download (?:this |the )?(?:app|apk)|click (?:this |the )?link|open (?:this |the )?link|whatsapp link|sms link|sent (?:you )?(?:a )?link|sending (?:you )?(?:a )?link|update kyc link)\b|\.apk\b)",
            re.IGNORECASE,
        ),
        "reason": "Caller sends a link or asks you to install an APK app.",
        "facts": ["F10", "F2", "F5"],
    },
]

CALL_LIMITS_NOTE = (
    "Rule-based red-flag score only (not a trained AI model). "
    "A browser cannot listen to a real phone call—this checks only the English words you type or paste. "
    "If you are still unsure, disconnect and check via 1930 or cybercrime.gov.in."
)


class CallCheckRequest(BaseModel):
    transcript: str


def evaluate_call_transcript(transcript: str) -> dict:
    """Evaluate suspicious caller transcript against rule-based scam red flags."""
    red_flags: list[dict] = []
    fact_ids_needed: list[str] = []
    raw_score = 0

    for rule in CALL_RED_FLAG_RULES:
        match = rule["pattern"].search(transcript)
        if match:
            raw_score += rule["points"]
            red_flags.append(
                {
                    "id": rule["id"],
                    "label": rule["label"],
                    "points": rule["points"],
                    "matched_phrase": match.group(0),
                    "reason": rule["reason"],
                }
            )
            for fid in rule["facts"]:
                if fid not in fact_ids_needed:
                    fact_ids_needed.append(fid)

    risk_score = min(100, raw_score)

    if not red_flags:
        risk_level = "none_found"
        risk_label = "No known red flag found in these words"
        ordered_facts = [OFFICIAL_FACT_LINES["F10"]]
    else:
        if risk_score >= 50:
            risk_level = "high"
            risk_label = "High scam risk"
        else:
            risk_level = "medium"
            risk_label = "Warning signs found"

        # Always include core protective steps (F2, F3, F7, F10) plus matched context facts (F1, F8, F4, F5)
        canonical_order = ["F1", "F2", "F8", "F3", "F4", "F5", "F7", "F10"]
        selected_ids = set(fact_ids_needed) | {"F2", "F3", "F7", "F10"}
        ordered_facts = [
            OFFICIAL_FACT_LINES[fid] for fid in canonical_order if fid in selected_ids
        ]

    return {
        "score_type": "rule_based",
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_label": risk_label,
        "red_flags": red_flags,
        "official_steps": ordered_facts,
        "language_note": "English only now. Tamil support is coming in week 4.",
        "limits_note": CALL_LIMITS_NOTE,
    }


@app.post("/check-call")
def check_call(payload: CallCheckRequest):
    """Check typed or pasted English caller words against rule-based scam red flags."""
    text = (payload.transcript or "").strip()
    if not text:
        raise HTTPException(
            status_code=400,
            detail="Please type or paste what the caller is saying.",
        )
    return evaluate_call_transcript(text)


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", "7860"))
    uvicorn.run(app, host="0.0.0.0", port=port)
