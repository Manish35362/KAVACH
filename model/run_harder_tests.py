import pandas as pd, json
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix

df = pd.read_csv('../ofed-scam-app-brief/data.csv')
X, y = df.drop(columns=['Result']), df['Result']
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.20, random_state=42, stratify=y)
rf = RandomForestClassifier(n_estimators=300, random_state=42, n_jobs=-1).fit(Xtr, ytr)
pred = rf.predict(Xte)
tn, fp, fn, tp = confusion_matrix(yte, pred).ravel()
print(f"held-out: acc={accuracy_score(yte,pred):.4f} TP={tp} TN={tn} FP={fp} FN={fn}")

P = 'android.permission.'
# name, expected (1 malware / 0 benign), group, permissions (short names; full names where needed)
cases = [
 ("Gas-bill scam APK sent on WhatsApp",1,"scam-full",[P+"READ_SMS",P+"RECEIVE_SMS",P+"SEND_SMS",P+"CALL_PHONE",P+"READ_PHONE_STATE",P+"INTERNET",P+"RECEIVE_BOOT_COMPLETED",P+"SYSTEM_ALERT_WINDOW"]),
 ("Minimal OTP stealer, only SMS + internet",1,"scam-minimal",[P+"READ_SMS",P+"RECEIVE_SMS",P+"INTERNET"]),
 ("Scam app hiding with almost no permissions",1,"scam-minimal",[P+"INTERNET",P+"ACCESS_NETWORK_STATE"]),
 ("Call-forwarding scam (dialler + phone state)",1,"scam-full",[P+"CALL_PHONE",P+"PROCESS_INCOMING_CALLS",P+"READ_PHONE_STATE",P+"READ_CONTACTS",P+"INTERNET",P+"RECEIVE_BOOT_COMPLETED"]),
 ("Spyware: mic, location, contacts, boot",1,"scam-full",[P+"RECORD_AUDIO",P+"ACCESS_FINE_LOCATION",P+"READ_CONTACTS",P+"READ_SMS",P+"RECEIVE_BOOT_COMPLETED",P+"INTERNET",P+"READ_PHONE_STATE",P+"GET_TASKS"]),
 ("Dropper that installs other packages",1,"scam-full",[P+"REQUEST_INSTALL_PACKAGES",P+"DOWNLOAD_WITHOUT_NOTIFICATION",P+"INTERNET",P+"RECEIVE_BOOT_COMPLETED",P+"READ_PHONE_STATE","com.google.android.c2dm.permission.RECEIVE"]),
 ("Fake bank app asking everything",1,"scam-full",[P+"READ_SMS",P+"RECEIVE_SMS",P+"SEND_SMS",P+"READ_CONTACTS",P+"CAMERA",P+"ACCESS_FINE_LOCATION",P+"READ_PHONE_STATE",P+"SYSTEM_ALERT_WINDOW",P+"INTERNET",P+"RECEIVE_BOOT_COMPLETED"]),
 ("Adware overlay + shortcut spam",1,"scam-minimal",[P+"SYSTEM_ALERT_WINDOW","com.android.launcher.permission.INSTALL_SHORTCUT",P+"INTERNET",P+"ACCESS_COARSE_LOCATION",P+"READ_PHONE_STATE"]),
 ("Legit banking app (SMS OTP, camera KYC, location)",0,"legit-high",[P+"READ_SMS",P+"RECEIVE_SMS",P+"CAMERA",P+"ACCESS_FINE_LOCATION",P+"READ_PHONE_STATE",P+"INTERNET",P+"USE_FINGERPRINT",P+"ACCESS_NETWORK_STATE"]),
 ("Legit default SMS app",0,"legit-high",[P+"READ_SMS",P+"RECEIVE_SMS",P+"SEND_SMS",P+"READ_CONTACTS",P+"INTERNET",P+"RECEIVE_BOOT_COMPLETED"]),
 ("Legit caller-ID / spam blocker",0,"legit-high",[P+"READ_PHONE_STATE",P+"PROCESS_INCOMING_CALLS",P+"READ_CONTACTS",P+"INTERNET",P+"SYSTEM_ALERT_WINDOW",P+"RECEIVE_BOOT_COMPLETED"]),
 ("Legit antivirus",0,"legit-high",[P+"GET_TASKS",P+"KILL_BACKGROUND_PROCESSES",P+"READ_EXTERNAL_STORAGE",P+"INTERNET",P+"RECEIVE_BOOT_COMPLETED",P+"READ_PHONE_STATE","com.google.android.c2dm.permission.RECEIVE"]),
 ("Legit parental-control app",0,"legit-high",[P+"ACCESS_FINE_LOCATION",P+"READ_SMS",P+"READ_CONTACTS",P+"RECEIVE_BOOT_COMPLETED",P+"INTERNET",P+"READ_PHONE_STATE",P+"RECORD_AUDIO"]),
 ("Legit UPI payment app",0,"legit-high",[P+"CAMERA",P+"READ_SMS",P+"READ_PHONE_STATE",P+"INTERNET",P+"USE_FINGERPRINT",P+"ACCESS_NETWORK_STATE",P+"NFC"]),
 ("Legit delivery app (location + notifications)",0,"legit-low",[P+"ACCESS_FINE_LOCATION",P+"ACCESS_COARSE_LOCATION",P+"INTERNET",P+"ACCESS_NETWORK_STATE","com.google.android.c2dm.permission.RECEIVE",P+"VIBRATE"]),
 ("Legit fitness app",0,"legit-low",[P+"ACCESS_FINE_LOCATION","com.google.android.gms.permission.ACTIVITY_RECOGNITION",P+"INTERNET",P+"VIBRATE",P+"WAKE_LOCK"]),
 ("Legit flashlight, only flashlight",0,"legit-low",[P+"FLASHLIGHT"]),
 ("Flashlight asking SMS, contacts, location",1,"scam-full",[P+"FLASHLIGHT",P+"READ_SMS",P+"READ_CONTACTS",P+"ACCESS_FINE_LOCATION",P+"READ_PHONE_STATE",P+"INTERNET",P+"RECEIVE_BOOT_COMPLETED"]),
 ("Empty app, no permissions at all",0,"legit-low",[]),
 ("App with every permission switched on",1,"scam-full",list(X.columns)),
]
rows=[]
for name, exp, group, perms in cases:
    v = pd.DataFrame(0, index=[0], columns=X.columns)
    for p in perms:
        if p in v.columns: v.loc[0,p]=1
    prob = float(rf.predict_proba(v)[0][1]); got = int(prob>=0.5)
    rows.append(dict(case=name, group=group, expected="malware" if exp else "benign",
                     predicted="malware" if got else "benign", prob_malware=round(prob,3),
                     correct=bool(got==exp), n_permissions=int(v.sum(axis=1)[0])))
    print(f"{name:52s} exp={'MAL' if exp else 'BEN'} pred={'MAL' if got else 'BEN'} p={prob:.3f} {'OK' if got==exp else 'WRONG'}")
out=pd.DataFrame(rows); out.to_csv('harder_test_cases.csv',index=False)
print("\ncorrect", out.correct.sum(), "/20")
for g,sub in out.groupby('group'):
    print(g, f"{sub.correct.sum()}/{len(sub)} correct")
json.dump(rows, open('harder_test_cases.json','w'), indent=1)
