# KAVACH Backend (Render Python Service)

FastAPI backend for **KAVACH**, an AI bodyguard student project helping older people and families in India spot phone and APK scams.

## Endpoints

- `GET /health` — Health check returning `{"status": "ok", "app": "KAVACH"}`
- `POST /check-permissions` — Scores a JSON list of Android permissions using `model/kavach_model.joblib`
- `POST /scan-apk` — Reads Android permissions from an uploaded `.apk` in memory (never run, never installed, never stored) and scores them with the same model
- `POST /check-call` — Rule-based English call transcript checker using official government fact lines (`1930`, `112`, `181`, `cybercrime.gov.in`, `sancharsaathi.gov.in`)
