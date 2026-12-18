# KAVACH

KAVACH is an AI bodyguard web app built for an OfEd 8-week project. It is designed to sit between older people and families in India (speaking Tamil or English) and scammers.

## Project Structure

```text
kavach/
├── backend/
│   ├── main.py              # FastAPI app (runs on Hugging Face Spaces)
│   └── requirements.txt     # Python dependencies
├── frontend/
│   └── index.html           # Single static page (HTML/CSS/JS, hosted on Netlify)
├── model/
│   └── train.py             # Model training script and saved model files
└── README.md
```

## How to Run Locally

### 1. Run the Backend

From the `kavach` folder:

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

Test the health endpoint in your browser or terminal:

```bash
curl http://localhost:8000/health
```

Expected response:

```json
{"status":"ok","app":"KAVACH"}
```

### 2. Open the Frontend

Open `frontend/index.html` directly in your browser, or serve the `frontend/` folder with Python's built-in static server:

```bash
cd frontend
python3 -m http.server 3000
```

Then open [http://localhost:3000](http://localhost:3000) in your browser (resize to phone width, e.g. 390px, to view the mobile-first layout).

When the backend is deployed to Hugging Face Spaces, update the single line at the top of the `<script>` in `frontend/index.html`:

```js
const API_BASE = "http://localhost:8000";
```

## Honest Limits

- **Student project:** KAVACH is an educational student project, not an official government or police service. For official cybercrime help in India, call **1930** (or **112** / **181** for emergencies/women's helpline) or visit **cybercrime.gov.in**.
- **Call companion:** A web browser cannot listen to a real phone call. The Call companion only works from what you type or speak into this web page.
- **Family alert:** A web page cannot send a WhatsApp message automatically on its own. Family alert only opens WhatsApp with a pre-filled message for you to tap Send.
- **APK scanner:** Uploaded APK files are only inspected for their permission list. KAVACH never runs, installs, or stores uploaded APKs.
- **Scores & advice:** Any rule-based check will be clearly labeled as rule-based and never presented as a trained machine learning model score. Official guidance only comes from verified official fact lines; when KAVACH does not know, it says so and points to **1930** or **cybercrime.gov.in**.
